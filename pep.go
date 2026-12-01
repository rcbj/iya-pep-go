// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	// ProtocolVersion is the control-plane version this package speaks.
	ProtocolVersion = 1
	// PoliciesChangedEvent is the Shared Signals event that names a new
	// policy set. There is no POST /notify.
	PoliciesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed"

	recordsEvery  = 5 * time.Second
	keyCheckEvery = 30 * time.Second
	tickEvery     = time.Second
	registerFirst = 2 * time.Second
)

// Pep is the embedded PEP: its lifecycle, the control plane, and decide.
type Pep struct {
	config     *PepConfig
	credential *Credential
	records    *Records

	flagsMu        sync.Mutex
	registered     bool
	serviceFailing bool

	counters counters

	timingMu sync.Mutex
	timing   timing

	problemsMu sync.Mutex
	problems   map[string]string

	streamMu    sync.Mutex
	eventStream EventStream

	wakeMu   sync.Mutex
	wakeCond *sync.Cond
	wakePull bool
	wakeStop bool
	wakeTick bool

	// permits is central mode's bounded LRU of Permits. A Permit is kept
	// only if the cache was not cleared while it was being decided.
	permits *permitCache

	// pullMu serialises pulls, so PullNow, an event's pull and the
	// background pull never overlap and an older answer can never
	// replace a newer one.
	pullMu sync.Mutex
	// streak counts the policy answers in a row that named the same lower
	// revision under the same token (RegressionAgreements). Guarded by
	// pullMu, so the count, the compare and the install are one step.
	streak regressionStreak

	rootsMu        sync.Mutex
	catalogueToken string
	subjectRoots   map[string]bool

	identityMu sync.Mutex
	identity   string

	heldMu sync.Mutex
	held   *Held

	workerMu sync.Mutex
	worker   *sync.WaitGroup
	running  bool
}

type timing struct {
	started       time.Time
	lastChange    time.Time
	lastPull      time.Time
	nextPull      time.Time
	lastHeartbeat time.Time
	nextHeartbeat time.Time
	lastEvent     time.Time
}

type counters struct {
	mu                  sync.Mutex
	decisions           int64
	allowed             int64
	refused             int64
	unavailable         int64
	undischargeable     int64
	pulls               int64
	pullsChanged        int64
	pullFailures        int64
	pullsRefused        int64
	pullsDeferred       int64
	heartbeats          int64
	heartbeatFailures   int64
	registrations       int64
	eventsReceived      int64
	eventsIgnored       int64
	permitCacheHits     int64
	decisionMicrosTotal int64
	decisionMicrosMax   int64
}

// Create validates config, reads the assertion key and the trust anchors,
// and sends nothing.
func Create(config *PepConfig) (*Pep, error) {
	if config == nil {
		return nil, NewPepException("config", "pep must be an object")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	client, err := NewHTTPClient(config.TLSCA, time.Duration(config.TimeoutMS)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	credential, err := NewCredential(config, client)
	if err != nil {
		return nil, err
	}
	pep := &Pep{
		config: config, credential: credential, records: NewRecords(RandomID()),
		problems:     map[string]string{},
		permits:      newPermitCache(int(config.PermitCacheMaxEntries), time.Duration(config.PermitCacheMS)*time.Millisecond),
		subjectRoots: map[string]bool{},
	}
	if config.Signals {
		pep.eventStream = EventStreamDown
	} else {
		pep.eventStream = EventStreamNone
	}
	pep.wakeCond = sync.NewCond(&pep.wakeMu)
	return pep, nil
}

// Config is the configuration Create was given.
func (p *Pep) Config() *PepConfig { return p.config }

// KeyThumbprint is the RFC 7638 thumbprint of the assertion key.
func (p *Pep) KeyThumbprint() string { return p.credential.Thumbprint() }

// ReloadKey re-reads the assertion key when its file changed.
func (p *Pep) ReloadKey() (bool, error) { return p.credential.ReloadKey() }

// Start registers, pulls, and then keeps the heartbeat, the poll and the
// decision records going. A second call while it is running does nothing.
func (p *Pep) Start() error {
	p.workerMu.Lock()
	defer p.workerMu.Unlock()
	if p.running {
		return nil
	}
	p.wakeMu.Lock()
	p.wakeStop = false
	p.wakeMu.Unlock()
	p.timingMu.Lock()
	p.timing.started = time.Now()
	p.timingMu.Unlock()
	p.register()
	p.pull()
	p.running = true
	var wg sync.WaitGroup
	wg.Add(1)
	p.worker = &wg
	go func() {
		defer wg.Done()
		p.run()
	}()
	return nil
}

// Stop ends the background loop and ships the queued records once more.
// It holds the lifecycle lock until the loop has ended: a Start that ran
// between the stop signal and the loop seeing it cleared the signal, and
// this Stop then waited for ever.
func (p *Pep) Stop() {
	p.workerMu.Lock()
	defer p.workerMu.Unlock()
	worker := p.worker
	running := p.running
	p.worker = nil
	p.running = false
	if !running || worker == nil {
		return
	}
	p.wakeMu.Lock()
	p.wakeStop = true
	p.wakeCond.Broadcast()
	p.wakeMu.Unlock()
	worker.Wait()
}

// Close is Stop.
func (p *Pep) Close() { p.Stop() }

// Decide answers one access. A failure of the PEP is a Deny-shaped
// Unavailable, never a Permit, and never an error.
func (p *Pep) Decide(subject Subject, access Access) Decision {
	began := time.Now()
	decision := Guarded(func() Decision {
		if p.config.Mode == ModeCentral {
			return p.decideCentral(subject, access)
		}
		return p.decideLocal(subject, access)
	}, func(why string) { p.note("decide", why) })
	micros := time.Since(began).Microseconds()
	if micros < 0 {
		micros = 1<<63 - 1
	}
	p.counters.addMicros(micros)
	p.counters.inc(&p.counters.decisions)
	switch decision.Kind() {
	case KindPermit:
		p.counters.inc(&p.counters.allowed)
	case KindDeny:
		p.counters.inc(&p.counters.refused)
	default:
		p.counters.inc(&p.counters.unavailable)
	}
	return decision
}

// OnPolicyEvent records a verified pep-policies-changed event. An event
// for another PEP is ignored. The permit cache is cleared and a pull is due.
func (p *Pep) OnPolicyEvent(payload Node) bool {
	if payload.IsObject() {
		if pep, ok := payload.Obj.Get("pep"); ok && pep.IsText() && pep.Str != p.config.Name {
			p.counters.inc(&p.counters.eventsIgnored)
			return false
		}
	}
	p.counters.inc(&p.counters.eventsReceived)
	p.timingMu.Lock()
	p.timing.lastEvent = time.Now()
	p.timingMu.Unlock()
	p.clearPermits()
	p.wakeMu.Lock()
	p.wakePull = true
	p.wakeCond.Broadcast()
	p.wakeMu.Unlock()
	return true
}

// SetEventStream reports the host's signal stream. Nil is none.
func (p *Pep) SetEventStream(state *EventStream) {
	p.streamMu.Lock()
	if state == nil {
		p.eventStream = EventStreamNone
	} else {
		p.eventStream = *state
	}
	p.streamMu.Unlock()
}

// PullNow pulls at once and reports a failure. A 503
// temporarily_unavailable (the service is numbering a change) keeps the set
// held and is not an error.
func (p *Pep) PullNow() error {
	_, err := p.pullCounted()
	return err
}

// Status is what the PEP is doing. It holds no secret.
func (p *Pep) Status() Status {
	p.workerMu.Lock()
	running := p.running
	p.workerMu.Unlock()
	p.heldMu.Lock()
	current := p.held
	p.heldMu.Unlock()
	holds := current != nil
	policyCount := 0
	syncToken := ""
	var policyRevision *int64
	var catalogue string
	var catalogueProperties int
	if current != nil {
		policyCount = current.Policies.Len()
		syncToken = current.PolicyToken
		if current.Revision != nil {
			revision := *current.Revision
			policyRevision = &revision
		}
		catalogue = current.CatalogueToken
		roots := map[string]bool{}
		if current.Catalogue != nil {
			for _, row := range current.Catalogue.Rows {
				if row.Object == "subject" {
					roots[RootOf(row.Property)] = true
				}
			}
		}
		catalogueProperties = len(roots)
	} else {
		p.rootsMu.Lock()
		catalogue = p.catalogueToken
		catalogueProperties = len(p.subjectRoots)
		p.rootsMu.Unlock()
	}
	decisions := p.counters.get(&p.counters.decisions)
	shipped, dropped := p.records.Counts()
	status := Status{
		Name: p.config.Name, Mode: p.config.Mode, Application: p.config.Application,
		Running: running, HoldsPolicy: holds, PolicyCount: policyCount, SyncToken: syncToken,
		PolicyRevision: policyRevision,
		Decisions:      decisions, Allowed: p.counters.get(&p.counters.allowed),
		Refused: p.counters.get(&p.counters.refused), Unavailable: p.counters.get(&p.counters.unavailable),
		Undischargeable: p.counters.get(&p.counters.undischargeable), RecordsQueued: p.records.Queued(),
		KeyThumbprint: p.credential.Thumbprint(), PDPURL: p.config.Base(), ProtocolVersion: ProtocolVersion,
		CatalogueToken: catalogue, CatalogueSubjectProperties: catalogueProperties,
		Pulls: p.counters.get(&p.counters.pulls), PullsChanged: p.counters.get(&p.counters.pullsChanged),
		PullFailures:  p.counters.get(&p.counters.pullFailures),
		PullsRefused:  p.counters.get(&p.counters.pullsRefused),
		PullsDeferred: p.counters.get(&p.counters.pullsDeferred), Heartbeats: p.counters.get(&p.counters.heartbeats),
		HeartbeatFailures: p.counters.get(&p.counters.heartbeatFailures),
		Registrations:     p.counters.get(&p.counters.registrations),
		EventsReceived:    p.counters.get(&p.counters.eventsReceived),
		EventsIgnored:     p.counters.get(&p.counters.eventsIgnored),
		RecordsShipped:    shipped, RecordsDropped: dropped,
		PermitCacheHits: p.counters.get(&p.counters.permitCacheHits),
	}
	p.flagsMu.Lock()
	status.Registered = p.registered
	p.flagsMu.Unlock()
	p.problemsMu.Lock()
	status.LastError = joinProblems(p.problems)
	p.problemsMu.Unlock()
	p.streamMu.Lock()
	status.EventStream = p.eventStream
	p.streamMu.Unlock()
	now := time.Now()
	p.timingMu.Lock()
	status.Uptime = since(p.timing.started, now)
	status.SincePolicyUpdate = since(p.timing.lastChange, now)
	status.SinceLastPull = since(p.timing.lastPull, now)
	if running {
		status.UntilNextPull = until(p.timing.nextPull, now)
		status.UntilNextHeartbeat = until(p.timing.nextHeartbeat, now)
	}
	status.SinceLastHeartbeat = since(p.timing.lastHeartbeat, now)
	status.SinceLastEvent = since(p.timing.lastEvent, now)
	p.timingMu.Unlock()
	status.PermitCacheEntries = p.permits.len()
	total := p.counters.get(&p.counters.decisionMicrosTotal)
	if decisions == 0 {
		status.MeanDecisionMicros = 0
	} else {
		status.MeanDecisionMicros = total / decisions
	}
	status.MaxDecisionMicros = p.counters.get(&p.counters.decisionMicrosMax)
	return status
}

func (p *Pep) run() {
	now := time.Now()
	nextHeartbeat := now
	nextRecords := now.Add(recordsEvery)
	nextKey := now.Add(keyCheckEvery)
	nextRegister := now
	registerRetry := registerFirst
	registerRetryMax := time.Duration(p.config.HeartbeatIntervalMS) * time.Millisecond
	if registerRetryMax < registerFirst {
		registerRetryMax = registerFirst
	}
	nextPull := now.Add(p.pollPeriod())
	for {
		stop, pullAsked := p.waitTick()
		if stop {
			break
		}
		now = time.Now()
		if !now.Before(nextKey) {
			nextKey = now.Add(keyCheckEvery)
			if _, err := p.credential.ReloadKey(); err != nil {
				p.note("key", "the assertion key: "+err.Error())
			} else {
				p.note("key", "")
			}
		}
		p.flagsMu.Lock()
		registered := p.registered
		p.flagsMu.Unlock()
		if !registered && !now.Before(nextRegister) {
			p.register()
			p.flagsMu.Lock()
			registered = p.registered
			p.flagsMu.Unlock()
			if registered {
				registerRetry = registerFirst
			} else {
				nextRegister = now.Add(registerRetry)
				registerRetry *= 2
				if registerRetry > registerRetryMax {
					registerRetry = registerRetryMax
				}
			}
		}
		period := p.pollPeriod()
		if nextPull.After(now.Add(period)) {
			nextPull = now.Add(period)
		}
		pullDue := pullAsked || !now.Before(nextPull)
		if !now.Before(nextHeartbeat) {
			nextHeartbeat = now.Add(time.Duration(p.config.HeartbeatIntervalMS) * time.Millisecond)
			if p.heartbeat() {
				pullDue = true
			}
		}
		if pullDue {
			period := p.pollPeriod()
			nextPull = time.Now().Add(period)
			// The service is numbering a change: ask again after its
			// Retry-After when that is sooner than the next scheduled pull,
			// and never sooner than a tick.
			if after := p.pull(); after > 0 {
				if after < tickEvery {
					after = tickEvery
				}
				if after < period {
					nextPull = time.Now().Add(after)
				}
			}
		}
		if p.config.PermitCacheMS > 0 {
			p.permits.sweep(now)
		}
		if !now.Before(nextRecords) {
			nextRecords = now.Add(recordsEvery)
			p.shipRecords()
		}
		p.timingMu.Lock()
		p.timing.nextPull = nextPull
		p.timing.nextHeartbeat = nextHeartbeat
		p.timingMu.Unlock()
	}
	p.shipRecords()
}

func (p *Pep) waitTick() (stop, pull bool) {
	p.wakeMu.Lock()
	defer p.wakeMu.Unlock()
	deadline := time.Now().Add(tickEvery)
	p.wakeTick = false
	timer := time.AfterFunc(time.Until(deadline), func() {
		p.wakeMu.Lock()
		p.wakeTick = true
		p.wakeCond.Broadcast()
		p.wakeMu.Unlock()
	})
	for !p.wakeStop && !p.wakePull && !p.wakeTick && time.Now().Before(deadline) {
		p.wakeCond.Wait()
	}
	timer.Stop()
	stop = p.wakeStop
	pull = p.wakePull
	p.wakePull = false
	p.wakeTick = false
	return stop, pull
}

func (p *Pep) pollPeriod() time.Duration {
	p.streamMu.Lock()
	state := p.eventStream
	p.streamMu.Unlock()
	millis := p.config.PollIntervalMS
	if state == EventStreamRequested {
		millis = p.config.FallbackPollMS
	}
	return time.Duration(millis) * time.Millisecond
}

func (p *Pep) caller() string {
	p.identityMu.Lock()
	defer p.identityMu.Unlock()
	if p.identity == "" {
		return p.config.Name
	}
	return p.identity
}

func (p *Pep) note(area, problem string) {
	p.problemsMu.Lock()
	defer p.problemsMu.Unlock()
	if problem == "" {
		delete(p.problems, area)
		return
	}
	p.problems[area] = problem
}

func (p *Pep) identityBody() *Object {
	body := NewObject()
	body.Set("name", StringNode(p.config.Name))
	body.Set("kind", StringNode("embedded"))
	body.Set("application", StringNode(p.config.Application))
	body.Set("mode", StringNode(p.config.Mode.AsString()))
	body.Set("protocolVersion", IntNode(ProtocolVersion))
	body.Set("version", StringNode(userAgent))
	return body
}

func (p *Pep) register() {
	rawURL := p.config.Base() + "/xacml/pep/register"
	answer, err := p.credential.Call(AudiencePEP, "POST", rawURL, "application/json", nil, JSONBody(ObjectNode(p.identityBody())))
	if err != nil {
		p.note("register", "registration: "+err.Error())
		return
	}
	if answer.Status == 200 || answer.Status == 201 {
		if json, ok := answer.JSON(); ok && json.IsObject() {
			if ident, ok := json.Obj.Get("identity"); ok && ident.IsText() && ident.Str != "" {
				p.identityMu.Lock()
				p.identity = ident.Str
				p.identityMu.Unlock()
			}
		}
		p.counters.inc(&p.counters.registrations)
		p.flagsMu.Lock()
		p.registered = true
		p.flagsMu.Unlock()
		p.note("register", "")
		return
	}
	json, _ := answer.JSON()
	errorCode := ""
	description := ""
	if json.IsObject() {
		errorCode = TextField(json, "error")
		description = TextField(json, "error_description")
	}
	p.note("register", "registration answered "+itoa(int64(answer.Status))+" "+errorCode+" "+description)
}

func (p *Pep) serviceFailed() {
	if p.config.Mode == ModeCentral && p.config.PermitCacheMS > 0 {
		p.flagsMu.Lock()
		p.serviceFailing = true
		p.flagsMu.Unlock()
		p.clearPermits()
	}
}

// clearPermits drops every cached Permit and starts a new generation, so
// an evaluation already in flight cannot cache its answer afterwards.
func (p *Pep) clearPermits() {
	p.permits.clear()
}

func (p *Pep) heartbeat() bool {
	rawURL := p.config.Base() + "/xacml/pep/heartbeat"
	body := p.identityBody()
	if p.config.Mode == ModeLocal {
		p.heldMu.Lock()
		held := p.held
		p.heldMu.Unlock()
		revision := NullNode()
		if held != nil {
			body.Set("syncToken", StringNode(held.PolicyToken))
			body.Set("policyCount", IntNode(int64(held.Policies.Len())))
			if held.Revision != nil {
				revision = IntNode(*held.Revision)
			}
		}
		// The revision held, on every heartbeat: with it the service counts
		// the PEP current only while it holds the current revision as well
		// as the current token. Null (nothing held, or a service that sends
		// no revisions) clears it, so the PEP is current by its token alone,
		// as before revisions.
		body.Set("policyRevision", revision)
	}
	body.Set("decisions", IntNode(p.counters.get(&p.counters.decisions)))
	body.Set("allowed", IntNode(p.counters.get(&p.counters.allowed)))
	body.Set("refused", IntNode(p.counters.get(&p.counters.refused)+p.counters.get(&p.counters.unavailable)))
	body.Set("undischargeable", IntNode(p.counters.get(&p.counters.undischargeable)))
	p.streamMu.Lock()
	body.Set("policyEvents", StringNode(p.eventStream.AsString()))
	p.streamMu.Unlock()
	answer, err := p.credential.Call(AudiencePEP, "POST", rawURL, "application/json", nil, JSONBody(ObjectNode(body)))
	if err != nil {
		p.counters.inc(&p.counters.heartbeatFailures)
		p.serviceFailed()
		p.note("heartbeat", "the heartbeat: "+err.Error())
		return false
	}
	if answer.Status == 200 {
		p.counters.inc(&p.counters.heartbeats)
		p.timingMu.Lock()
		p.timing.lastHeartbeat = time.Now()
		p.timingMu.Unlock()
		p.note("heartbeat", "")
		json, ok := answer.JSON()
		current, present := Node{}, false
		if ok && json.IsObject() {
			current, present = json.Obj.Get("current")
		}
		return present && current.IsBool() && !current.Bool
	}
	p.counters.inc(&p.counters.heartbeatFailures)
	if answer.Status == 404 {
		p.flagsMu.Lock()
		p.registered = false
		p.flagsMu.Unlock()
		return false
	}
	p.serviceFailed()
	p.note("heartbeat", "the heartbeat answered "+itoa(int64(answer.Status)))
	return false
}

// pullDone is what one pull did, for the worker and the counters.
type pullDone struct {
	changed  bool
	deferred bool
	after    time.Duration
}

// pullResult is local mode's policies and catalogue, or central mode's
// catalogue alone.
//
// The revision check and the install are one step: pullMu is held from
// reading what is held, through the pull and its check against that
// (PullSet), to the install, so of two pulls finishing in either order (a
// poll and an event's pull) the PEP ends on the newer set.
func (p *Pep) pullResult() (pullDone, error) {
	p.pullMu.Lock()
	defer p.pullMu.Unlock()
	if p.config.Mode == ModeLocal {
		p.heldMu.Lock()
		current := p.held
		p.heldMu.Unlock()
		fresh, err := pullSet(p.credential, p.config.Base(), p.config.Name, current, &p.streak)
		if err != nil {
			return pullDone{}, err
		}
		if fresh.Deferred {
			return pullDone{deferred: true, after: fresh.RetryAfter}, nil
		}
		p.logRegression(current, fresh)
		if fresh.Refused != nil {
			p.counters.inc(&p.counters.pullsRefused)
			// An older set is a node a moment behind: expected, and not a
			// problem to report. An older document is reported until a set
			// is installed.
			if fresh.Refused.Kind != RefusedOlder {
				p.note("revision", fresh.Refused.Message)
			}
		}
		if fresh.Held != nil {
			p.heldMu.Lock()
			p.held = fresh.Held
			p.heldMu.Unlock()
		}
		if fresh.Changed && fresh.Refused == nil {
			p.note("revision", "")
		}
		return pullDone{changed: fresh.Changed}, nil
	}
	p.rootsMu.Lock()
	token := p.catalogueToken
	p.rootsMu.Unlock()
	fresh, err := PullSubjectRoots(p.credential, p.config.Base(), token)
	if err != nil {
		return pullDone{}, err
	}
	if fresh != nil {
		p.rootsMu.Lock()
		p.catalogueToken = fresh.Token
		p.subjectRoots = fresh.Roots
		p.rootsMu.Unlock()
	}
	return pullDone{changed: fresh != nil}, nil
}

// logRegression says, at warn and once per state change, that the PEP
// started refusing a lower revision (under a given token), and that it
// adopted one. A refusal repeated on the next poll is not said again.
func (p *Pep) logRegression(held *Held, fresh *PullResult) {
	heldRevision := "none"
	if held != nil && held.Revision != nil {
		heldRevision = itoa(*held.Revision)
	}
	switch {
	case fresh.Adopted || fresh.Lowered:
		adopted := "none"
		if fresh.Held != nil && fresh.Held.Revision != nil {
			adopted = itoa(*fresh.Held.Revision)
		}
		slog.Warn("iya-pep: the policy revision went down and was adopted",
			"pep", p.config.Name, "held", heldRevision, "adopted", adopted,
			"why", "the service's revision went down (a restore from backup, or a memory store restarted)")
	case fresh.Agreeing == 1:
		refused := "a 304 named a lower Policy-Revision than the one held"
		if fresh.Refused != nil {
			refused = fresh.Refused.Message
		}
		slog.Warn("iya-pep: refusing an older policy revision",
			"pep", p.config.Name, "held", heldRevision, "refused", refused,
			"adoptAfter", RegressionAgreements)
	}
}

func (p *Pep) pullCounted() (pullDone, error) {
	done, err := p.pullResult()
	if err != nil {
		p.counters.inc(&p.counters.pullFailures)
		return done, err
	}
	if done.deferred {
		p.counters.inc(&p.counters.pullsDeferred)
		return done, nil
	}
	now := time.Now()
	p.counters.inc(&p.counters.pulls)
	p.timingMu.Lock()
	p.timing.lastPull = now
	if done.changed {
		p.counters.inc(&p.counters.pullsChanged)
		p.timing.lastChange = now
	}
	p.timingMu.Unlock()
	return done, nil
}

// pull is one pull, its problem noted. It returns the service's
// Retry-After when the pull was deferred (503 temporarily_unavailable),
// which is not a problem: the held set is kept.
func (p *Pep) pull() time.Duration {
	done, err := p.pullCounted()
	if err != nil {
		p.note("pull", "the pull: "+err.Error())
		return 0
	}
	if done.deferred {
		return done.after
	}
	p.note("pull", "")
	return 0
}

func (p *Pep) shipRecords() {
	if p.records.Queued() == 0 {
		return
	}
	rawURL := p.config.Base() + "/admin-api/pep-audit"
	if _, err := p.records.Ship(p.credential, rawURL); err != nil {
		p.note("records", "the decision records: "+err.Error())
		return
	}
	p.note("records", "")
}

func (p *Pep) decideCentral(subject Subject, access Access) Decision {
	p.rootsMu.Lock()
	roots := map[string]bool{}
	for key := range p.subjectRoots {
		roots[key] = true
	}
	p.rootsMu.Unlock()
	body := EvaluationBody(declaredOnly(subject, roots), access, p.config.Application, p.config.SupportedObligations)
	cacheFor := p.config.PermitCacheMS
	cacheKey := MustDump(ObjectNode(body))
	p.flagsMu.Lock()
	failing := p.serviceFailing
	p.flagsMu.Unlock()
	generation := p.permits.currentGeneration()
	if cacheFor > 0 && !failing {
		if cached, ok := p.permits.get(cacheKey, time.Now()); ok {
			p.counters.inc(&p.counters.permitCacheHits)
			return cached
		}
	}
	rawURL := p.config.Base() + "/access/v1/evaluation"
	answer, err := p.credential.Call(AudienceAccess, "POST", rawURL, "application/json", nil, JSONBody(ObjectNode(body)))
	if err != nil {
		p.serviceFailed()
		return Unavailable("the service could not be asked: " + err.Error())
	}
	json, ok := answer.JSON()
	if !ok || !json.IsObject() {
		json = ObjectNode(NewObject())
	}
	said, _ := json.Obj.Get("decision")
	var decision Decision
	switch {
	case answer.Status == 200 && said.IsBool() && said.Bool:
		var obligations, advice []Obligation
		if context, ok := json.Obj.Get("context"); ok && context.IsObject() {
			if listed, ok := context.Obj.Get("obligations"); ok && listed.IsArray() {
				for _, item := range listed.Arr {
					if obligation, ok := ObligationFrom(item); ok {
						obligations = append(obligations, obligation)
					}
				}
			}
			if listed, ok := context.Obj.Get("advice"); ok && listed.IsArray() {
				for _, item := range listed.Arr {
					if obligation, ok := AdviceFrom(item); ok {
						advice = append(advice, obligation)
					}
				}
			}
		}
		decision = Permit(obligations, advice)
	case answer.Status == 200 && said.IsBool():
		if context, ok := json.Obj.Get("context"); ok && context.IsObject() {
			if listed, ok := context.Obj.Get("undischargeable_obligations"); ok && listed.IsArray() && len(listed.Arr) > 0 {
				p.counters.inc(&p.counters.undischargeable)
			}
		}
		if why := reasonOf(json); why != "" {
			decision = Deny(why)
		} else {
			decision = Deny("the service denied the access")
		}
	case answer.Status == 400:
		errorCode := textOr(json, "error", "code")
		description := textOr(json, "error_description", "message")
		decision = Deny(stringsTrimRight("the service refused the evaluation: " + errorCode + " " + description))
	default:
		p.serviceFailed()
		decision = Unavailable("the service answered " + itoa(int64(answer.Status)) + " to the evaluation")
	}
	if decision.Kind() != KindUnavailable {
		p.flagsMu.Lock()
		p.serviceFailing = false
		p.flagsMu.Unlock()
	}
	if cacheFor > 0 && decision.IsPermit() {
		p.permits.put(cacheKey, generation, decision, time.Now())
	}
	return decision
}

func (p *Pep) decideLocal(subject Subject, access Access) Decision {
	p.heldMu.Lock()
	current := p.held
	p.heldMu.Unlock()
	if current == nil {
		return Unavailable("no policy is held yet")
	}
	roots := map[string]bool{}
	if current.Catalogue != nil {
		for _, row := range current.Catalogue.Rows {
			if row.Object == "subject" {
				roots[RootOf(row.Property)] = true
			}
		}
	}
	body := EvaluationBody(declaredOnly(subject, roots), access, p.config.Application, p.config.SupportedObligations)
	fga := false
	if current.Catalogue != nil {
		fga = containsStr(current.Catalogue.FGAApplications, p.config.Application)
	}
	trusted := Trusted{Realm: p.config.Realm(), Caller: p.caller(), Application: p.config.Application, FGA: fga}
	decision, outcome := DecideLocal(p.credential, p.config.Base(), current, body, trusted, subject.ID, subject.Kind == "application", time.Now().UTC())
	if outcome != nil {
		if len(outcome.Undischargeable) > 0 {
			p.counters.inc(&p.counters.undischargeable)
		}
		if p.config.DecisionRecords {
			record := NewObject()
			record.Set("kind", StringNode("authzen"))
			record.Set("endpoint", StringNode("evaluation"))
			record.Set("decision", StringNode(outcome.XACMLDecision.String()))
			record.Set("allowed", BoolNode(decision.IsPermit()))
			record.Set("fault", BoolNode(outcome.Fault))
			record.Set("subject", StringNode(subject.ID))
			record.Set("subjectType", StringNode(subject.Kind))
			record.Set("resource", StringNode(access.ResourceType+":"+access.ResourceID))
			record.Set("action", StringNode(access.Action))
			record.Set("application", StringNode(p.config.Application))
			record.Set("caller", StringNode(p.config.Name))
			record.Set("bias", StringNode("deny-biased"))
			record.Set("why", StringNode(outcome.Why))
			record.Set("discharged", StringsNode(outcome.Discharged))
			record.Set("undischargeable", StringsNode(outcome.Undischargeable))
			p.records.Push(record)
		}
	}
	return decision
}

// Guarded runs decide. A panic becomes Unavailable and is handed to note.
func Guarded(decide func() Decision, note func(string)) (decision Decision) {
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		what := fmt.Sprint(rec)
		if what == "" {
			what = "a panic"
		}
		why := "the PEP failed while deciding: " + what
		if note != nil {
			note(why)
		}
		decision = Unavailable(why)
	}()
	return decide()
}

func declaredOnly(subject Subject, roots map[string]bool) Subject {
	out := Subject{Kind: subject.Kind, ID: subject.ID, Properties: NewObject()}
	if subject.Properties != nil && roots != nil {
		for _, key := range subject.Properties.Keys {
			if roots[key] {
				out.Properties.Set(key, subject.Properties.Vals[key].Copy())
			}
		}
	}
	return out
}

func reasonOf(json Node) string {
	if !json.IsObject() {
		return ""
	}
	context, ok := json.Obj.Get("context")
	if !ok || !context.IsObject() {
		return ""
	}
	for _, key := range []string{"reason_admin", "reason_user"} {
		value, present := context.Obj.Get(key)
		if !present || value.IsNull() {
			continue
		}
		if value.IsText() && value.Str != "" {
			return value.Str
		}
		if value.IsObject() {
			for _, itemKey := range value.Obj.Keys {
				item := value.Obj.Vals[itemKey]
				if item.IsText() {
					return item.Str
				}
			}
		}
	}
	return ""
}

func textOr(json Node, first, second string) string {
	if text := TextField(json, first); text != "" {
		return text
	}
	return TextField(json, second)
}

func stringsTrimRight(text string) string {
	end := len(text)
	for end > 0 && text[end-1] == ' ' {
		end--
	}
	return text[:end]
}

func since(at, now time.Time) *int64 {
	if at.IsZero() {
		return nil
	}
	delta := now.Sub(at).Milliseconds()
	if delta < 0 {
		delta = 0
	}
	return &delta
}

func until(at, now time.Time) *int64 {
	if at.IsZero() {
		return nil
	}
	delta := at.Sub(now).Milliseconds()
	if delta < 0 {
		delta = 0
	}
	return &delta
}

func joinProblems(problems map[string]string) string {
	if len(problems) == 0 {
		return ""
	}
	keys := make([]string, 0, len(problems))
	for key := range problems {
		keys = append(keys, key)
	}
	sortStrings(keys)
	parts := make([]string, len(keys))
	for i, key := range keys {
		parts[i] = problems[key]
	}
	out := parts[0]
	for _, part := range parts[1:] {
		out += "; " + part
	}
	return out
}

func sortStrings(keys []string) {
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
}

func (c *counters) inc(field *int64) {
	c.mu.Lock()
	*field++
	c.mu.Unlock()
}

func (c *counters) get(field *int64) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return *field
}

func (c *counters) addMicros(micros int64) {
	c.mu.Lock()
	c.decisionMicrosTotal += micros
	if micros > c.decisionMicrosMax {
		c.decisionMicrosMax = micros
	}
	c.mu.Unlock()
}
