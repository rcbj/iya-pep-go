// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"strings"
	"testing"
	"time"

	"github.com/rcbj/iya-pep-go/engine"
)

func TestNothingIsPermittedBeforeTheFirstPull(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "l-before"))
	keep(t, p, s)
	decision := p.Decide(alice(""), onAction("read"))
	if decision.Kind() != KindUnavailable || !strings.Contains(decision.Why(), "no policy") {
		t.Fatal(decision.Why())
	}
	if s.count("/access/v1/evaluation") != 0 {
		t.Fatal("asked the service")
	}
}

func TestAPermitAndADenyAreDecidedInProcessAndRecorded(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "l-decide"))
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	pull := s.seenEnding("/xacml/pep/policies")[0]
	if !strings.Contains(pull.query, "scope=bound-application") || !strings.Contains(pull.query, "pep="+testName) {
		t.Fatal(pull.query)
	}
	pepGrants := 0
	for _, grant := range s.seenEnding("/oauth2/token") {
		if scope, _ := grant.form("scope"); scope == "xacml:pep" {
			pepGrants++
		}
	}
	if pepGrants != 1 {
		t.Fatal(pepGrants)
	}
	if !p.Decide(alice(""), onAction("read")).IsPermit() {
		t.Fatal("read")
	}
	if p.Decide(alice(""), onAction("write")).Kind() != KindDeny {
		t.Fatal("write")
	}
	if s.count("/access/v1/evaluation") != 0 {
		t.Fatal("central")
	}
	status := p.Status()
	if !status.HoldsPolicy || status.PolicyCount != 1 || status.SyncToken != "p1" {
		t.Fatalf("%v %d %s", status.HoldsPolicy, status.PolicyCount, status.SyncToken)
	}
	p.Stop()
	pushes := s.seenEnding("/admin-api/pep-audit")
	if len(pushes) != 1 {
		t.Fatal(len(pushes))
	}
	events, _ := pushes[0].json().Obj.Get("events")
	if !events.IsArray() || len(events.Arr) != 2 {
		t.Fatal(MustDump(pushes[0].json()))
	}
	first := events.Arr[0]
	second := events.Arr[1]
	seq, _ := first.Obj.Get("seq")
	kind, _ := first.Obj.Get("kind")
	allowed, _ := first.Obj.Get("allowed")
	denied, _ := second.Obj.Get("allowed")
	app, _ := first.Obj.Get("application")
	seqN, _ := seq.AsInt()
	if seqN != 1 || kind.Str != "authzen" || !allowed.Bool || denied.Bool || app.Str != testApp {
		t.Fatal(MustDump(first))
	}
	if _, ok := pushes[0].form("scope"); ok {
		t.Fatal("audit body is not a form")
	}
	audit := false
	for _, grant := range s.seenEnding("/oauth2/token") {
		if scope, _ := grant.form("scope"); scope == "xacml:pep-audit" {
			audit = true
		}
	}
	if !audit || p.Status().RecordsQueued != 0 {
		t.Fatal("records")
	}
}

func TestAClaimReachesThePolicyThroughTheCatalogue(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "l-claim"))
	keep(t, p, s)
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	if !p.Decide(alice("urn:example:mfa"), onAction("update")).IsPermit() {
		t.Fatal("mfa")
	}
	if p.Decide(alice("urn:example:pwd"), onAction("update")).IsPermit() || p.Decide(alice(""), onAction("update")).IsPermit() {
		t.Fatal("weaker")
	}
}

func TestThePIPIsAskedOnceForWhatTheRequestDoesNotCarry(t *testing.T) {
	s := localStub(t)
	s.update(func(sc *script) {
		sc.pipAnswer = `<PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="` +
			engine.AccessSubject + `"><Attribute AttributeId="urn:example:dept" IncludeInResult="false"><AttributeValue DataType="` +
			engine.StringURI + `">eng</AttributeValue></Attribute></Attributes></PIPResponse>`
	})
	p := mustCreate(t, localConfig(t, s.base, "l-pip"))
	keep(t, p, s)
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	if !p.Decide(alice("urn:example:mfa"), onAction("delete")).IsPermit() {
		t.Fatal("delete")
	}
	queries := s.seenEnding("/xacml/pip")
	if len(queries) != 1 || !strings.Contains(queries[0].body, ">alice<") || !strings.Contains(queries[0].body, "urn:example:dept") {
		t.Fatal(queries[0].body)
	}
	if strings.Contains(queries[0].body, `AttributeId="urn:example:acr" DataType`) {
		t.Fatal("asked for acr")
	}
	s.update(func(sc *script) { sc.pipAnswer = "" })
	if p.Decide(alice(""), onAction("delete")).IsPermit() {
		t.Fatal("empty pip")
	}
}

func TestASecondPullSendsTheTokensAndKeepsTheSetOn304(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "l-304"))
	keep(t, p, s)
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	pulls := s.seenEnding("/xacml/pep/policies")
	if len(pulls) != 2 || pulls[0].headerGet("If-None-Match") != "" || pulls[1].headerGet("If-None-Match") != `"p1"` {
		t.Fatal(pulls[1].headerGet("If-None-Match"))
	}
	if s.seenEnding("/xacml/pep/authzen-catalogue")[1].headerGet("If-None-Match") != `"c1"` {
		t.Fatal("catalogue")
	}
	if !p.Decide(alice(""), onAction("read")).IsPermit() {
		t.Fatal("kept")
	}
}

func TestTheEventMakesThePEPPullWithItsOwnToken(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "l-event")
	cfg.Signals = true
	p := mustCreate(t, cfg)
	keep(t, p, s)
	requested := EventStreamRequested
	p.SetEventStream(&requested)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !p.Decide(alice(""), onAction("read")).IsPermit() {
		t.Fatal("before")
	}
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(false)}
		sc.policyToken = "p2"
	})
	before := s.count("/xacml/pep/policies")
	other, _ := Load(`{"pep":"another-pep","changed":["policies"],"sync_token":"p2"}`)
	if p.OnPolicyEvent(other) {
		t.Fatal("other")
	}
	time.Sleep(1500 * time.Millisecond)
	if s.count("/xacml/pep/policies") != before {
		t.Fatal("pulled for another pep")
	}
	ours, _ := Load(`{"pep":"` + testName + `","changed":["policies"],"sync_token":"forged-token"}`)
	if !p.OnPolicyEvent(ours) {
		t.Fatal("ours")
	}
	if !s.waitUntil(5*time.Second, func() bool { return !p.Decide(alice(""), onAction("read")).IsPermit() }) {
		t.Fatal("still permitted")
	}
	if p.Status().SyncToken != "p2" {
		t.Fatal(p.Status().SyncToken)
	}
	pulls := s.seenEnding("/xacml/pep/policies")
	if !strings.HasPrefix(pulls[len(pulls)-1].headerGet("Authorization"), "DPoP tok-xacml:pep-") {
		t.Fatal(pulls[len(pulls)-1].headerGet("Authorization"))
	}
}

func TestWithoutASignalStreamThePEPPolls(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "l-poll")
	cfg.PollIntervalMS = 1000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !p.Decide(alice(""), onAction("read")).IsPermit() {
		t.Fatal("before")
	}
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(false)}
		sc.policyToken = "p2"
	})
	if !s.waitUntil(5*time.Second, func() bool { return !p.Decide(alice(""), onAction("read")).IsPermit() }) {
		t.Fatal("did not poll")
	}
}

func TestWithAStreamItWaitsForTheEventOrAHeartbeatSayingItIsStale(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "l-stale")
	cfg.Signals = true
	cfg.PollIntervalMS = 1000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	requested := EventStreamRequested
	p.SetEventStream(&requested)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(false)}
		sc.policyToken = "p2"
	})
	time.Sleep(2500 * time.Millisecond)
	if !p.Decide(alice(""), onAction("read")).IsPermit() {
		t.Fatal("polled while the stream was fresh")
	}
	s.update(func(sc *script) { sc.heartbeatCurrent = false })
	if !s.waitUntil(5*time.Second, func() bool { return !p.Decide(alice(""), onAction("read")).IsPermit() }) {
		t.Fatal("stale heartbeat did not pull")
	}
}

func TestASetThatDoesNotCompileKeepsTheOneHeld(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "l-broken"))
	keep(t, p, s)
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	s.update(func(sc *script) {
		broken := ordersPolicy(false)
		broken["document"] = "<Policy this is not xml"
		sc.policies = []any{broken}
		sc.policyToken = "p3"
	})
	err := p.PullNow()
	pe := asPep(err)
	if pe == nil || pe.Code() != "policy" {
		t.Fatal(err)
	}
	if !p.Decide(alice(""), onAction("read")).IsPermit() || p.Status().SyncToken != "p1" {
		t.Fatal(p.Status().SyncToken)
	}
}

func TestTheHeartbeatReportsWhatIsHeldAndTheStream(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "l-beat")
	cfg.Signals = true
	p := mustCreate(t, cfg)
	keep(t, p, s)
	requested := EventStreamRequested
	p.SetEventStream(&requested)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !s.waitUntil(5*time.Second, func() bool { return s.count("/xacml/pep/heartbeat") >= 1 }) {
		t.Fatal("no heartbeat")
	}
	beat := s.seenEnding("/xacml/pep/heartbeat")[0].json()
	mode, _ := beat.Obj.Get("mode")
	token, _ := beat.Obj.Get("syncToken")
	count, _ := beat.Obj.Get("policyCount")
	events, _ := beat.Obj.Get("policyEvents")
	n, _ := count.AsInt()
	if mode.Str != "local" || token.Str != "p1" || n != 1 || events.Str != "requested" {
		t.Fatal(MustDump(beat))
	}
	excluded := EventStreamExcluded
	p.SetEventStream(&excluded)
	if !s.waitUntil(5*time.Second, func() bool {
		beats := s.seenEnding("/xacml/pep/heartbeat")
		if len(beats) == 0 {
			return false
		}
		value, _ := beats[len(beats)-1].json().Obj.Get("policyEvents")
		return value.Str == "excluded"
	}) {
		t.Fatal("stream")
	}
}

func TestTheStatusReportsTimesCountersAndWhatIsHeld(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "l-status")
	cfg.Signals = true
	cfg.FallbackPollMS = 60000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	requested := EventStreamRequested
	p.SetEventStream(&requested)
	before := p.Status()
	if before.Uptime != nil || before.SinceLastPull != nil || before.UntilNextPull != nil {
		t.Fatal("before start")
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !s.waitUntil(5*time.Second, func() bool {
		status := p.Status()
		return status.UntilNextPull != nil && status.SinceLastHeartbeat != nil
	}) {
		t.Fatal("timing")
	}
	p.Decide(alice(""), onAction("read"))
	p.Decide(alice(""), onAction("write"))
	other, _ := Load(`{"pep":"another-pep"}`)
	ours, _ := Load(`{"pep":"` + testName + `"}`)
	p.OnPolicyEvent(other)
	p.OnPolicyEvent(ours)
	if !s.waitUntil(5*time.Second, func() bool { return p.Status().Pulls >= 2 }) {
		t.Fatal("pulls")
	}
	status := p.Status()
	if status.Uptime == nil || status.PolicyCount != 1 || status.Decisions != 2 || status.Allowed != 1 || status.Refused != 1 {
		t.Fatalf("counts %+v", status)
	}
	if status.PullsChanged != 1 || status.PullFailures != 0 || status.SincePolicyUpdate == nil || status.SinceLastPull == nil {
		t.Fatal("pull timing")
	}
	if *status.SinceLastPull > *status.SincePolicyUpdate {
		t.Fatal("since")
	}
	if status.UntilNextPull == nil || *status.UntilNextPull > 60000 || *status.UntilNextPull <= 50000 {
		t.Fatalf("until pull %v", status.UntilNextPull)
	}
	if status.UntilNextHeartbeat == nil || *status.UntilNextHeartbeat > 1000 {
		t.Fatalf("until beat %v", status.UntilNextHeartbeat)
	}
	if status.Heartbeats < 1 || status.Registrations != 1 || status.EventsReceived != 1 || status.EventsIgnored != 1 {
		t.Fatalf("events %d %d %d %d", status.Heartbeats, status.Registrations, status.EventsReceived, status.EventsIgnored)
	}
	if status.SinceLastEvent == nil || status.CatalogueToken != "c1" || status.CatalogueSubjectProperties != 1 {
		t.Fatal("catalogue")
	}
	if status.EventStream != EventStreamRequested || status.MaxDecisionMicros < status.MeanDecisionMicros || status.MeanDecisionMicros <= 0 {
		t.Fatalf("stream %s mean %d max %d", status.EventStream, status.MeanDecisionMicros, status.MaxDecisionMicros)
	}
	if status.PDPURL != s.base {
		t.Fatal(status.PDPURL)
	}
	p.Stop()
	if p.Status().UntilNextPull != nil {
		t.Fatal("stopped")
	}
}

func TestTheCallerFactIsTheDNTheRegistrationNamed(t *testing.T) {
	s := localStub(t)
	s.update(func(sc *script) { sc.policies = []any{callerPolicy(testIdentity)} })
	unregistered := mustCreate(t, localConfig(t, s.base, "l-caller-name"))
	p := mustCreate(t, localConfig(t, s.base, "l-caller-dn"))
	keep(t, p, s)
	t.Cleanup(unregistered.Stop)
	if err := unregistered.PullNow(); err != nil {
		t.Fatal(err)
	}
	if unregistered.Decide(alice(""), onAction("who")).IsPermit() {
		t.Fatal("name is not the dn")
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !p.Status().Registered || !p.Decide(alice(""), onAction("who")).IsPermit() {
		t.Fatal("registered caller")
	}
	s.update(func(sc *script) {
		sc.policies = []any{callerPolicy(testName)}
		sc.policyToken = "p-name"
	})
	if err := unregistered.PullNow(); err != nil {
		t.Fatal(err)
	}
	if !unregistered.Decide(alice(""), onAction("who")).IsPermit() {
		t.Fatal("name")
	}
}

func TestAStreamThatIsDownOrNotYetReportedMeansPolling(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "l-down")
	cfg.Signals = true
	cfg.PollIntervalMS = 1000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if p.Status().EventStream != EventStreamDown {
		t.Fatal(p.Status().EventStream)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !p.Decide(alice(""), onAction("read")).IsPermit() {
		t.Fatal("before")
	}
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(false)}
		sc.policyToken = "p2"
	})
	if !s.waitUntil(5*time.Second, func() bool { return !p.Decide(alice(""), onAction("read")).IsPermit() }) {
		t.Fatal("down did not poll")
	}
	requested := EventStreamRequested
	p.SetEventStream(&requested)
	time.Sleep(1500 * time.Millisecond)
	if p.Status().UntilNextPull == nil || *p.Status().UntilNextPull <= 10000 {
		t.Fatalf("fallback %v", p.Status().UntilNextPull)
	}
	down := EventStreamDown
	p.SetEventStream(&down)
	time.Sleep(1500 * time.Millisecond)
	if p.Status().UntilNextPull == nil || *p.Status().UntilNextPull > 1000 {
		t.Fatalf("shortened %v", p.Status().UntilNextPull)
	}
	found := false
	for _, beat := range s.seenEnding("/xacml/pep/heartbeat") {
		value, _ := beat.json().Obj.Get("policyEvents")
		if value.Str == "down" {
			found = true
		}
	}
	if !found {
		t.Fatal("no down heartbeat")
	}
}
