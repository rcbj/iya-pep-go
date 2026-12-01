// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Policy revisions in local mode (iya-sts#2352), against the stub PDP: an
// older set is never installed (an equal one under a new token is), a
// document never goes backwards, a 304 raises the revision held and never
// lowers it, the heartbeat reports it, a 503 temporarily_unavailable keeps
// the set held, and a service that sends no revisions is followed by its
// token as before. Two pulls racing on revisions N and N-1 are in
// concurrency_test.go.

import (
	"strings"
	"testing"
	"time"
)

// revisionedOrders is the orders policy, read permitted or not, at a
// document revision (zero: none sent).
func revisionedOrders(readAllowed bool, revision int64) map[string]any {
	row := ordersPolicy(readAllowed)
	if revision > 0 {
		row["revision"] = revision
	}
	return row
}

// revisionedSet is a scripted 200 for the policy pull.
func revisionedSet(token string, revision int64, row map[string]any) scripted {
	return scripted{
		status: 200,
		body: map[string]any{
			"syncToken": token, "revision": revision, "root": "orders",
			"policies": []any{row}, "withheld": []any{}, "note": "",
		},
		headers: map[string]string{"ETag": `"` + token + `"`, "Policy-Revision": itoa(revision)},
	}
}

func temporarilyUnavailable(after string) scripted {
	return scripted{
		status: 503,
		body: map[string]any{
			"error": "temporarily_unavailable", "error_description": "the policy revision is being assigned",
		},
		headers: map[string]string{"Retry-After": after},
	}
}

// stubAt5 is a stub at revision 5, holding read permitted under token p5.
func stubAt5(t *testing.T) *stub {
	t.Helper()
	s := localStub(t)
	s.update(func(sc *script) {
		sc.policies = []any{revisionedOrders(true, 5)}
		sc.policyToken = "p5"
		sc.policyRevision = 5
	})
	return s
}

func revisionPep(t *testing.T, s *stub, tag string) *Pep {
	t.Helper()
	cfg := localConfig(t, s.base, tag)
	cfg.HeartbeatIntervalMS = 60000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	return p
}

func mustPull(t *testing.T, p *Pep) {
	t.Helper()
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
}

func revisionOfStatus(status Status) int64 {
	if status.PolicyRevision == nil {
		return -1
	}
	return *status.PolicyRevision
}

func TestAnOlderRevisionAfterANewerOneIsRefusedAndTheHeldSetKept(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-older")
	mustPull(t, p)
	// A node a moment behind answers revision 4: discarded, not an error.
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, revisionedSet("p4", 4, revisionedOrders(false, 4)))
	})
	mustPull(t, p)
	if token := p.Status().SyncToken; token != "p5" {
		t.Fatalf("the older set was installed: held %q", token)
	}
	if !p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("the older set decides")
	}
	if problem := p.Status().LastError; problem != "" {
		t.Fatalf("an older set is expected, not a problem: %q", problem)
	}
}

func TestAnOlderRevisionLeavesTheRevisionHeldAndIsCounted(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-older-count")
	mustPull(t, p)
	if got := revisionOfStatus(p.Status()); got != 5 {
		t.Fatalf("revision %d, want 5", got)
	}
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, revisionedSet("p4", 4, revisionedOrders(false, 4)))
	})
	mustPull(t, p)
	status := p.Status()
	if revisionOfStatus(status) != 5 || status.PullsRefused != 1 || status.PullsChanged != 1 {
		t.Fatalf("revision %d, refused %d, changed %d", revisionOfStatus(status), status.PullsRefused, status.PullsChanged)
	}
}

// A change that decides nothing (a description, an orphan mark) moves the
// token and not the revision: the PEP adopts the new token, or it would
// never be current again.
func TestTheSameRevisionUnderAnotherTokenIsInstalled(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-same")
	mustPull(t, p)
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, revisionedSet("p5-described", 5, revisionedOrders(false, 5)))
	})
	mustPull(t, p)
	status := p.Status()
	if status.SyncToken != "p5-described" || revisionOfStatus(status) != 5 || status.PullsRefused != 0 || status.LastError != "" {
		t.Fatalf("held %q at %d, refused %d, problem %q",
			status.SyncToken, revisionOfStatus(status), status.PullsRefused, status.LastError)
	}
	if p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("the set installed at the same revision does not decide")
	}
}

func TestADocumentNeverGoesBackwards(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-doc")
	mustPull(t, p)
	// A newer repository revision, but the policy held at 5 is sent at 3.
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, revisionedSet("p7", 7, revisionedOrders(false, 3)))
	})
	mustPull(t, p)
	status := p.Status()
	if status.SyncToken != "p5" || revisionOfStatus(status) != 5 || !p.Decide(alice(""), read42()).IsPermit() {
		t.Fatalf("held %q at %d", status.SyncToken, revisionOfStatus(status))
	}
	if !strings.Contains(status.LastError, "policy orders is at revision 3") {
		t.Fatalf("not reported: %q", status.LastError)
	}
}

func TestA304RaisesTheRevisionHeldAndNeverLowersIt(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-304")
	mustPull(t, p)
	// A change outside the application's policies: the scope's token is
	// unchanged (304), and the repository's revision rose.
	s.update(func(sc *script) { sc.policyRevision = 8 })
	mustPull(t, p)
	status := p.Status()
	if status.SyncToken != "p5" || revisionOfStatus(status) != 8 {
		t.Fatalf("held %q at %d, want p5 at 8", status.SyncToken, revisionOfStatus(status))
	}
	if status.PullsChanged != 1 {
		t.Fatalf("a raised revision is not a new set: %d changed", status.PullsChanged)
	}
	// A node behind answers 304 at 6: the revision held stays 8.
	s.update(func(sc *script) { sc.policyRevision = 6 })
	mustPull(t, p)
	if got := revisionOfStatus(p.Status()); got != 8 {
		t.Fatalf("lowered to %d", got)
	}
	// And a set at 7 is now older than the one held.
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, revisionedSet("p7", 7, revisionedOrders(false, 7)))
	})
	mustPull(t, p)
	if p.Status().SyncToken != "p5" || !p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("a set older than the raised revision was installed")
	}
}

func lastBeatRevision(s *stub) (Node, bool) {
	beats := s.seenEnding("/xacml/pep/heartbeat")
	if len(beats) == 0 {
		return Node{}, false
	}
	beat := beats[len(beats)-1].json()
	if !beat.IsObject() {
		return Node{}, false
	}
	return beat.Obj.Get("policyRevision")
}

func TestTheHeartbeatReportsTheRevisionHeld(t *testing.T) {
	s := stubAt5(t)
	cfg := localConfig(t, s.base, "rev-beat")
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !s.waitUntil(5*time.Second, func() bool {
		value, ok := lastBeatRevision(s)
		n, _ := value.AsInt()
		return ok && n == 5
	}) {
		t.Fatal("the heartbeat did not report revision 5")
	}
	s.update(func(sc *script) { sc.policyRevision = 9 })
	mustPull(t, p)
	if !s.waitUntil(5*time.Second, func() bool {
		value, ok := lastBeatRevision(s)
		n, _ := value.AsInt()
		return ok && n == 9
	}) {
		t.Fatal("the heartbeat did not report revision 9")
	}
}

func TestAServiceWithoutRevisionsIsFollowedByItsTokenAsBefore(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "rev-none"))
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if !p.Decide(alice(""), read42()).IsPermit() || p.Status().PolicyRevision != nil {
		t.Fatal("the first set, with no revision")
	}
	if !s.waitUntil(5*time.Second, func() bool { return s.count("/xacml/pep/heartbeat") >= 1 }) {
		t.Fatal("no heartbeat")
	}
	value, ok := lastBeatRevision(s)
	if !ok || !value.IsNull() {
		t.Fatalf("no revision is held, so the heartbeat sends null: %v", MustDump(s.seenEnding("/xacml/pep/heartbeat")[0].json()))
	}
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(false)}
		sc.policyToken = "p2"
	})
	mustPull(t, p)
	if p.Status().SyncToken != "p2" || p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("the new token's set was not installed")
	}
}

func TestASetWithoutARevisionAfterOneWithIsInstalledByItsToken(t *testing.T) {
	// A cluster being upgraded: a node from before revisions answers. The
	// PEP follows its token, as it always has, and holds no revision, so a
	// node with revisions is followed again from there.
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-mixed")
	mustPull(t, p)
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, scripted{
			status: 200,
			body: map[string]any{
				"syncToken": "old-node", "root": "orders", "policies": []any{ordersPolicy(false)},
				"withheld": []any{}, "note": "",
			},
			headers: map[string]string{"ETag": `"old-node"`},
		})
	})
	mustPull(t, p)
	if status := p.Status(); status.SyncToken != "old-node" || status.PolicyRevision != nil {
		t.Fatalf("held %q at %d", status.SyncToken, revisionOfStatus(status))
	}
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, revisionedSet("p5", 5, revisionedOrders(true, 5)))
	})
	mustPull(t, p)
	if status := p.Status(); status.SyncToken != "p5" || revisionOfStatus(status) != 5 {
		t.Fatalf("held %q at %d", status.SyncToken, revisionOfStatus(status))
	}
}

func TestA503WithRetryAfterKeepsTheHeldSetAndIsNotAnError(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-503")
	mustPull(t, p)
	s.update(func(sc *script) { sc.policyAnswers = append(sc.policyAnswers, temporarilyUnavailable("1")) })
	mustPull(t, p)
	if p.Status().SyncToken != "p5" || !p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("the held set was not kept")
	}
	if problem := p.Status().LastError; problem != "" {
		t.Fatalf("a 503 is not a problem: %q", problem)
	}
}

func TestA503IsCountedAsDeferredNotFailed(t *testing.T) {
	s := stubAt5(t)
	p := revisionPep(t, s, "rev-503-count")
	mustPull(t, p)
	s.update(func(sc *script) { sc.policyAnswers = append(sc.policyAnswers, temporarilyUnavailable("1")) })
	mustPull(t, p)
	status := p.Status()
	if status.Pulls != 1 || status.PullsDeferred != 1 || status.PullFailures != 0 || revisionOfStatus(status) != 5 {
		t.Fatalf("pulls %d, deferred %d, failures %d, revision %d",
			status.Pulls, status.PullsDeferred, status.PullFailures, revisionOfStatus(status))
	}
}

func TestAfterA503TheWorkerPullsAgainAtRetryAfter(t *testing.T) {
	s := stubAt5(t)
	cfg := localConfig(t, s.base, "rev-503-retry")
	cfg.Signals = true
	cfg.HeartbeatIntervalMS = 60000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	// The fallback poll is five minutes away: only Retry-After can bring
	// the next pull this soon.
	requested := EventStreamRequested
	p.SetEventStream(&requested)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	s.update(func(sc *script) {
		sc.policyAnswers = append(sc.policyAnswers, temporarilyUnavailable("1"))
		sc.policies = []any{revisionedOrders(false, 6)}
		sc.policyToken = "p6"
		sc.policyRevision = 6
	})
	before := s.count("/xacml/pep/policies")
	if !p.OnPolicyEvent(ObjectNode(ObjectFromPairs("pep", testName))) {
		t.Fatal("the event was not acted on")
	}
	if !s.waitUntil(6*time.Second, func() bool { return p.Status().SyncToken == "p6" }) {
		t.Fatal("the pull was not made again after Retry-After")
	}
	if got := s.count("/xacml/pep/policies"); got != before+2 {
		t.Fatalf("%d pulls after the event, want the event's (503) and the retry", got-before)
	}
	if p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("the new set does not decide")
	}
}
