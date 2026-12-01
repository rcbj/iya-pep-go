// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// The concurrency suite. Every test here starts its goroutines together
// and repeats enough rounds for `go test -race` to see a data race, and
// each finishes in a few seconds. CI runs them with -race, with and
// without -tags iyapep.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cacheOrder is the cache's keys from most to least recently used.
func cacheOrder(c *permitCache) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, c.order.Len())
	for element := c.order.Front(); element != nil; element = element.Next() {
		out = append(out, element.Value.(*permitEntry).key)
	}
	return out
}

// release starts n goroutines at once and waits for them all.
func release(n int, body func(g int)) {
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer done.Done()
			ready.Done()
			<-gate
			body(g)
		}(g)
	}
	ready.Wait()
	close(gate)
	done.Wait()
}

// Local mode: 32 goroutines decide for subjects with and without MFA while
// policy events, pulls, status reads and stream changes race them. Every
// decision is for its own subject.
func TestConcurrencyParallelLocalDecidesKeepTheirOwnSubject(t *testing.T) {
	s := localStub(t)
	cfg := localConfig(t, s.base, "conc-local")
	cfg.DecisionRecords = true
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	var wrong int64
	release(33, func(g int) {
		if g == 32 {
			for i := 0; i < 50; i++ {
				ev, _ := Load(`{"pep":"` + testName + `"}`)
				p.OnPolicyEvent(ev)
				_ = p.PullNow()
				_ = p.Status()
				state := EventStreamDown
				if i%2 == 0 {
					state = EventStreamRequested
				}
				p.SetEventStream(&state)
			}
			return
		}
		for i := 0; i < 200; i++ {
			mfa := (g+i)%2 == 0
			acr := ""
			if mfa {
				acr = "urn:example:mfa"
			}
			if p.Decide(alice(acr), onAction("update")).IsPermit() != mfa {
				atomic.AddInt64(&wrong, 1)
			}
		}
	})
	if wrong != 0 {
		t.Fatalf("%d decisions were for the wrong subject", wrong)
	}
}

// subjectFront answers a central evaluation by subject: alice is
// permitted and everybody else denied.
func subjectFront(t *testing.T, s *stub) *httptest.Server {
	t.Helper()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/access/v1/evaluation") && r.Header.Get("DPoP") != "" {
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(string(raw), `"alice"`) {
				_, _ = w.Write([]byte(`{"decision":true}`))
			} else {
				_, _ = w.Write([]byte(`{"decision":false}`))
			}
			return
		}
		s.handle(w, r)
	}))
	t.Cleanup(front.Close)
	return front
}

// Central mode with the Permit cache: alice's cached Permit is never
// answered for bob, under 32 goroutines and policy events between them.
func TestConcurrencyCentralPermitCacheNeverCrossesSubjects(t *testing.T) {
	s := newStub(t)
	front := subjectFront(t, s)
	cfg := centralConfig(t, front.URL+"/realm/"+testRealm, "conc-central")
	cfg.PermitCacheMS = 30000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	var wrong int64
	release(32, func(g int) {
		for i := 0; i < 100; i++ {
			isAlice := (g+i)%2 == 0
			who := "bob"
			if isAlice {
				who = "alice"
			}
			if p.Decide(Subject{}.User(who, NewObject()), read42()).IsPermit() != isAlice {
				atomic.AddInt64(&wrong, 1)
			}
			if i%10 == 0 {
				ev, _ := Load(`{"pep":"` + testName + `"}`)
				p.OnPolicyEvent(ev)
			}
		}
	})
	if wrong != 0 {
		t.Fatalf("%d wrong-subject decisions", wrong)
	}
	if hits := p.Status().PermitCacheHits; hits == 0 {
		t.Fatal("the Permit cache was never used, so the test proved nothing")
	}
}

// heldFront holds the first central evaluation until released and denies
// every evaluation once deny is set.
func heldFront(t *testing.T, s *stub, deny *atomic.Bool) (*httptest.Server, chan struct{}, chan struct{}) {
	t.Helper()
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/access/v1/evaluation") && r.Header.Get("DPoP") != "" {
			w.Header().Set("Content-Type", "application/json")
			if deny.Load() {
				_, _ = w.Write([]byte(`{"decision":false}`))
				return
			}
			select {
			case entered <- struct{}{}:
			default:
			}
			<-gate
			_, _ = w.Write([]byte(`{"decision":true}`))
			return
		}
		s.handle(w, r)
	}))
	t.Cleanup(front.Close)
	return front, gate, entered
}

// A Permit in flight when a policy event clears the cache is not cached
// afterwards: the next decision asks the service again.
func TestConcurrencyStalePermitDoesNotSurviveAPolicyEvent(t *testing.T) {
	s := newStub(t)
	var deny atomic.Bool
	front, gate, entered := heldFront(t, s, &deny)
	cfg := centralConfig(t, front.URL+"/realm/"+testRealm, "conc-stale-event")
	cfg.PermitCacheMS = 30000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	done := make(chan Decision)
	go func() { done <- p.Decide(alice(""), read42()) }()
	<-entered
	deny.Store(true)
	ev, _ := Load(`{"pep":"` + testName + `"}`)
	p.OnPolicyEvent(ev)
	close(gate)
	if first := <-done; !first.IsPermit() {
		t.Fatalf("the held evaluation should still answer its own Permit: %v", first.Kind())
	}
	if after := p.Decide(alice(""), read42()); after.IsPermit() {
		t.Fatalf("a Permit decided under the old policy was cached after the event; entries=%d", p.Status().PermitCacheEntries)
	}
}

// The same for a service failure, which also clears the cache.
func TestConcurrencyStalePermitDoesNotSurviveAServiceFailure(t *testing.T) {
	s := newStub(t)
	var deny atomic.Bool
	front, gate, entered := heldFront(t, s, &deny)
	cfg := centralConfig(t, front.URL+"/realm/"+testRealm, "conc-stale-fail")
	cfg.PermitCacheMS = 30000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	done := make(chan Decision)
	go func() { done <- p.Decide(alice(""), read42()) }()
	<-entered
	deny.Store(true)
	p.serviceFailed()
	close(gate)
	<-done
	entries := p.permits.len()
	if entries != 0 {
		t.Fatalf("a Permit in flight across a service failure was cached: %d entries", entries)
	}
}

// Two pulls at once: the first is answered with the old set but held, the
// second sees the new set. The old answer must not replace the new one.
func TestConcurrencyPullsNeverInstallAnOlderPolicy(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(false)}
		sc.policyToken = "p1"
	})
	var held atomic.Bool
	gate := make(chan struct{})
	entered := make(chan struct{})
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/xacml/pep/policies") && r.Header.Get("DPoP") != "" && held.CompareAndSwap(false, true) {
			recorder := httptest.NewRecorder()
			s.handle(recorder, r)
			close(entered)
			<-gate
			for key, values := range recorder.Header() {
				w.Header()[key] = values
			}
			w.WriteHeader(recorder.Code)
			_, _ = w.Write(recorder.Body.Bytes())
			return
		}
		s.handle(w, r)
	}))
	t.Cleanup(front.Close)
	p := mustCreate(t, localConfig(t, front.URL+"/realm/"+testRealm, "conc-pull"))
	keep(t, p, s)
	first := make(chan error)
	go func() { first <- p.PullNow() }()
	<-entered
	s.update(func(sc *script) {
		sc.policies = []any{ordersPolicy(true)}
		sc.policyToken = "p2"
	})
	second := make(chan error)
	go func() { second <- p.PullNow() }()
	time.Sleep(150 * time.Millisecond)
	close(gate)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if token := p.Status().SyncToken; token != "p2" {
		t.Fatalf("the older policy set was installed last: held %q, want p2", token)
	}
	if !p.Decide(alice(""), read42()).IsPermit() {
		t.Fatal("the decision used the older policy set")
	}
}

// Many pulls at once, with the set changing between rounds, always leave
// the newest set held.
func TestConcurrencyManyPullsEndOnTheNewestSet(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "conc-pulls"))
	keep(t, p, s)
	for round := 1; round <= 20; round++ {
		token := "p" + strconv.Itoa(round)
		s.update(func(sc *script) { sc.policyToken = token })
		release(8, func(int) { _ = p.PullNow() })
		if got := p.Status().SyncToken; got != token {
			t.Fatalf("round %d: held %q, want %q", round, got, token)
		}
	}
}

// Two pulls started together (a poll and an event's pull), answered
// revisions N and N-1 in either order, always end on N: the revision check
// and the install are one step.
func TestConcurrencyPullsAnsweredRevisionsNAndNMinus1EndOnN(t *testing.T) {
	s := localStub(t)
	s.update(func(sc *script) {
		sc.policies = []any{revisionedOrders(true, 1)}
		sc.policyToken = "r1"
		sc.policyRevision = 1
	})
	p := mustCreate(t, localConfig(t, s.base, "conc-revisions"))
	keep(t, p, s)
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	set := func(n int64) scripted {
		// n odd denies read, n-1 permits it.
		return revisionedSet("r"+itoa(n), n, revisionedOrders(n%2 == 0, n))
	}
	for round := int64(1); round <= 40; round++ {
		n := 2*round + 1
		s.update(func(sc *script) {
			// Whichever pull reaches the stub first is answered first: the
			// newer set first on even rounds, the older first on odd.
			if round%2 == 0 {
				sc.policyAnswers = append(sc.policyAnswers, set(n), set(n-1))
			} else {
				sc.policyAnswers = append(sc.policyAnswers, set(n-1), set(n))
			}
		})
		var failures atomic.Int32
		release(2, func(int) {
			if err := p.PullNow(); err != nil {
				failures.Add(1)
			}
		})
		if failures.Load() != 0 {
			t.Fatalf("round %d: a pull failed", round)
		}
		status := p.Status()
		if want := "r" + itoa(n); status.SyncToken != want || status.PolicyRevision == nil || *status.PolicyRevision != n {
			t.Fatalf("round %d: held %q, want %q: the older set was installed last", round, status.SyncToken, want)
		}
		if p.Decide(alice(""), read42()).IsPermit() {
			t.Fatalf("round %d: the decision used the older set", round)
		}
	}
}

// The cap is held under concurrent inserts and hits from many goroutines.
func TestConcurrencyPermitCacheHoldsItsCapUnderConcurrentInserts(t *testing.T) {
	s := newStub(t)
	cfg := centralConfig(t, s.base, "conc-bound")
	cfg.PermitCacheMS = 30000
	cfg.PermitCacheMaxEntries = 500
	p := mustCreate(t, cfg)
	keep(t, p, s)
	permit := Permit(nil, nil)
	var over int64
	release(16, func(g int) {
		for i := 0; i < 2000; i++ {
			key := "k-" + strconv.Itoa(g) + "-" + strconv.Itoa(i)
			p.permits.put(key, p.permits.currentGeneration(), permit, time.Now())
			if i%7 == 0 {
				p.permits.get("k-"+strconv.Itoa((g+1)%16)+"-"+strconv.Itoa(i), time.Now())
			}
			if n := p.permits.len(); n > 500 {
				atomic.AddInt64(&over, 1)
			}
		}
	})
	if over != 0 || p.Status().PermitCacheEntries != 500 {
		t.Fatalf("the cache went over its cap %d times and ends with %d entries; the cap is 500", over, p.Status().PermitCacheEntries)
	}
}

// Readers, writers, clears and sweeps together: no race, and a Permit put
// under a generation that a clear ended is never found.
func TestConcurrencyPermitCacheGetPutClearSweep(t *testing.T) {
	cache := newPermitCache(64, time.Second)
	permit := Permit(nil, nil)
	var stale int64
	release(12, func(g int) {
		for i := 0; i < 1000; i++ {
			key := "k-" + strconv.Itoa(i%100)
			switch g % 4 {
			case 0:
				cache.put(key, cache.currentGeneration(), permit, time.Now())
			case 1:
				cache.get(key, time.Now())
			case 2:
				if i%50 == 0 {
					generation := cache.currentGeneration()
					cache.clear()
					if cache.put("after-clear", generation, permit, time.Now()) {
						atomic.AddInt64(&stale, 1)
					}
				}
			default:
				cache.sweep(time.Now())
				_ = cacheOrder(cache)
			}
		}
	})
	if stale != 0 {
		t.Fatalf("%d Permits from a cleared generation were kept", stale)
	}
	if n := cache.len(); n > 64 {
		t.Fatalf("%d entries over a cap of 64", n)
	}
}

func TestPermitCacheKeepsLeastRecentlyUsedOrder(t *testing.T) {
	cache := newPermitCache(3, time.Minute)
	permit := Permit(nil, nil)
	now := time.Now()
	for _, key := range []string{"a", "b", "c"} {
		cache.put(key, 0, permit, now)
	}
	if _, ok := cache.get("a", now); !ok {
		t.Fatal("a was not held")
	}
	cache.put("d", 0, permit, now)
	if got := strings.Join(cacheOrder(cache), ","); got != "d,a,c" {
		t.Fatalf("order %q, want d,a,c: a hit makes an entry the most recent, and b was the least recent", got)
	}
	cache.put("c", 0, permit, now)
	cache.put("e", 0, permit, now)
	if got := strings.Join(cacheOrder(cache), ","); got != "e,c,d" {
		t.Fatalf("order %q, want e,c,d", got)
	}
}

func TestPermitCacheExpiresOnReadInsertAndSweep(t *testing.T) {
	cache := newPermitCache(10, time.Minute)
	permit := Permit(nil, nil)
	start := time.Now()
	cache.put("old", 0, permit, start)
	cache.put("mid", 0, permit, start.Add(30*time.Second))
	if _, ok := cache.get("old", start.Add(time.Minute)); ok {
		t.Fatal("an expired Permit was answered")
	}
	if cache.len() != 1 {
		t.Fatalf("an expired Permit was not dropped on read: %d entries", cache.len())
	}
	cache.put("other", 0, permit, start.Add(30*time.Second))
	cache.get("mid", start.Add(31*time.Second))
	if dropped := cache.sweep(start.Add(91 * time.Second)); dropped != 2 || cache.len() != 0 {
		t.Fatalf("the sweep dropped %d and left %d", dropped, cache.len())
	}
	cache.put("a", 0, permit, start)
	cache.put("b", 0, permit, start.Add(2*time.Minute))
	if cache.len() != 1 || strings.Join(cacheOrder(cache), ",") != "b" {
		t.Fatalf("an insert did not drop the expired cold end: %v", cacheOrder(cache))
	}
}

func TestPermitCacheMaxEntriesIsValidated(t *testing.T) {
	for _, extra := range []string{`{"permitCacheMaxEntries":0}`, `{"permitCacheMaxEntries":1000001}`, `{"permitCacheMaxEntries":-1}`, `{"permitCacheMaxEntries":10.0}`, `{"permitCacheMaxEntries":"10"}`} {
		if _, err := readSection(t, extra); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
	for want, extra := range map[int64]string{10000: `{}`, 1: `{"permitCacheMaxEntries":1}`, 1000000: `{"permitCacheMaxEntries":1000000}`} {
		cfg, err := readSection(t, extra)
		if err != nil || cfg.PermitCacheMaxEntries != want {
			t.Fatalf("%s: %v %v", extra, cfg, err)
		}
	}
	cfg := NewPepConfig(testName, ModeCentral, "key.pem", "https://sts.example/realm/r1", testApp)
	cfg.PermitCacheMaxEntries = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted permitCacheMaxEntries 0")
	}
}

// Start and Stop from many goroutines while others decide: no race, no
// deadlock, and a final Stop leaves it stopped.
func TestConcurrencyStartAndStopUnderDecides(t *testing.T) {
	s := localStub(t)
	p := mustCreate(t, localConfig(t, s.base, "conc-ss"))
	keep(t, p, s)
	finished := make(chan struct{})
	go func() {
		release(12, func(g int) {
			for i := 0; i < 10; i++ {
				switch g % 3 {
				case 0:
					_ = p.Start()
				case 1:
					p.Stop()
				default:
					p.Decide(alice(""), onAction("read"))
					_ = p.Status()
				}
			}
		})
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("Start and Stop deadlocked")
	}
	p.Stop()
	if p.Status().Running {
		t.Fatal("still running after Stop")
	}
}
