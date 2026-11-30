// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestTheGrantIsADPoPBoundSelfAssertionPerAudienceWithOneNonceRetry(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) { sc.tokenNonceFirst = true })
	p := mustCreate(t, centralConfig(t, s.base, "grant"))
	keep(t, p, s)
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("permit")
	}
	grants := s.seenEnding("/oauth2/token")
	if len(grants) != 2 {
		t.Fatalf("grants %d", len(grants))
	}
	if _, ok := grants[0].proof().Obj.Get("nonce"); ok {
		t.Fatal("first proof has a nonce")
	}
	nonce, _ := grants[1].proof().Obj.Get("nonce")
	if !nonce.IsText() || nonce.Str != "n-token" {
		t.Fatal(MustDump(grants[1].proof()))
	}
	grant := grants[1]
	if v, _ := grant.form("grant_type"); v != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Fatal(v)
	}
	if v, _ := grant.form("client_id"); v != DefaultClientID {
		t.Fatal(v)
	}
	if v, _ := grant.form("scope"); v != "authzen:evaluate" {
		t.Fatal(v)
	}
	if v, _ := grant.form("resource"); v != s.base+"/access/v1" {
		t.Fatal(v)
	}
	assertionText, _ := grant.form("assertion")
	assertion := jwtPart(assertionText, 1)
	iss, _ := assertion.Obj.Get("iss")
	sub, _ := assertion.Obj.Get("sub")
	aud, _ := assertion.Obj.Get("aud")
	exp, _ := assertion.Obj.Get("exp")
	iat, _ := assertion.Obj.Get("iat")
	expN, _ := exp.AsInt()
	iatN, _ := iat.AsInt()
	if iss.Str != testName || sub.Str != testName || aud.Str != s.base+"/oauth2/token" || expN <= iatN {
		t.Fatal(MustDump(assertion))
	}
	jwk, _ := grants[1].proofHeader().Obj.Get("jwk")
	thumb, ok := JWKThumbprint(jwk.Obj)
	if !ok || thumb != p.KeyThumbprint() {
		t.Fatal(thumb)
	}
	evaluation := s.seenEnding("/access/v1/evaluation")[0]
	if evaluation.headerGet("Authorization") != "DPoP tok-authzen:evaluate-1" {
		t.Fatal(evaluation.headerGet("Authorization"))
	}
	proof := evaluation.proof()
	htm, _ := proof.Obj.Get("htm")
	htu, _ := proof.Obj.Get("htu")
	ath, _ := proof.Obj.Get("ath")
	if htm.Str != "POST" || htu.Str != s.base+"/access/v1/evaluation" || !ath.IsText() {
		t.Fatal(MustDump(proof))
	}
}

func TestTheEvaluationCarriesTheBoundApplicationAndTheSubjectsClaims(t *testing.T) {
	s := newStub(t)
	cfg := centralConfig(t, s.base, "body")
	cfg.SupportedObligations = []string{"step-up"}
	s.update(func(sc *script) {
		sc.catalogueRows = append(sc.catalogueRows, map[string]any{
			"object": "subject", "property": "acr", "attributeId": "urn:example:acr",
		})
	})
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	access := read42()
	access.Context.Set("application", StringNode("another-app"))
	subject := alice("urn:example:mfa")
	subject.Properties.Set("email", StringNode("alice@example.com"))
	p.Decide(subject, access)
	body := s.seenEnding("/access/v1/evaluation")[0].json()
	want, _ := Load(`{"type":"user","id":"alice","properties":{"acr":"urn:example:mfa"}}`)
	got, _ := body.Obj.Get("subject")
	if !Equal(got, want) {
		t.Fatal(MustDump(got))
	}
	authorization := s.seenEnding("/xacml/pep/authzen-catalogue")[0].headerGet("Authorization")
	if !strings.HasPrefix(authorization, "DPoP ") {
		t.Fatal(authorization)
	}
	if err := p.PullNow(); err != nil {
		t.Fatal(err)
	}
	if s.seenEnding("/xacml/pep/authzen-catalogue")[1].headerGet("If-None-Match") != `"c1"` {
		t.Fatal("catalogue token")
	}
	action, _ := body.Obj.Get("action")
	resource, _ := body.Obj.Get("resource")
	context, _ := body.Obj.Get("context")
	actionWant, _ := Load(`{"name":"read"}`)
	resourceWant, _ := Load(`{"type":"order","id":"42"}`)
	if !Equal(action, actionWant) || !Equal(resource, resourceWant) {
		t.Fatal(MustDump(body))
	}
	app, _ := context.Obj.Get("application")
	supported, _ := context.Obj.Get("supported_obligations")
	wantSupported, _ := Load(`["step-up"]`)
	if app.Str != testApp || !Equal(supported, wantSupported) {
		t.Fatal(MustDump(context))
	}
}

func TestPermitDenyObligationsAndFailingClosed(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) {
		sc.evaluations = []scripted{
			{200, map[string]any{"decision": true, "context": map[string]any{"obligations": []any{
				map[string]any{"id": "o1", "type": "step-up", "properties": map[string]any{"acr_value": "phr"}},
			}}}, nil},
			{200, map[string]any{"decision": false, "context": map[string]any{"reason_admin": map[string]any{"en": "not the owner"}}}, nil},
			{500, map[string]any{"error": "server_error"}, nil},
			{400, map[string]any{"error": "invalid_request", "error_description": "no resource.type"}, nil},
		}
	})
	p := mustCreate(t, centralConfig(t, s.base, "answers"))
	keep(t, p, s)
	permit := p.Decide(alice("urn:example:mfa"), read42())
	if !permit.IsPermit() || len(permit.Obligations()) != 1 || permit.Obligations()[0].Kind != "step-up" {
		t.Fatal(permit.Kind())
	}
	acr, _ := permit.Obligations()[0].Properties.Get("acr_value")
	if acr.Str != "phr" || len(permit.Advice()) != 0 {
		t.Fatal("obligation")
	}
	denied := p.Decide(alice("urn:example:mfa"), read42())
	if denied.Kind() != KindDeny || denied.Why() != "not the owner" {
		t.Fatal(denied.Why())
	}
	if p.Decide(alice("urn:example:mfa"), read42()).Kind() != KindUnavailable {
		t.Fatal("500")
	}
	refused := p.Decide(alice("urn:example:mfa"), read42())
	if refused.Kind() != KindDeny || !strings.Contains(refused.Why(), "no resource.type") {
		t.Fatal(refused.Why())
	}
	gone := centralConfig(t, s.base, "gone")
	gone.PDPURL = "http://127.0.0.1:9/realm/r1"
	gone.TimeoutMS = 500
	missing := mustCreate(t, gone)
	t.Cleanup(missing.Stop)
	if missing.Decide(alice("urn:example:mfa"), read42()).Kind() != KindUnavailable {
		t.Fatal("gone")
	}
	status := missing.Status()
	if status.Decisions != 1 || status.Unavailable != 1 {
		t.Fatalf("%d %d", status.Decisions, status.Unavailable)
	}
}

func TestARefusedTokenIsReplacedOnceAndOnlyOnce(t *testing.T) {
	invalid := map[string]string{"WWW-Authenticate": `DPoP error="invalid_token"`}
	s := newStub(t)
	s.update(func(sc *script) {
		sc.evaluations = []scripted{{401, map[string]any{"error": "invalid_token"}, invalid}}
	})
	p := mustCreate(t, centralConfig(t, s.base, "replace"))
	keep(t, p, s)
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("replaced")
	}
	calls := s.seenEnding("/access/v1/evaluation")
	if len(calls) != 2 || calls[0].headerGet("Authorization") == calls[1].headerGet("Authorization") {
		t.Fatal("two calls")
	}
	if s.count("/oauth2/token") != 2 {
		t.Fatal(s.count("/oauth2/token"))
	}
	s.update(func(sc *script) {
		sc.evaluations = append(sc.evaluations,
			scripted{401, map[string]any{"error": "invalid_token"}, invalid},
			scripted{401, map[string]any{"error": "invalid_token"}, invalid},
		)
	})
	if p.Decide(alice("urn:example:mfa"), read42()).Kind() != KindUnavailable {
		t.Fatal("second 401")
	}
	if s.count("/access/v1/evaluation") != 4 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
}

func TestAResourceNonceDemandIsAnsweredOnce(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) {
		sc.evaluations = []scripted{{401, map[string]any{"error": "use_dpop_nonce"}, map[string]string{
			"WWW-Authenticate": `DPoP error="use_dpop_nonce"`,
			"DPoP-Nonce":       "n-res",
		}}}
	})
	p := mustCreate(t, centralConfig(t, s.base, "rnonce"))
	keep(t, p, s)
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("nonce")
	}
	calls := s.seenEnding("/access/v1/evaluation")
	if len(calls) != 2 {
		t.Fatal(len(calls))
	}
	nonce, _ := calls[1].proof().Obj.Get("nonce")
	if nonce.Str != "n-res" || calls[0].headerGet("Authorization") != calls[1].headerGet("Authorization") {
		t.Fatal(nonce.Str)
	}
}

func TestARefusedGrantIsUnavailableAndNotAskedAgainAtOnce(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) { sc.tokenRefused = true })
	p := mustCreate(t, centralConfig(t, s.base, "refused"))
	keep(t, p, s)
	first := p.Decide(alice("urn:example:mfa"), read42())
	if first.Kind() != KindUnavailable || !strings.Contains(first.Why(), "invalid_grant") {
		t.Fatal(first.Why())
	}
	if p.Decide(alice("urn:example:mfa"), read42()).Kind() != KindUnavailable {
		t.Fatal("second")
	}
	if s.count("/oauth2/token") != 1 || s.count("/access/v1/evaluation") != 0 {
		t.Fatalf("token %d eval %d", s.count("/oauth2/token"), s.count("/access/v1/evaluation"))
	}
}

func TestThePermitCacheIsShortAndClearedByTheEvent(t *testing.T) {
	s := newStub(t)
	cfg := centralConfig(t, s.base, "cache")
	cfg.PermitCacheMS = 30000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() || !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("cached permit")
	}
	if s.count("/access/v1/evaluation") != 1 || p.Status().PermitCacheHits != 1 || p.Status().PermitCacheEntries != 1 {
		t.Fatal("cache counters")
	}
	if !p.Decide(alice("urn:example:mfa"), Access{}.Of("write", "order", "42")).IsPermit() {
		t.Fatal("write")
	}
	if s.count("/access/v1/evaluation") != 2 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
	other, _ := Load(`{"pep":"someone-else","changed":["policies"]}`)
	if p.OnPolicyEvent(other) {
		t.Fatal("other pep")
	}
	p.Decide(alice("urn:example:mfa"), read42())
	if s.count("/access/v1/evaluation") != 2 {
		t.Fatal("still cached")
	}
	ours, _ := Load(`{"pep":"` + testName + `","changed":["policies"],"sync_token":"t2"}`)
	if !p.OnPolicyEvent(ours) {
		t.Fatal("our event")
	}
	p.Decide(alice("urn:example:mfa"), read42())
	if s.count("/access/v1/evaluation") != 3 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
	s.update(func(sc *script) {
		sc.evaluationStatus = 200
		sc.evaluationBody = map[string]any{"decision": false}
	})
	again, _ := Load(`{"pep":"` + testName + `"}`)
	p.OnPolicyEvent(again)
	if p.Decide(alice("urn:example:mfa"), read42()).IsPermit() || p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("denies are not cached")
	}
	if s.count("/access/v1/evaluation") != 5 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
}

func TestStartRegistersAsEmbeddedAndTheHeartbeatReports(t *testing.T) {
	s := newStub(t)
	p := mustCreate(t, centralConfig(t, s.base, "register"))
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	register := s.seenEnding("/xacml/pep/register")
	if len(register) != 1 {
		t.Fatal(len(register))
	}
	body := register[0].json()
	kind, _ := body.Obj.Get("kind")
	app, _ := body.Obj.Get("application")
	mode, _ := body.Obj.Get("mode")
	version, _ := body.Obj.Get("protocolVersion")
	name, _ := body.Obj.Get("name")
	ver, _ := version.AsInt()
	if kind.Str != "embedded" || app.Str != testApp || mode.Str != "central" || ver != ProtocolVersion || name.Str != testName {
		t.Fatal(MustDump(body))
	}
	scope, _ := s.seenEnding("/oauth2/token")[0].form("scope")
	if scope != "xacml:pep" || !p.Status().Registered {
		t.Fatal(scope)
	}
	if !s.waitUntil(5*time.Second, func() bool { return s.count("/xacml/pep/heartbeat") >= 1 }) {
		t.Fatal("no heartbeat")
	}
	beat := s.seenEnding("/xacml/pep/heartbeat")[0].json()
	beatKind, _ := beat.Obj.Get("kind")
	events, _ := beat.Obj.Get("policyEvents")
	decisions, _ := beat.Obj.Get("decisions")
	if beatKind.Str != "embedded" || events.Str != "none" || !decisions.IsIntegral() {
		t.Fatal(MustDump(beat))
	}
	s.update(func(sc *script) { sc.heartbeatStatus = 404 })
	if !s.waitUntil(6*time.Second, func() bool { return s.count("/xacml/pep/register") >= 2 }) {
		t.Fatal("no re-register")
	}
	p.Stop()
	if p.Status().Running {
		t.Fatal("still running")
	}
}

func TestARegistrationTheServiceRefusesIsRetriedAndOnTheStatus(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) { sc.registerStatus = 403 })
	p := mustCreate(t, centralConfig(t, s.base, "regfail"))
	keep(t, p, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if p.Status().Registered || !strings.Contains(p.Status().LastError, "403") {
		t.Fatal(p.Status().LastError)
	}
	time.Sleep(3500 * time.Millisecond)
	tries := s.count("/xacml/pep/register")
	if tries < 2 || tries > 3 {
		t.Fatalf("tries %d", tries)
	}
	s.update(func(sc *script) { sc.registerStatus = 201 })
	if !s.waitUntil(6*time.Second, func() bool { return p.Status().Registered }) {
		t.Fatal("never registered")
	}
}

func TestAChangedKeyFileDropsTheTokensAndABadOneIsRefusedAtStart(t *testing.T) {
	s := newStub(t)
	cfg := centralConfig(t, s.base, "rekey")
	p := mustCreate(t, cfg)
	keep(t, p, s)
	before := p.KeyThumbprint()
	p.Decide(alice("urn:example:mfa"), read42())
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(cfg.AssertionKey, []byte(ecPEM(3)), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := p.ReloadKey()
	if err != nil || !changed || p.KeyThumbprint() == before {
		t.Fatalf("reload %v %v", changed, err)
	}
	p.Decide(alice("urn:example:mfa"), read42())
	grants := s.seenEnding("/oauth2/token")
	if len(grants) != 2 {
		t.Fatal(len(grants))
	}
	jwk, _ := grants[1].proofHeader().Obj.Get("jwk")
	thumb, ok := JWKThumbprint(jwk.Obj)
	if !ok || thumb != p.KeyThumbprint() {
		t.Fatal(thumb)
	}
	again, err := p.ReloadKey()
	if err != nil || again {
		t.Fatal("second reload")
	}
	bad := keyFile(t, "bad-unused")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused := centralConfig(t, s.base, "bad-unused-config")
	refused.AssertionKey = bad
	_, err = Create(refused)
	pe := asPep(err)
	if pe == nil || pe.Code() != "config" {
		t.Fatal(err)
	}
}

func TestAConfigurationFromJSONRuns(t *testing.T) {
	s := newStub(t)
	section := mustObject(t, `{"name":"`+testName+`","mode":"central","permitCacheMs":1000}`)
	section.Set("assertionKey", StringNode(keyFile(t, "json")))
	cfg, err := new(PepConfig).FromJSON(section, s.base, testApp)
	if err != nil {
		t.Fatal(err)
	}
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("json config")
	}
}

func TestAdviceInTheAnswersContextIsHandedAsLocalHandsIt(t *testing.T) {
	s := newStub(t)
	s.update(func(sc *script) {
		sc.evaluations = []scripted{{200, map[string]any{
			"decision": true,
			"context": map[string]any{
				"xacml_decision": "Permit",
				"advice": []any{map[string]any{
					"id": "urn:example:advice:banner",
					"attributes": []any{
						map[string]any{"id": "urn:example:text", "value": "be careful"},
						map[string]any{"id": "urn:example:tag", "value": "a"},
						map[string]any{"id": "urn:example:tag", "value": "b"},
						map[string]any{"id": "urn:example:count", "value": 3},
					},
				}},
			},
		}, nil}}
	})
	p := mustCreate(t, centralConfig(t, s.base, "advice"))
	keep(t, p, s)
	permit := p.Decide(alice("urn:example:mfa"), read42())
	if !permit.IsPermit() || len(permit.Obligations()) != 0 || len(permit.Advice()) != 1 {
		t.Fatal("advice count")
	}
	advice := permit.Advice()[0]
	if advice.ID != "urn:example:advice:banner" || advice.Kind != "urn:example:advice:banner" {
		t.Fatal(advice.ID)
	}
	text, _ := advice.Properties.Get("urn:example:text")
	tag, _ := advice.Properties.Get("urn:example:tag")
	count, _ := advice.Properties.Get("urn:example:count")
	if text.Str != "be careful" || count.Str != "3" || !tag.IsArray() || len(tag.Arr) != 2 || tag.Arr[0].Str != "a" || tag.Arr[1].Str != "b" {
		t.Fatal(MustDump(ObjectNode(advice.Properties)))
	}
}

func TestLocalIsTheDefaultMode(t *testing.T) {
	s := newStub(t)
	t.Cleanup(s.close)
	section := mustObject(t, `{"name":"`+testName+`"}`)
	section.Set("assertionKey", StringNode(keyFile(t, "json-default")))
	read, err := new(PepConfig).FromJSON(section, s.base, testApp)
	if err != nil {
		t.Fatal(err)
	}
	if read.Mode != ModeLocal {
		t.Fatal(read.Mode)
	}
	p := mustCreate(t, read)
	t.Cleanup(p.Stop)
}

func TestAFailingServiceDropsTheCachedPermits(t *testing.T) {
	s := newStub(t)
	cfg := centralConfig(t, s.base, "cache-outage")
	cfg.PermitCacheMS = 30000
	p := mustCreate(t, cfg)
	keep(t, p, s)
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() || !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("warm cache")
	}
	if s.count("/access/v1/evaluation") != 1 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
	s.update(func(sc *script) {
		sc.evaluationStatus = 503
		sc.evaluationBody = map[string]any{}
	})
	down := p.Decide(alice("urn:example:mfa"), Access{}.Of("write", "order", "42"))
	if down.Kind() != KindUnavailable || down.HTTPStatus() != 403 || p.Status().PermitCacheEntries != 0 {
		t.Fatal(down.Why())
	}
	again := p.Decide(alice("urn:example:mfa"), read42())
	if again.Kind() != KindUnavailable || s.count("/access/v1/evaluation") != 3 {
		t.Fatalf("%s %d", again.Kind(), s.count("/access/v1/evaluation"))
	}
	s.update(func(sc *script) {
		sc.evaluationStatus = 200
		sc.evaluationBody = map[string]any{"decision": true}
	})
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() || !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() {
		t.Fatal("recached")
	}
	if s.count("/access/v1/evaluation") != 4 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
	s.update(func(sc *script) { sc.heartbeatStatus = 503 })
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	before := p.Status().HeartbeatFailures
	if !s.waitUntil(10*time.Second, func() bool { return p.Status().HeartbeatFailures > before }) {
		t.Fatal("heartbeat stayed up")
	}
	if p.Status().PermitCacheEntries != 0 {
		t.Fatal("cache survived the heartbeat")
	}
	if !p.Decide(alice("urn:example:mfa"), read42()).IsPermit() || s.count("/access/v1/evaluation") != 5 {
		t.Fatal(s.count("/access/v1/evaluation"))
	}
}
