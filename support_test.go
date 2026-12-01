// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testRealm    = "r1"
	testName     = "pep-orders"
	testIdentity = "cn=pep-orders,ou=users,dc=example,dc=com"
	testApp      = "orders"
)

const (
	actionCategory = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
	subjectCat     = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
	envCategory    = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"
	xsString       = "http://www.w3.org/2001/XMLSchema#string"
)

type seenReq struct {
	method string
	path   string
	query  string
	header http.Header
	body   string
}

func (s *seenReq) headerGet(name string) string {
	if s == nil || s.header == nil {
		return ""
	}
	return s.header.Get(name)
}

func (s *seenReq) json() Node {
	n, ok := Load(s.body)
	if !ok {
		return NullNode()
	}
	return n
}

func (s *seenReq) form(key string) (string, bool) {
	if s == nil || s.body == "" {
		return "", false
	}
	vals, err := url.ParseQuery(s.body)
	if err != nil {
		return "", false
	}
	got, ok := vals[key]
	if !ok || len(got) == 0 {
		return "", false
	}
	return got[0], true
}

func (s *seenReq) proof() Node {
	return jwtPart(s.headerGet("DPoP"), 1)
}

func (s *seenReq) proofHeader() Node {
	return jwtPart(s.headerGet("DPoP"), 0)
}

func jwtPart(jws string, index int) Node {
	pieces := strings.Split(jws, ".")
	if index >= len(pieces) || pieces[index] == "" {
		return Node{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(pieces[index])
	if err != nil {
		return Node{}
	}
	n, ok := Load(string(raw))
	if !ok {
		return Node{}
	}
	return n
}

type scripted struct {
	status  int
	body    any
	headers map[string]string
}

type script struct {
	tokenNonceFirst  bool
	tokenRefused     bool
	evaluations      []scripted
	evaluationStatus int
	evaluationBody   any
	heartbeatStatus  int
	heartbeatCurrent bool
	policies         []any
	policyToken      string
	// policyRevision is the repository revision (iya-sts#2352): the body's
	// revision and the Policy-Revision header, on the 200 and the 304. Zero
	// is a service from before revisions, which sends neither.
	policyRevision int64
	// policyAnswers are answers for the policy pull, taken in order whatever
	// the request sent; when empty, the set above.
	policyAnswers      []scripted
	catalogueRows      []any
	catalogueToken     string
	obligationsProfile bool
	pipAnswer          string
	registerStatus     int
}

type stub struct {
	mu         sync.Mutex
	script     script
	seen       []seenReq
	tokens     int
	nonceAsked bool
	base       string
	server     *httptest.Server
}

func newStub(t *testing.T) *stub {
	t.Helper()
	s := &stub{script: script{
		evaluationStatus: 200,
		evaluationBody:   map[string]any{"decision": true},
		heartbeatStatus:  200,
		heartbeatCurrent: true,
		policyToken:      "p1",
		catalogueToken:   "c1",
		registerStatus:   201,
	}}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	s.base = s.server.URL + "/realm/" + testRealm
	return s
}

func (s *stub) close() {
	if s != nil && s.server != nil {
		s.server.Close()
	}
}

func (s *stub) update(fn func(*script)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.script)
}

func (s *stub) seenEnding(suffix string) []seenReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []seenReq
	for _, one := range s.seen {
		if strings.HasSuffix(one.path, suffix) {
			out = append(out, one)
		}
	}
	return out
}

func (s *stub) count(suffix string) int {
	return len(s.seenEnding(suffix))
}

func (s *stub) waitUntil(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cond()
}

func (s *stub) handle(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if recover() != nil {
			http.Error(w, "stub", http.StatusInternalServerError)
		}
	}()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	seen := seenReq{
		method: r.Method,
		path:   r.URL.Path,
		query:  r.URL.RawQuery,
		header: r.Header.Clone(),
		body:   string(raw),
	}
	status, payload, headers := s.answer(seen)
	for key, value := range headers {
		w.Header().Set(key, value)
	}
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func (s *stub) answer(seen seenReq) (int, []byte, map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, seen)
	prefix := "/realm/" + testRealm
	path := seen.path
	if strings.HasPrefix(path, prefix) {
		path = path[len(prefix):]
	}
	authorization := seen.headerGet("Authorization")
	authorized := strings.HasPrefix(authorization, "DPoP ") && seen.headerGet("DPoP") != ""
	if seen.method == http.MethodPost && path == "/oauth2/token" {
		if s.script.tokenRefused {
			return jsonReply(400, map[string]any{
				"error":             "invalid_grant",
				"error_description": "no key is registered for the PEP",
			})
		}
		if s.script.tokenNonceFirst && !s.nonceAsked {
			s.nonceAsked = true
			status, body, headers := jsonReply(400, map[string]any{"error": "use_dpop_nonce"})
			headers["DPoP-Nonce"] = "n-token"
			return status, body, headers
		}
		s.tokens++
		scope, _ := seen.form("scope")
		return jsonReply(200, map[string]any{
			"access_token": "tok-" + scope + "-" + itoa(int64(s.tokens)),
			"token_type":   "DPoP",
			"expires_in":   300,
		})
	}
	if !authorized {
		status, body, headers := jsonReply(401, map[string]any{"error": "invalid_token"})
		headers["WWW-Authenticate"] = `DPoP error="invalid_token"`
		return status, body, headers
	}
	switch {
	case seen.method == http.MethodPost && path == "/xacml/pep/register":
		return jsonReply(s.script.registerStatus, map[string]any{
			"registered": true, "name": testName, "created": true, "identity": testIdentity,
		})
	case seen.method == http.MethodPost && path == "/xacml/pep/heartbeat":
		return jsonReply(s.script.heartbeatStatus, map[string]any{
			"acknowledged": true,
			"name":         testName,
			"syncToken":    s.script.policyToken,
			"current":      s.script.heartbeatCurrent,
			"action":       "",
		})
	case seen.method == http.MethodGet && path == "/xacml/pep/policies":
		if len(s.script.policyAnswers) > 0 {
			item := s.script.policyAnswers[0]
			s.script.policyAnswers = s.script.policyAnswers[1:]
			code, payload, base := jsonReply(item.status, item.body)
			for key, val := range item.headers {
				base[key] = val
			}
			return code, payload, base
		}
		etag := `"` + s.script.policyToken + `"`
		extra := map[string]string{"ETag": etag}
		if s.script.policyRevision > 0 {
			extra["Policy-Revision"] = itoa(s.script.policyRevision)
		}
		if etag == seen.headerGet("If-None-Match") {
			return 304, nil, extra
		}
		answer := map[string]any{
			"syncToken": s.script.policyToken,
			"root":      "root",
			"policies":  append([]any{}, s.script.policies...),
			"withheld":  []any{},
			"note":      "",
		}
		if s.script.policyRevision > 0 {
			answer["revision"] = s.script.policyRevision
		}
		status, body, headers := jsonReply(200, answer)
		for key, val := range extra {
			headers[key] = val
		}
		return status, body, headers
	case seen.method == http.MethodGet && path == "/xacml/pep/authzen-catalogue":
		etag := `"` + s.script.catalogueToken + `"`
		if etag == seen.headerGet("If-None-Match") {
			return 304, nil, map[string]string{"ETag": etag}
		}
		status, body, headers := jsonReply(200, map[string]any{
			"syncToken": s.script.catalogueToken,
			"realm":     testRealm,
			"apiObject": nil,
			"rows":      append([]any{}, s.script.catalogueRows...),
			"leftOut":   0,
			"settings": map[string]any{
				"enabled": true, "resolveSubjectTypes": []any{"user"}, "batchEnabled": true,
				"maxEvaluations": 100, "maxBodyBytes": 65536, "returnReasons": false,
				"obligationsProfile": s.script.obligationsProfile, "tokenExchange": false,
				"tokenExchangeDetailTypes": []any{}, "tokenExchangeTokenTypes": []any{},
			},
			"note": "",
		})
		headers["ETag"] = etag
		return status, body, headers
	case seen.method == http.MethodPost && path == "/xacml/pip":
		return 200, []byte(s.script.pipAnswer), map[string]string{"Content-Type": "application/xml"}
	case seen.method == http.MethodPost && path == "/access/v1/evaluation":
		status := s.script.evaluationStatus
		value := s.script.evaluationBody
		headers := map[string]string{}
		if len(s.script.evaluations) > 0 {
			item := s.script.evaluations[0]
			s.script.evaluations = s.script.evaluations[1:]
			status = item.status
			value = item.body
			headers = item.headers
		}
		code, payload, base := jsonReply(status, value)
		for key, val := range headers {
			base[key] = val
		}
		return code, payload, base
	case seen.method == http.MethodPost && path == "/admin-api/pep-audit":
		last := int64(0)
		parsed := seen.json()
		if parsed.IsObject() {
			if events, ok := parsed.Obj.Get("events"); ok && events.IsArray() && len(events.Arr) > 0 {
				tail := events.Arr[len(events.Arr)-1]
				if tail.IsObject() {
					if seq, ok := tail.Obj.Get("seq"); ok && seq.IsIntegral() {
						if v, ok := seq.AsInt(); ok {
							last = v
						}
					}
				}
			}
		}
		return jsonReply(200, map[string]any{
			"acknowledged": last, "recorded": 1, "duplicates": 0, "ignored": 0, "recording": true,
		})
	default:
		return jsonReply(404, map[string]any{"error": "not_found"})
	}
}

func jsonReply(status int, value any) (int, []byte, map[string]string) {
	payload, err := json.Marshal(value)
	if err != nil {
		payload = []byte("null")
	}
	return status, payload, map[string]string{"Content-Type": "application/json"}
}

func ecPEM(fill byte) string {
	raw := bytesRepeat(fill)
	ecdhKey, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		panic(err)
	}
	pub := ecdhKey.PublicKey().Bytes()
	priv := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(pub[1:33]),
			Y:     new(big.Int).SetBytes(pub[33:]),
		},
		D: new(big.Int).SetBytes(raw),
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func bytesRepeat(fill byte) []byte {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = fill
	}
	return raw
}

func keyFile(t *testing.T, tag string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), tag+".pem")
	if err := os.WriteFile(path, []byte(ecPEM(9)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func centralConfig(t *testing.T, base, tag string) *PepConfig {
	t.Helper()
	cfg := NewPepConfig(testName, ModeCentral, keyFile(t, tag), base, testApp)
	cfg.HeartbeatIntervalMS = 1000
	return cfg
}

func localConfig(t *testing.T, base, tag string) *PepConfig {
	t.Helper()
	cfg := NewPepConfig(testName, ModeLocal, keyFile(t, tag), base, testApp)
	cfg.HeartbeatIntervalMS = 1000
	return cfg
}

func mustCreate(t *testing.T, cfg *PepConfig) *Pep {
	t.Helper()
	p, err := Create(cfg)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return p
}

func keep(t *testing.T, p *Pep, s *stub) {
	t.Helper()
	if s != nil {
		t.Cleanup(s.close)
	}
	if p != nil {
		t.Cleanup(p.Stop)
	}
}

func alice(acr string) Subject {
	props := NewObject()
	if acr != "" {
		props.Set("acr", StringNode(acr))
	}
	return Subject{}.User("alice", props)
}

func read42() Access {
	return Access{}.Of("read", "order", "42")
}

func onAction(action string) Access {
	return Access{}.Of(action, "order", "42")
}

func localStub(t *testing.T) *stub {
	t.Helper()
	s := newStub(t)
	s.update(func(sc *script) {
		sc.policies = append(sc.policies, ordersPolicy(true))
		sc.catalogueRows = append(sc.catalogueRows, map[string]any{
			"object": "subject", "property": "acr", "attributeId": "urn:example:acr",
		})
	})
	return s
}

func ordersPolicy(readAllowed bool) map[string]any {
	read := ""
	if readAllowed {
		read = `<Rule RuleId="read" Effect="Permit">` + actionIs("read") + `</Rule>`
	}
	document := `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" ` +
		`RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>` +
		read +
		`<Rule RuleId="delete" Effect="Permit">` + actionIs("delete") + subjectHas("urn:example:dept", "eng", subjectCat) + `</Rule>` +
		`<Rule RuleId="update" Effect="Permit">` + actionIs("update") + subjectHas("urn:example:acr", "urn:example:mfa", subjectCat) + `</Rule></Policy>`
	return policyDoc("orders", document)
}

func callerPolicy(caller string) map[string]any {
	document := `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="caller" Version="1.0" ` +
		`RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>` +
		`<Rule RuleId="who" Effect="Permit">` + actionIs("who") +
		`<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="` +
		xsString + `">` + caller + `</AttributeValue><AttributeDesignator Category="` + envCategory +
		`" AttributeId="urn:sts:xacml:authzen:caller" DataType="` + xsString +
		`" MustBePresent="false"/></Apply></Condition></Rule></Policy>`
	return policyDoc("caller", document)
}

func policyDoc(id, document string) map[string]any {
	return map[string]any{
		"name": id, "policyId": id, "kind": "Policy", "version": "1.0",
		"combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit",
		"isRoot":         true, "description": "", "document": document,
	}
}

func actionIs(name string) string {
	return `<Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="` +
		xsString + `">` + name + `</AttributeValue><AttributeDesignator Category="` + actionCategory +
		`" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="` + xsString +
		`" MustBePresent="false"/></Match></AllOf></AnyOf></Target>`
}

func subjectHas(attribute, value, category string) string {
	return `<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="` +
		xsString + `">` + value + `</AttributeValue><AttributeDesignator Category="` + category +
		`" AttributeId="` + attribute + `" DataType="` + xsString +
		`" MustBePresent="false"/></Apply></Condition>`
}

func mustObject(t *testing.T, text string) *Object {
	t.Helper()
	obj, ok := ParseObject(text)
	if !ok {
		t.Fatalf("not an object: %s", text)
	}
	return obj
}

func asPep(err error) *PepException {
	pe, _ := err.(*PepException)
	return pe
}
