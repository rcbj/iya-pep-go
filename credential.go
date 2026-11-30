// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"crypto/sha256"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	tokenPath            = "/oauth2/token"
	jwtBearer            = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	assertionLifetimeSec = 120
	renewBeforeSec       = 30
	refusedHold          = 5 * time.Second
)

// Audience is one of the three tokens a PEP asks for.
type Audience int

const (
	AudiencePEP Audience = iota
	AudienceAudit
	AudienceAccess
)

// Scope is the OAuth scope, which is also the audience name on the wire.
func (a Audience) Scope() string {
	switch a {
	case AudiencePEP:
		return "xacml:pep"
	case AudienceAudit:
		return "xacml:pep-audit"
	default:
		return "authzen:evaluate"
	}
}

// Path is the resource path the token is bound to.
func (a Audience) Path() string {
	switch a {
	case AudiencePEP:
		return "/xacml/pep"
	case AudienceAudit:
		return "/admin-api"
	default:
		return "/access/v1"
	}
}

func (a Audience) index() int {
	if a < AudiencePEP || a > AudienceAccess {
		return 0
	}
	return int(a)
}

type heldToken struct {
	value   string
	renewAt time.Time
}

type refusedGrant struct {
	until time.Time
	why   string
}

type loadedKey struct {
	key      *SigningKey
	modified *int64
}

// Credential is one RFC 7523 self-assertion exchanged for a DPoP-bound token
// on every call.
type Credential struct {
	name     string
	clientID string
	base     string
	keyPath  string
	client   *HTTPClient

	keyMu sync.Mutex
	key   loadedKey

	tokenMu sync.Mutex
	tokens  [3]*heldToken
	refused [3]*refusedGrant
	gates   [3]sync.Mutex

	nonceMu sync.Mutex
	nonces  map[string]string
}

// NewCredential reads the assertion key. It sends nothing.
func NewCredential(config *PepConfig, client *HTTPClient) (*Credential, error) {
	loaded, err := readKey(config.AssertionKey)
	if err != nil {
		return nil, err
	}
	return &Credential{
		name:     config.Name,
		clientID: config.ClientID,
		base:     config.Base(),
		keyPath:  config.AssertionKey,
		client:   client,
		key:      loaded,
		nonces:   map[string]string{},
	}, nil
}

// Thumbprint is the current key's thumbprint.
func (c *Credential) Thumbprint() string {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()
	return c.key.key.Thumbprint()
}

// ReloadKey re-reads the key file when its mtime changed. It reports whether
// the key material changed. A changed thumbprint drops every cached token.
func (c *Credential) ReloadKey() (bool, error) {
	modified := mtime(c.keyPath)
	c.keyMu.Lock()
	same := sameTime(modified, c.key.modified)
	c.keyMu.Unlock()
	if same {
		return false, nil
	}
	loaded, err := readKey(c.keyPath)
	if err != nil {
		return false, err
	}
	c.keyMu.Lock()
	changed := c.key.key.Thumbprint() != loaded.key.Thumbprint()
	c.key = loaded
	c.keyMu.Unlock()
	if changed {
		c.tokenMu.Lock()
		c.tokens = [3]*heldToken{}
		c.tokenMu.Unlock()
	}
	return changed, nil
}

// DropToken forgets a token when it is still the one held for that audience.
func (c *Credential) DropToken(audience Audience, token string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	held := c.tokens[audience.index()]
	if held != nil && held.value == token {
		c.tokens[audience.index()] = nil
	}
}

// Call sends one authenticated request. A DPoP nonce demand and one
// invalid_token are each retried once.
func (c *Credential) Call(audience Audience, method, rawURL, accept string, extra []Field, body *Body) (Answer, error) {
	role := audience.Scope()
	nonceRetried := false
	tokenReplaced := false
	for {
		token, err := c.token(audience)
		if err != nil {
			return Answer{}, err
		}
		nonce := c.nonce(rawURL, role)
		headers := []Field{
			{Name: "Authorization", Value: "DPoP " + token},
			{Name: "DPoP", Value: c.proof(method, rawURL, token, nonce)},
			{Name: "Accept", Value: accept},
		}
		headers = append(headers, extra...)
		answer, err := c.client.Send(method, rawURL, headers, body)
		if err != nil {
			return Answer{}, err
		}
		c.rememberNonce(rawURL, role, answer)
		if answer.Status == 401 {
			challenge := strings.ToLower(answer.WWWAuthenticate)
			if strings.Contains(challenge, "use_dpop_nonce") && !nonceRetried && answer.DPoPNonce != "" {
				nonceRetried = true
				continue
			}
			if strings.Contains(challenge, "invalid_token") && !tokenReplaced {
				tokenReplaced = true
				c.DropToken(audience, token)
				continue
			}
		}
		return answer, nil
	}
}

func (c *Credential) token(audience Audience) (string, error) {
	if held := c.fresh(audience); held != "" {
		return held, nil
	}
	c.gates[audience.index()].Lock()
	defer c.gates[audience.index()].Unlock()
	if held := c.fresh(audience); held != "" {
		return held, nil
	}
	c.tokenMu.Lock()
	refused := c.refused[audience.index()]
	if refused != nil && time.Now().Before(refused.until) {
		why := refused.why
		c.tokenMu.Unlock()
		return "", NewPepException("refused", why)
	}
	c.tokenMu.Unlock()
	fetched, err := c.fetch(audience)
	if err != nil {
		if pe, ok := err.(*PepException); ok && pe.Code() == "refused" {
			c.tokenMu.Lock()
			c.refused[audience.index()] = &refusedGrant{until: time.Now().Add(refusedHold), why: pe.Detail()}
			c.tokenMu.Unlock()
		}
		return "", err
	}
	c.tokenMu.Lock()
	c.tokens[audience.index()] = fetched
	c.refused[audience.index()] = nil
	c.tokenMu.Unlock()
	return fetched.value, nil
}

func (c *Credential) fetch(audience Audience) (*heldToken, error) {
	tokenURL := c.base + tokenPath
	retried := false
	for {
		nonce := c.nonce(tokenURL, "token")
		dpop := c.proof("POST", tokenURL, "", nonce)
		form := []Field{
			{Name: "grant_type", Value: jwtBearer},
			{Name: "assertion", Value: c.assertion(tokenURL)},
			{Name: "client_id", Value: c.clientID},
			{Name: "scope", Value: audience.Scope()},
			{Name: "resource", Value: c.base + audience.Path()},
		}
		headers := []Field{{Name: "DPoP", Value: dpop}, {Name: "Accept", Value: "application/json"}}
		answer, err := c.client.Send("POST", tokenURL, headers, FormBody(form))
		if err != nil {
			return nil, err
		}
		c.rememberNonce(tokenURL, "token", answer)
		json, _ := answer.JSON()
		errorCode := textOf(json, "error")
		if answer.Status == 400 && errorCode == "use_dpop_nonce" && !retried && answer.DPoPNonce != "" {
			retried = true
			continue
		}
		if answer.Status != 200 {
			description := textOf(json, "error_description")
			message := strings.TrimRight("the token endpoint refused "+audience.Scope()+" for "+c.name+": "+
				itoa(int64(answer.Status))+" "+errorCode+" "+description, " ")
			return nil, NewPepException("refused", message)
		}
		value := textOf(json, "access_token")
		if value == "" {
			return nil, NewPepException("transport", "the token endpoint answered 200 without an access_token")
		}
		kind := textOf(json, "token_type")
		if strings.ToLower(kind) != "dpop" {
			return nil, NewPepException("refused", "the token endpoint issued a token that is not DPoP-bound")
		}
		expiresIn := int64(60)
		if json.IsObject() {
			if expires, ok := json.Obj.Get("expires_in"); ok && expires.IsIntegral() {
				if v, ok := expires.AsInt(); ok && v >= 0 {
					expiresIn = v
				}
			}
		}
		life := expiresIn - renewBeforeSec
		if life < 0 {
			life = 0
		}
		return &heldToken{value: value, renewAt: time.Now().Add(time.Duration(life) * time.Second)}, nil
	}
}

func (c *Credential) fresh(audience Audience) string {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	held := c.tokens[audience.index()]
	if held != nil && time.Now().Before(held.renewAt) {
		return held.value
	}
	return ""
}

func (c *Credential) proof(method, rawURL, token, nonce string) string {
	signing := c.signingKey()
	claims := NewObject()
	claims.Set("jti", StringNode(RandomID()))
	claims.Set("htm", StringNode(method))
	claims.Set("htu", StringNode(HTU(rawURL)))
	claims.Set("iat", IntNode(time.Now().Unix()))
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims.Set("ath", StringNode(b64url(sum[:])))
	}
	if nonce != "" {
		claims.Set("nonce", StringNode(nonce))
	}
	header := NewObject()
	header.Set("typ", StringNode("dpop+jwt"))
	header.Set("jwk", ObjectNode(signing.JWK()))
	signed, err := signing.JWS(header, claims)
	if err != nil {
		return ""
	}
	return signed
}

func (c *Credential) assertion(audience string) string {
	now := time.Now().Unix()
	claims := NewObject()
	claims.Set("iss", StringNode(c.name))
	claims.Set("sub", StringNode(c.name))
	claims.Set("aud", StringNode(audience))
	claims.Set("iat", IntNode(now))
	claims.Set("exp", IntNode(now+assertionLifetimeSec))
	claims.Set("jti", StringNode(RandomID()))
	signed, err := c.signingKey().JWS(headerJWT(), claims)
	if err != nil {
		return ""
	}
	return signed
}

func headerJWT() *Object {
	h := NewObject()
	h.Set("typ", StringNode("JWT"))
	return h
}

func (c *Credential) signingKey() *SigningKey {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()
	return c.key.key
}

func (c *Credential) nonce(rawURL, role string) string {
	c.nonceMu.Lock()
	defer c.nonceMu.Unlock()
	return c.nonces[originOf(rawURL)+" "+role]
}

func (c *Credential) rememberNonce(rawURL, role string, answer Answer) {
	nonce := strings.TrimSpace(answer.DPoPNonce)
	if nonce == "" {
		return
	}
	c.nonceMu.Lock()
	c.nonces[originOf(rawURL)+" "+role] = nonce
	c.nonceMu.Unlock()
}

func textOf(node Node, field string) string {
	if !node.IsObject() {
		return ""
	}
	return TextField(node, field)
}

func originOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return ""
	}
	if parsed.Port() == "" {
		return parsed.Scheme + "://" + parsed.Hostname()
	}
	return parsed.Scheme + "://" + parsed.Hostname() + ":" + parsed.Port()
}

func readKey(path string) (loadedKey, error) {
	modified := mtime(path)
	pemText, err := os.ReadFile(path)
	if err != nil {
		return loadedKey{}, NewPepException("config", "the assertion key "+path+" could not be read: "+err.Error())
	}
	key, err := FromPEM(string(pemText))
	if err != nil {
		return loadedKey{}, err
	}
	return loadedKey{key: key, modified: modified}, nil
}

func mtime(path string) *int64 {
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	v := info.ModTime().UnixNano()
	return &v
}

func sameTime(left, right *int64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}
