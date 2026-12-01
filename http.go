// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxBody   = 8 * 1024 * 1024
	userAgent = "iya-pep-go/0.1.0"
)

// Field is one header or form field.
type Field struct {
	Name  string
	Value string
}

// Answer is a response, with the body read up to 8 MiB.
type Answer struct {
	Status          int
	ContentType     string
	Body            string
	DPoPNonce       string
	WWWAuthenticate string
	ETag            string
	// PolicyRevision is the policy pull's Policy-Revision header
	// (iya-sts#2352), or empty.
	PolicyRevision string
	// RetryAfter is the Retry-After header, or empty.
	RetryAfter string
}

// JSON parses the body. Invalid JSON is an absent node and false.
func (a Answer) JSON() (Node, bool) {
	if a.Body == "" {
		return Node{}, false
	}
	return Load(a.Body)
}

// BodyKind is json, form, or xml.
type BodyKind string

const (
	bodyJSON BodyKind = "json"
	bodyForm BodyKind = "form"
	bodyXML  BodyKind = "xml"
)

// Body is a request body.
type Body struct {
	Kind BodyKind
	JSON Node
	Form []Field
	XML  string
}

// JSONBody is an application/json body. A null node is the JSON text null
// when the caller passes a null node; use JSONBodyPresent to send a value.
func JSONBody(value Node) *Body {
	return &Body{Kind: bodyJSON, JSON: value}
}

// FormBody is an application/x-www-form-urlencoded body.
func FormBody(fields []Field) *Body {
	return &Body{Kind: bodyForm, Form: fields}
}

// XMLBody is an application/xml body.
func XMLBody(xml string) *Body {
	return &Body{Kind: bodyXML, XML: xml}
}

// HTTPClient talks to the service. Redirects are not followed.
type HTTPClient struct {
	client *http.Client
}

// NewHTTPClient builds a client. An empty tlsCa uses the default roots.
// A tlsCa that is not PEM is refused before anything is dialled.
func NewHTTPClient(ca string, timeout time.Duration) (*HTTPClient, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	roots, err := trustPool(ca)
	if err != nil {
		return nil, err
	}
	if roots != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return &HTTPClient{client: &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

// Send performs one request. A nil body on POST sends an empty payload.
func (c *HTTPClient) Send(method, rawURL string, headers []Field, body *Body) (Answer, error) {
	if c == nil || c.client == nil {
		return Answer{}, NewPepException("transport", rawURL+": no client")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return Answer{}, NewPepException("transport", rawURL+": the URL has no host")
	}
	var payload io.Reader
	var contentType string
	switch {
	case body == nil:
		if method == http.MethodPost {
			payload = strings.NewReader("")
		}
	case body.Kind == bodyJSON:
		contentType = "application/json"
		text := "null"
		if body.JSON.Kind != NodeNull && body.JSON.Kind != NodeAbsent {
			dumped, err := Dump(body.JSON)
			if err != nil {
				return Answer{}, NewPepException("transport", rawURL+": "+err.Error())
			}
			text = dumped
		}
		payload = strings.NewReader(text)
	case body.Kind == bodyForm:
		contentType = "application/x-www-form-urlencoded"
		payload = strings.NewReader(EncodeForm(body.Form))
	default:
		contentType = "application/xml"
		payload = strings.NewReader(body.XML)
	}
	req, err := http.NewRequest(method, rawURL, payload)
	if err != nil {
		return Answer{}, NewPepException("transport", rawURL+": "+err.Error())
	}
	req.Header.Set("User-Agent", userAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, header := range headers {
		req.Header.Add(header.Name, header.Value)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return Answer{}, NewPepException("transport", rawURL+": "+err.Error())
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Answer{}, NewPepException("transport", rawURL+": "+err.Error())
	}
	if len(raw) > maxBody {
		return Answer{}, NewPepException("transport", rawURL+" answered more than "+itoa(maxBody)+" bytes")
	}
	answer := Answer{
		Status:          resp.StatusCode,
		ContentType:     resp.Header.Get("Content-Type"),
		Body:            string(raw),
		DPoPNonce:       resp.Header.Get("Dpop-Nonce"),
		ETag:            resp.Header.Get("Etag"),
		PolicyRevision:  resp.Header.Get("Policy-Revision"),
		RetryAfter:      resp.Header.Get("Retry-After"),
		WWWAuthenticate: strings.Join(resp.Header.Values("Www-Authenticate"), ", "),
	}
	return answer, nil
}

// HTU is the URL without its query and fragment, as a DPoP htu.
func HTU(raw string) string {
	end := len(raw)
	if i := strings.IndexByte(raw, '?'); i >= 0 && i < end {
		end = i
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 && i < end {
		end = i
	}
	return raw[:end]
}

// EncodeForm is application/x-www-form-urlencoded. Space is +, and ~ is left
// as itself, matching quote(safe="*-._") then %20 replaced with +.
func EncodeForm(fields []Field) string {
	if len(fields) == 0 {
		return ""
	}
	parts := make([]string, len(fields))
	for i, field := range fields {
		parts[i] = formEncode(field.Name) + "=" + formEncode(field.Value)
	}
	return strings.Join(parts, "&")
}

func formEncode(text string) string {
	return quote(text, false, true)
}

// quotePath encodes a policy query value. ~ becomes %7E. Space stays %20.
func quotePath(text string) string {
	return quote(text, true, false)
}

func quote(text string, escapeTilde, spaceAsPlus bool) string {
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '*' || (isUnreserved(r) && !(escapeTilde && r == '~')):
			b.WriteRune(r)
		case r == ' ' && spaceAsPlus:
			b.WriteByte('+')
		default:
			raw := []byte(string(r))
			for i := 0; i < len(raw); i++ {
				b.WriteByte('%')
				b.WriteByte(hexUpper[raw[i]>>4])
				b.WriteByte(hexUpper[raw[i]&0x0f])
			}
		}
	}
	return b.String()
}

func isUnreserved(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
		r == '_' || r == '.' || r == '-' || r == '~'
}

const hexUpper = "0123456789ABCDEF"

func trustPool(ca string) (*x509.CertPool, error) {
	if strings.TrimSpace(ca) == "" {
		return nil, nil
	}
	var blocks []string
	for _, part := range strings.Split(ca, "-----END CERTIFICATE-----") {
		block := strings.TrimSpace(part)
		if !strings.Contains(block, "BEGIN CERTIFICATE") {
			continue
		}
		pemText := block + "\n-----END CERTIFICATE-----\n"
		seen := false
		for _, held := range blocks {
			if held == pemText {
				seen = true
				break
			}
		}
		if !seen {
			blocks = append(blocks, pemText)
		}
	}
	if len(blocks) == 0 {
		return nil, NewPepException("config", "tlsCa holds no PEM certificate")
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	// Each block is parsed on its own and the first that does not parse
	// refuses the configuration, as the Rust reference does: AppendCertsFromPEM
	// over the joined text would succeed if ANY block parsed and silently
	// drop the rest.
	for _, text := range blocks {
		block, _ := pem.Decode([]byte(text))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, NewPepException("config", "tlsCa is not a PEM trust anchor")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, NewPepException("config", "tlsCa is not a PEM trust anchor")
		}
		pool.AddCert(cert)
	}
	return pool, nil
}
