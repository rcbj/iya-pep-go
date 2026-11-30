// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"net/url"
	"strings"
)

const (
	// DefaultClientID is the seeded client the PEP asserts through.
	DefaultClientID = "sts-remote-pep"
	// DefaultPollIntervalMS is the poll when no signal stream is carrying events.
	DefaultPollIntervalMS int64 = 15_000
	// DefaultFallbackPollMS is the poll while a stream is requested.
	DefaultFallbackPollMS int64 = 300_000
	// DefaultHeartbeatIntervalMS is the heartbeat period.
	DefaultHeartbeatIntervalMS int64 = 30_000
	// DefaultTimeoutMS is the back-channel timeout.
	DefaultTimeoutMS int64 = 10_000
	// MaxPermitCacheMS is the longest a central Permit may be cached.
	MaxPermitCacheMS int64 = 60_000
	// DefaultPermitCacheMaxEntries is how many Permits the central cache
	// holds before it evicts the least recently used.
	DefaultPermitCacheMaxEntries int64 = 10_000
	// MaxPermitCacheMaxEntries is the largest permitCacheMaxEntries.
	MaxPermitCacheMaxEntries int64 = 1_000_000
)

var knownConfigKeys = map[string]bool{
	"name": true, "mode": true, "assertionKey": true, "clientId": true,
	"pdpUrl": true, "application": true, "pollIntervalMs": true,
	"fallbackPollMs": true, "heartbeatIntervalMs": true, "decisionRecords": true,
	"permitCacheMs": true, "permitCacheMaxEntries": true, "signals": true, "supportedObligations": true,
	"tlsCa": true, "timeoutMs": true,
}

// PepConfig is the pep section of a library's configuration. JSON members
// are camelCase.
type PepConfig struct {
	Name                  string
	Mode                  Mode
	AssertionKey          string
	ClientID              string
	PDPURL                string
	Application           string
	PollIntervalMS        int64
	FallbackPollMS        int64
	HeartbeatIntervalMS   int64
	DecisionRecords       bool
	PermitCacheMS         int64
	PermitCacheMaxEntries int64
	Signals               bool
	SupportedObligations  []string
	TLSCA                 string
	TimeoutMS             int64
}

// NewPepConfig builds a config with the package defaults. Mode local is the
// default because this port is one library.
func NewPepConfig(name string, mode Mode, assertionKey, pdpURL, application string) *PepConfig {
	if mode == "" {
		mode = ModeLocal
	}
	return &PepConfig{
		Name:                  name,
		Mode:                  mode,
		AssertionKey:          assertionKey,
		ClientID:              DefaultClientID,
		PDPURL:                pdpURL,
		Application:           application,
		PollIntervalMS:        DefaultPollIntervalMS,
		FallbackPollMS:        DefaultFallbackPollMS,
		HeartbeatIntervalMS:   DefaultHeartbeatIntervalMS,
		DecisionRecords:       true,
		PermitCacheMS:         0,
		PermitCacheMaxEntries: DefaultPermitCacheMaxEntries,
		Signals:               false,
		SupportedObligations:  nil,
		TimeoutMS:             DefaultTimeoutMS,
	}
}

// FromJSON reads a pep object. Unknown members are refused. defaultPDPURL and
// defaultApplication fill pdpUrl and application when the section omits them.
func (*PepConfig) FromJSON(section *Object, defaultPDPURL, defaultApplication string) (*PepConfig, error) {
	if section == nil {
		return nil, NewPepException("config", "pep must be an object")
	}
	for _, key := range section.Keys {
		if !knownConfigKeys[key] {
			return nil, NewPepException("config", "pep."+key+" is not a setting")
		}
	}
	modeText, err := configText(section, "mode", "local")
	if err != nil {
		return nil, err
	}
	mode, err := Mode("").Parse(modeText)
	if err != nil {
		return nil, err
	}
	name, err := configText(section, "name", "")
	if err != nil {
		return nil, err
	}
	key, err := configText(section, "assertionKey", "")
	if err != nil {
		return nil, err
	}
	pdp, err := configText(section, "pdpUrl", defaultPDPURL)
	if err != nil {
		return nil, err
	}
	app, err := configText(section, "application", defaultApplication)
	if err != nil {
		return nil, err
	}
	cfg := NewPepConfig(name, mode, key, pdp, app)
	client, err := configText(section, "clientId", DefaultClientID)
	if err != nil {
		return nil, err
	}
	cfg.ClientID = client
	if cfg.PollIntervalMS, err = configNumber(section, "pollIntervalMs", DefaultPollIntervalMS); err != nil {
		return nil, err
	}
	if cfg.FallbackPollMS, err = configNumber(section, "fallbackPollMs", DefaultFallbackPollMS); err != nil {
		return nil, err
	}
	if cfg.HeartbeatIntervalMS, err = configNumber(section, "heartbeatIntervalMs", DefaultHeartbeatIntervalMS); err != nil {
		return nil, err
	}
	if cfg.DecisionRecords, err = configFlag(section, "decisionRecords", true); err != nil {
		return nil, err
	}
	if cfg.PermitCacheMS, err = configNumber(section, "permitCacheMs", 0); err != nil {
		return nil, err
	}
	if cfg.PermitCacheMaxEntries, err = configNumber(section, "permitCacheMaxEntries", DefaultPermitCacheMaxEntries); err != nil {
		return nil, err
	}
	if cfg.Signals, err = configFlag(section, "signals", false); err != nil {
		return nil, err
	}
	obs, err := configObligations(section)
	if err != nil {
		return nil, err
	}
	cfg.SupportedObligations = obs
	ca, err := configText(section, "tlsCa", "")
	if err != nil {
		return nil, err
	}
	cfg.TLSCA = ca
	if cfg.TimeoutMS, err = configNumber(section, "timeoutMs", DefaultTimeoutMS); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks the ranges. A zero that is legal stays zero.
func (c *PepConfig) Validate() error {
	if c == nil {
		return NewPepException("config", "pep must be an object")
	}
	if c.Name == "" || len(c.Name) > 128 || !nameChars(c.Name) {
		return NewPepException("config", "pep.name must be 1 to 128 characters of [A-Za-z0-9._-]")
	}
	if c.AssertionKey == "" {
		return NewPepException("config", "pep.assertionKey must name the PEP's private key file")
	}
	if c.ClientID == "" {
		return NewPepException("config", "pep.clientId must not be empty")
	}
	if !httpURL(c.PDPURL) {
		return NewPepException("config", `pep.pdpUrl "`+c.PDPURL+`" is not an http(s) URL without a query`)
	}
	if c.Application == "" {
		return NewPepException("config", "pep.application must name the application the PEP is bound to")
	}
	if err := checkInterval("pollIntervalMs", c.PollIntervalMS, 1000); err != nil {
		return err
	}
	if err := checkInterval("fallbackPollMs", c.FallbackPollMS, 1000); err != nil {
		return err
	}
	if err := checkInterval("heartbeatIntervalMs", c.HeartbeatIntervalMS, 1000); err != nil {
		return err
	}
	if err := checkInterval("timeoutMs", c.TimeoutMS, 100); err != nil {
		return err
	}
	if c.PermitCacheMS > MaxPermitCacheMS {
		return NewPepException("config", "pep.permitCacheMs must be at most 60000")
	}
	if c.PermitCacheMaxEntries < 1 || c.PermitCacheMaxEntries > MaxPermitCacheMaxEntries {
		return NewPepException("config", "pep.permitCacheMaxEntries must be 1 to 1000000")
	}
	if c.PermitCacheMS > 0 && c.Mode == ModeLocal {
		return NewPepException("config", "pep.permitCacheMs is for central mode; a local PEP decides in process")
	}
	return nil
}

// Base is the PDP URL without a trailing slash.
func (c *PepConfig) Base() string {
	if c == nil {
		return ""
	}
	return strings.TrimRight(c.PDPURL, "/")
}

// Realm is the path segment after "realm", or empty when the URL has none.
func (c *PepConfig) Realm() string {
	if c == nil {
		return ""
	}
	parsed, err := url.Parse(c.PDPURL)
	if err != nil {
		return ""
	}
	parts := strings.Split(parsed.Path, "/")
	var segs []string
	for _, segment := range parts {
		if segment != "" {
			segs = append(segs, segment)
		}
	}
	for i, segment := range segs {
		if segment == "realm" {
			if i+1 < len(segs) {
				return segs[i+1]
			}
			return ""
		}
	}
	return ""
}

func checkInterval(key string, value, minimum int64) error {
	if value < minimum || value > 86_400_000 {
		return NewPepException("config", "pep."+key+" must be from "+itoa(minimum)+" to 86400000")
	}
	return nil
}

func nameChars(name string) bool {
	for _, char := range name {
		ok := (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') ||
			(char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-'
		if !ok {
			return false
		}
	}
	return true
}

func httpURL(raw string) bool {
	if raw == "" {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return false
	}
	if parsed.Hostname() == "" {
		return false
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return true
}

func configText(section *Object, key, fallback string) (string, error) {
	v, ok := section.Get(key)
	if !ok || v.IsNull() || v.Kind == NodeAbsent {
		return fallback, nil
	}
	if !v.IsText() {
		return "", NewPepException("config", "pep."+key+" must be a string")
	}
	return v.Str, nil
}

func configNumber(section *Object, key string, fallback int64) (int64, error) {
	v, ok := section.Get(key)
	if !ok || v.IsNull() || v.Kind == NodeAbsent {
		return fallback, nil
	}
	// Only an integer literal is taken: 1000.0 or 1e3 is refused, as the
	// Rust reference's as_u64() refuses any number written as a float.
	if !v.IsNumber() || !v.IsIntegral() {
		return 0, NewPepException("config", "pep."+key+" must be a non-negative integer")
	}
	n, ok := v.BigInt()
	if !ok || n.Sign() < 0 || n.BitLen() > 63 {
		return 0, NewPepException("config", "pep."+key+" must be a non-negative integer")
	}
	return n.Int64(), nil
}

func configFlag(section *Object, key string, fallback bool) (bool, error) {
	v, ok := section.Get(key)
	if !ok || v.IsNull() || v.Kind == NodeAbsent {
		return fallback, nil
	}
	if !v.IsBool() {
		return false, NewPepException("config", "pep."+key+" must be true or false")
	}
	return v.Bool, nil
}

func configObligations(section *Object) ([]string, error) {
	v, ok := section.Get("supportedObligations")
	if !ok || v.IsNull() || v.Kind == NodeAbsent {
		return nil, nil
	}
	if !v.IsArray() {
		return nil, NewPepException("config", "pep.supportedObligations must be an array")
	}
	out := make([]string, 0, len(v.Arr))
	for _, item := range v.Arr {
		if !item.IsText() {
			return nil, NewPepException("config", "pep.supportedObligations must be strings")
		}
		out = append(out, item.Str)
	}
	return out, nil
}

func itoa(v int64) string { return stringOfInt(v) }

func stringOfInt(v int64) string {
	neg := v < 0
	if neg {
		v = -v
	}
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
