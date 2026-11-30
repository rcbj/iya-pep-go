// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestFromMapReadsWhatFromJSONReads(t *testing.T) {
	key := keyFile(t, "plain-same")
	text := `{"name":"pep-orders","mode":"central","assertionKey":` + jsonString(key) +
		`,"permitCacheMs":0,"timeoutMs":2500,"supportedObligations":["urn:example:log"],"signals":true}`
	obj, ok := ParseObject(text)
	if !ok {
		t.Fatal("fixture")
	}
	want, err := new(PepConfig).FromJSON(obj, "https://sts.example/realm/r1", "orders")
	if err != nil {
		t.Fatal(err)
	}
	// What json.Unmarshal gives a host: numbers are float64.
	var section map[string]any
	if err := json.Unmarshal([]byte(text), &section); err != nil {
		t.Fatal(err)
	}
	got, err := new(PepConfig).FromMap(section, "https://sts.example/realm/r1", "orders")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FromMap %+v, FromJSON %+v", got, want)
	}
	if got.PermitCacheMS != 0 || got.TimeoutMS != 2500 {
		t.Fatalf("numbers %d %d", got.PermitCacheMS, got.TimeoutMS)
	}
}

func TestFromMapKeepsFromJSONsRefusals(t *testing.T) {
	key := keyFile(t, "plain-refuse")
	cases := map[string]map[string]any{
		"is not a setting":            {"name": "p", "assertionKey": key, "pollIntervalMS": 1000.0},
		"must be a non-negative":      {"name": "p", "assertionKey": key, "timeoutMs": 1000.5},
		"must be a string":            {"name": 7, "assertionKey": key},
		"must be at most 60000":       {"name": "p", "mode": "central", "assertionKey": key, "permitCacheMs": 60001},
		"pep must be an object":       nil,
		"not a JSON value":            {"name": "p", "assertionKey": key, "timeoutMs": math.NaN()},
		"must name the PEP's private": {"name": "p"},
	}
	for want, section := range cases {
		_, err := new(PepConfig).FromMap(section, "https://sts.example/realm/r1", "orders")
		var pe *PepException
		if err == nil || !errors.As(err, &pe) || pe.Code() != "config" || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
}

func TestUserOfCarriesNestedClaims(t *testing.T) {
	subject, err := Subject{}.UserOf("alice", map[string]any{
		"acr": "urn:example:mfa", "groups": []any{"buyers", "staff"},
		"address": map[string]any{"country": "US"}, "age": 41.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if subject.Kind != "user" || subject.ID != "alice" {
		t.Fatal(subject)
	}
	if text := MustDump(ObjectNode(subject.Properties)); text !=
		`{"acr":"urn:example:mfa","address":{"country":"US"},"age":41,"groups":["buyers","staff"]}` {
		t.Fatal(text)
	}
	empty, err := Subject{}.UserOf("bob", nil)
	if err != nil || empty.Properties == nil || empty.Properties.Len() != 0 {
		t.Fatal(empty, err)
	}
	if _, err := (Subject{}).UserOf("eve", map[string]any{"bad": make(chan int)}); err == nil {
		t.Fatal("a claim encoding/json cannot write was taken")
	}
}

func TestOnPolicyEventMapIgnoresAnotherPEPsEvent(t *testing.T) {
	p := mustCreate(t, centralConfig(t, "https://sts.example/realm/r1", "plain-event"))
	if p.OnPolicyEventMap(map[string]any{"pep": "someone-else"}) {
		t.Fatal("took another PEP's event")
	}
	if !p.OnPolicyEventMap(map[string]any{"pep": testName}) {
		t.Fatal("refused its own event")
	}
	// A payload that cannot be converted still means a pull is due.
	if !p.OnPolicyEventMap(map[string]any{"bad": make(chan int)}) {
		t.Fatal("a payload that cannot be converted lost the nudge")
	}
	status := p.Status()
	if status.EventsIgnored != 1 || status.EventsReceived != 2 {
		t.Fatalf("ignored %d received %d", status.EventsIgnored, status.EventsReceived)
	}
}

func jsonString(text string) string {
	raw, _ := json.Marshal(text)
	return string(raw)
}
