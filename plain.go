// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"encoding/json"
	"errors"
)

// Entry points that take plain Go values. A host library holds its
// configuration, its claims and its Shared Signals events as map[string]any
// (what encoding/json decodes into); these convert once, here, so the host
// does not marshal and parse each value itself. They add to the *Object and
// Node entry points and change none of them.
//
// A value goes through encoding/json, so it follows that package's rules:
// a float64 that holds a whole number (1000, as json.Unmarshal gives a
// number) is an integer literal, json.Number keeps its literal, and a value
// encoding/json cannot write (a channel, a function, NaN) is an error.

// NodeOf converts a plain Go value to a Node.
func NodeOf(value any) (Node, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return Node{}, NewPepException("value", "not a JSON value: "+err.Error())
	}
	node, ok := LoadBytes(raw)
	if !ok {
		return Node{}, NewPepException("value", "not a JSON value")
	}
	return node, nil
}

// ObjectOf converts a map to an Object. A nil map is an empty Object.
// Members are in key order, as encoding/json writes a map.
func ObjectOf(values map[string]any) (*Object, error) {
	if values == nil {
		return NewObject(), nil
	}
	node, err := NodeOf(values)
	if err != nil {
		return nil, err
	}
	if !node.IsObject() {
		return nil, NewPepException("value", "not a JSON object")
	}
	return node.Obj, nil
}

// FromMap reads a library's pep section held as a map, with FromJSON's
// rules: unknown members are refused, defaults fill what is left out, and
// the ranges are checked. A nil section is refused as FromJSON refuses one.
func (c *PepConfig) FromMap(section map[string]any, defaultPDPURL, defaultApplication string) (*PepConfig, error) {
	if section == nil {
		return nil, NewPepException("config", "pep must be an object")
	}
	obj, err := ObjectOf(section)
	if err != nil {
		detail := err.Error()
		var pe *PepException
		if errors.As(err, &pe) {
			detail = pe.Detail()
		}
		return nil, NewPepException("config", "pep must be an object: "+detail)
	}
	return c.FromJSON(obj, defaultPDPURL, defaultApplication)
}

// UserOf builds a user subject from a claims map. A nil map is no claims.
// A claim encoding/json cannot write is an error, so a host can answer
// Unavailable rather than decide on a subject that lost its claims.
func (Subject) UserOf(id string, claims map[string]any) (Subject, error) {
	props, err := ObjectOf(claims)
	if err != nil {
		return Subject{}, err
	}
	return Subject{}.User(id, props), nil
}

// OnPolicyEventMap is OnPolicyEvent for an event payload held as a map. A
// payload that cannot be converted is taken as an event naming no PEP, so a
// pull is still due: a lost nudge would leave stale policy until the poll.
func (p *Pep) OnPolicyEventMap(payload map[string]any) bool {
	obj, err := ObjectOf(payload)
	if err != nil {
		obj = NewObject()
	}
	return p.OnPolicyEvent(ObjectNode(obj))
}
