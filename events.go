// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// EventStream is whether the host's signal stream can carry
// pep-policies-changed.
type EventStream string

const (
	EventStreamNone      EventStream = "none"
	EventStreamRequested EventStream = "requested"
	EventStreamExcluded  EventStream = "excluded"
	EventStreamDown      EventStream = "down"
)

// AsString is the heartbeat's policyEvents value.
func (e EventStream) AsString() string { return string(e) }
