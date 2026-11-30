// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Mode says who decides. Local is the engine in this process. Central asks
// the service for every decision.
type Mode string

const (
	ModeCentral Mode = "central"
	ModeLocal   Mode = "local"
)

// AsString is the JSON value.
func (m Mode) AsString() string { return string(m) }

// Parse reads central or local.
func (Mode) Parse(text string) (Mode, error) {
	switch text {
	case "central":
		return ModeCentral, nil
	case "local":
		return ModeLocal, nil
	default:
		return "", NewPepException("config", `pep.mode is "`+text+`"; it must be central or local`)
	}
}
