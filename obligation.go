// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Obligation is an obligation or a piece of advice the host must act on.
// Properties are JSON values: a string, or an array when an attribute repeats.
type Obligation struct {
	ID         string
	Kind       string
	Properties *Object
}

// NewObligation builds an obligation. A nil properties map is empty.
func NewObligation(id, kind string, properties *Object) Obligation {
	if properties == nil {
		properties = NewObject()
	}
	return Obligation{ID: id, Kind: kind, Properties: properties}
}

// Copy deep-copies the properties.
func (o Obligation) Copy() Obligation {
	return Obligation{ID: o.ID, Kind: o.Kind, Properties: o.Properties.Copy()}
}
