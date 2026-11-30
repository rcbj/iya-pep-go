// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Subject is who is asking. The host builds the claims map from its own
// sign-in. Properties keep insertion order.
type Subject struct {
	Kind       string
	ID         string
	Properties *Object
}

// User builds a subject of kind user. A nil properties map is empty.
func (Subject) User(id string, properties *Object) Subject {
	if properties == nil {
		properties = NewObject()
	}
	return Subject{Kind: "user", ID: id, Properties: properties}
}
