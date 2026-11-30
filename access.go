// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Access is what the subject wants to do, to what.
type Access struct {
	Action             string
	ResourceType       string
	ResourceID         string
	ActionProperties   *Object
	ResourceProperties *Object
	Context            *Object
}

// Of builds an access. Property maps start empty.
func (Access) Of(action, resourceType, resourceID string) Access {
	return Access{
		Action:             action,
		ResourceType:       resourceType,
		ResourceID:         resourceID,
		ActionProperties:   NewObject(),
		ResourceProperties: NewObject(),
		Context:            NewObject(),
	}
}
