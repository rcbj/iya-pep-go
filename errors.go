// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import "fmt"

// PepException is an error the package reports. Code is config, transport,
// refused, or policy.
type PepException struct {
	code   string
	detail string
}

// NewPepException builds an error whose text is "code: detail".
func NewPepException(code, detail string) *PepException {
	return &PepException{code: code, detail: detail}
}

// Error is the code and the detail.
func (e *PepException) Error() string {
	if e == nil {
		return ""
	}
	return e.code + ": " + e.detail
}

// Code is config, transport, refused, or policy.
func (e *PepException) Code() string {
	if e == nil {
		return ""
	}
	return e.code
}

// Detail is the message without the code.
func (e *PepException) Detail() string {
	if e == nil {
		return ""
	}
	return e.detail
}

// Format lets a log line print the error.
func (e *PepException) Format(f fmt.State, verb rune) {
	fmt.Fprintf(f, "%s", e.Error())
}
