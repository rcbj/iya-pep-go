// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Kind is Permit, Deny, or Unavailable. Only a Permit is a yes.
type Kind string

const (
	KindPermit      Kind = "PERMIT"
	KindDeny        Kind = "DENY"
	KindUnavailable Kind = "UNAVAILABLE"
)

// Decision is the answer. A Permit is the only yes. A Deny and an
// Unavailable are both a no, and both are HTTP 403.
type Decision struct {
	kind        Kind
	why         string
	obligations []Obligation
	advice      []Obligation
}

// Permit is a yes, with the obligations and advice the host must carry out.
func Permit(obligations, advice []Obligation) Decision {
	return Decision{kind: KindPermit, obligations: cloneObligations(obligations), advice: cloneObligations(advice)}
}

// Deny is a no, with why.
func Deny(why string) Decision {
	return Decision{kind: KindDeny, why: why}
}

// Unavailable is a no because the PEP could not decide.
func Unavailable(why string) Decision {
	return Decision{kind: KindUnavailable, why: why}
}

// Kind is PERMIT, DENY, or UNAVAILABLE.
func (d Decision) Kind() Kind { return d.kind }

// Why explains a Deny or an Unavailable.
func (d Decision) Why() string { return d.why }

// Obligations are empty unless the decision is a Permit.
func (d Decision) Obligations() []Obligation { return cloneObligations(d.obligations) }

// Advice is empty unless the decision is a Permit.
func (d Decision) Advice() []Obligation { return cloneObligations(d.advice) }

// IsPermit reports a Permit.
func (d Decision) IsPermit() bool { return d.kind == KindPermit }

// HTTPStatus is 200 for a Permit and 403 for everything else.
func (d Decision) HTTPStatus() int {
	if d.IsPermit() {
		return 200
	}
	return 403
}

// Copy returns a deep copy of a Permit. A Deny or an Unavailable is returned
// as it is.
func (d Decision) Copy() Decision {
	if d.kind != KindPermit {
		return d
	}
	return Permit(d.obligations, d.advice)
}

func cloneObligations(in []Obligation) []Obligation {
	if len(in) == 0 {
		return nil
	}
	out := make([]Obligation, len(in))
	for i := range in {
		out[i] = in[i].Copy()
	}
	return out
}
