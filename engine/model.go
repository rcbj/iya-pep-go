// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Package engine is the local PDP: a lightweight XACML 3.0 engine.
// It evaluates what iya-sts sends a PEP. sts-xacml remains the reference;
// the OASIS corpus holds every decision to that engine's answer.
package engine

// Categories and the status of a decision that is not Indeterminate.
const (
	AccessSubject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
	Resource      = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"
	Action        = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
	Environment   = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"
	StatusOK      = "urn:oasis:names:tc:xacml:1.0:status:ok"
	StringURI     = "http://www.w3.org/2001/XMLSchema#string"
)

// Decision is the four-valued XACML decision. Extended Indeterminates are
// folded into Indeterminate.
type Decision int

const (
	DecisionPermit Decision = iota
	DecisionDeny
	DecisionNotApplicable
	DecisionIndeterminate
)

// String is the decision name a response carries.
func (d Decision) String() string {
	switch d {
	case DecisionPermit:
		return "Permit"
	case DecisionDeny:
		return "Deny"
	case DecisionNotApplicable:
		return "NotApplicable"
	default:
		return "Indeterminate"
	}
}

// PolicyDocument is one row of a policy pull, and of a corpus case.
type PolicyDocument struct {
	PolicyID string
	Kind     string
	Version  string
	IsRoot   bool
	Document string
}

// AttributeValue is a datatype URI and its lexical form.
type AttributeValue struct {
	DataType string
	Value    string
}

// StringValue is an xs:string attribute value.
func StringValue(value string) AttributeValue {
	return AttributeValue{DataType: StringURI, Value: value}
}

// Attribute is one attribute of a request category.
type Attribute struct {
	AttributeID     string
	Issuer          string
	HasIssuer       bool
	IncludeInResult bool
	Values          []AttributeValue
}

// Category is one category of a request. A category may appear more than once.
type Category struct {
	Category   string
	HasContent bool
	Attributes []Attribute
}

// Request is a request built in code.
type Request struct {
	ReturnPolicyIDList bool
	CombinedDecision   bool
	Categories         []Category
}

// Designator is what an attribute designator asks the PIP for.
type Designator struct {
	Category    string
	AttributeID string
	DataType    string
	Issuer      string
	HasIssuer   bool
}

func (d Designator) less(o Designator) bool {
	if d.Category != o.Category {
		return d.Category < o.Category
	}
	if d.AttributeID != o.AttributeID {
		return d.AttributeID < o.AttributeID
	}
	if d.DataType != o.DataType {
		return d.DataType < o.DataType
	}
	if d.HasIssuer != o.HasIssuer {
		return !d.HasIssuer
	}
	return d.Issuer < o.Issuer
}

// Assignment is one attribute assignment of an obligation or advice.
// Value is the datatype's canonical lexical form.
type Assignment struct {
	AttributeID string
	Category    string
	HasCategory bool
	Issuer      string
	HasIssuer   bool
	DataType    string
	Value       string
}

// Obligation is an obligation or an advice.
type Obligation struct {
	ID          string
	Assignments []Assignment
}

// Response is the answer to one request.
type Response struct {
	Decision    Decision
	Obligations []Obligation
	Advice      []Obligation
	StatusCode  string
}

// CompileError is why a set of policies could not be compiled.
type CompileError struct {
	PolicyID string
	Message  string
}

func (e *CompileError) Error() string {
	return "policy " + e.PolicyID + ": " + e.Message
}

// Resolver answers a designator the request does not satisfy.
// A nil slice is an empty bag.
type Resolver interface {
	Resolve(designator Designator) []AttributeValue
}

// NoResolver leaves every unsatisfied designator an empty bag.
type NoResolver struct{}

// Resolve implements Resolver.
func (NoResolver) Resolve(Designator) []AttributeValue { return nil }
