// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import "strings"

// RootOf is the first segment of a catalogue property path.
func RootOf(propertyPath string) string {
	if propertyPath == "" {
		return ""
	}
	dot := strings.IndexByte(propertyPath, '.')
	if dot < 0 {
		return propertyPath
	}
	return propertyPath[:dot]
}

// EvaluationBody is the AuthZEN evaluation both modes decide.
func EvaluationBody(subject Subject, access Access, application string, supported []string) *Object {
	subjectJSON := NewObject()
	subjectJSON.Set("type", StringNode(subject.Kind))
	subjectJSON.Set("id", StringNode(subject.ID))
	if subject.Properties != nil && subject.Properties.Len() > 0 {
		subjectJSON.Set("properties", ObjectNode(subject.Properties.Copy()))
	}
	action := NewObject()
	action.Set("name", StringNode(access.Action))
	if access.ActionProperties != nil && access.ActionProperties.Len() > 0 {
		action.Set("properties", ObjectNode(access.ActionProperties.Copy()))
	}
	resource := NewObject()
	resource.Set("type", StringNode(access.ResourceType))
	resource.Set("id", StringNode(access.ResourceID))
	if access.ResourceProperties != nil && access.ResourceProperties.Len() > 0 {
		resource.Set("properties", ObjectNode(access.ResourceProperties.Copy()))
	}
	context := NewObject()
	if access.Context != nil {
		for _, key := range access.Context.Keys {
			context.Set(key, access.Context.Vals[key].Copy())
		}
	}
	context.Set("application", StringNode(application))
	context.Delete("supported_obligations")
	if len(supported) > 0 {
		context.Set("supported_obligations", StringsNode(supported))
	}
	body := NewObject()
	body.Set("subject", ObjectNode(subjectJSON))
	body.Set("action", ObjectNode(action))
	body.Set("resource", ObjectNode(resource))
	body.Set("context", ObjectNode(context))
	return body
}

// ObligationFrom reads an AuthZEN obligation object.
func ObligationFrom(value Node) (Obligation, bool) {
	if !value.IsObject() {
		return Obligation{}, false
	}
	id, ok := value.Obj.Get("id")
	if !ok || !id.IsText() {
		return Obligation{}, false
	}
	kind := "custom"
	if t, ok := value.Obj.Get("type"); ok && t.IsText() {
		kind = t.Str
	}
	properties := NewObject()
	if p, ok := value.Obj.Get("properties"); ok && p.IsObject() {
		properties = p.Obj.Copy()
	}
	return NewObligation(id.Str, kind, properties), true
}

// AdviceFrom reads the service's context.advice into the shape local hands.
func AdviceFrom(value Node) (Obligation, bool) {
	if !value.IsObject() {
		return Obligation{}, false
	}
	id, ok := value.Obj.Get("id")
	if !ok || !id.IsText() {
		return Obligation{}, false
	}
	properties := NewObject()
	if attributes, ok := value.Obj.Get("attributes"); ok && attributes.IsArray() {
		for _, attribute := range attributes.Arr {
			if !attribute.IsObject() {
				continue
			}
			name, ok := attribute.Obj.Get("id")
			if !ok || !name.IsText() {
				continue
			}
			raw, ok := attribute.Obj.Get("value")
			if !ok || raw.IsNull() {
				continue
			}
			text := ""
			if raw.IsText() {
				text = raw.Str
			} else {
				text = MustDump(raw)
			}
			existing, found := properties.Get(name.Str)
			switch {
			case !found:
				properties.Set(name.Str, StringNode(text))
			case existing.IsArray():
				existing.Arr = append(existing.Arr, StringNode(text))
				properties.Set(name.Str, existing)
			default:
				properties.Set(name.Str, ArrayNode([]Node{existing, StringNode(text)}))
			}
		}
	}
	return NewObligation(id.Str, id.Str, properties), true
}

// FreshCatalogue is a catalogue pull that changed.
type FreshCatalogue struct {
	Token string
	Roots map[string]bool
}

// PullSubjectRoots reads the central catalogue. A 304 with a token returns
// nil, meaning the previous roots stay.
func PullSubjectRoots(credential *Credential, base, token string) (*FreshCatalogue, error) {
	rawURL := base + "/xacml/pep/authzen-catalogue"
	var extra []Field
	if token != "" {
		extra = []Field{{Name: "If-None-Match", Value: `"` + token + `"`}}
	}
	answer, err := credential.Call(AudiencePEP, "GET", rawURL, "application/json", extra, nil)
	if err != nil {
		return nil, err
	}
	if answer.Status == 304 && token != "" {
		return nil, nil
	}
	if answer.Status != 200 {
		return nil, NewPepException("refused", "the catalogue pull answered "+itoa(int64(answer.Status)))
	}
	json, ok := answer.JSON()
	if !ok || !json.IsObject() {
		return nil, NewPepException("policy", "the catalogue pull is not JSON")
	}
	rows, ok := json.Obj.Get("rows")
	if !ok || !rows.IsArray() {
		return nil, NewPepException("policy", "the catalogue pull has no rows array")
	}
	roots := map[string]bool{}
	for _, row := range rows.Arr {
		if !row.IsObject() {
			continue
		}
		object, _ := row.Obj.Get("object")
		property, pok := row.Obj.Get("property")
		if object.IsText() && object.Str == "subject" && pok && property.IsText() {
			roots[RootOf(property.Str)] = true
		}
	}
	sync := ""
	if s, ok := json.Obj.Get("syncToken"); ok && s.IsText() {
		sync = s.Str
	}
	return &FreshCatalogue{Token: sync, Roots: roots}, nil
}
