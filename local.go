// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"encoding/xml"
	"strings"
	"time"

	"github.com/rcbj/iya-pep-go/engine"
)

const (
	pipNS          = "urn:sts:xacml:pip:1.0"
	xacmlNS        = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
	pipSubjectID   = "urn:oasis:names:tc:xacml:1.0:subject:subject-id"
	pipSubjectKind = "urn:sts:xacml:subject-kind"
	maxDesignators = 50
)

// Held is the policy set and catalogue a local PEP is deciding with.
type Held struct {
	Policies           *engine.Policies
	Catalogue          *Catalogue
	PolicyToken        string
	CatalogueToken     string
	SubjectDesignators []engine.Designator
}

// PullResult is one pull. Held is nil when nothing changed.
type PullResult struct {
	Changed bool
	Held    *Held
}

// PipAnswers is a PIP response, keyed without the issuer.
type PipAnswers struct {
	answers map[string][]engine.AttributeValue
}

// Resolve implements engine.Resolver. An absent designator is nil.
func (p *PipAnswers) Resolve(designator engine.Designator) []engine.AttributeValue {
	if p == nil {
		return nil
	}
	found, ok := p.answers[pipKey(designator.Category, designator.AttributeID, designator.DataType)]
	if !ok {
		return nil
	}
	out := make([]engine.AttributeValue, len(found))
	copy(out, found)
	return out
}

// PullSet pulls the bound application's policies and the catalogue.
func PullSet(credential *Credential, base, name string, held *Held) (*PullResult, error) {
	policiesURL := base + "/xacml/pep/policies?scope=bound-application&pep=" + quotePath(name)
	catalogueURL := base + "/xacml/pep/authzen-catalogue"
	policyToken := ""
	catalogueToken := ""
	if held != nil {
		policyToken = held.PolicyToken
		catalogueToken = held.CatalogueToken
	}
	policiesAnswer, err := credential.Call(AudiencePEP, "GET", policiesURL, "application/json", etagHeader(policyToken), nil)
	if err != nil {
		return nil, err
	}
	var policyRows []engine.PolicyDocument
	var freshPolicyToken string
	havePolicies := false
	switch {
	case policiesAnswer.Status == 304 && held != nil:
		havePolicies = false
	case policiesAnswer.Status == 200:
		json, ok := policiesAnswer.JSON()
		if !ok || !json.IsObject() {
			return nil, NewPepException("policy", "the policy pull is not JSON")
		}
		sync, _ := json.Obj.Get("syncToken")
		if sync.IsText() {
			freshPolicyToken = sync.Str
		} else {
			freshPolicyToken = unquoteETag(policiesAnswer.ETag)
		}
		policyRows, err = policyDocuments(json)
		if err != nil {
			return nil, err
		}
		havePolicies = true
	default:
		return nil, pullRefusal("the policy pull", policiesAnswer)
	}
	catalogueAnswer, err := credential.Call(AudiencePEP, "GET", catalogueURL, "application/json", etagHeader(catalogueToken), nil)
	if err != nil {
		return nil, err
	}
	var catalogue *Catalogue
	var freshCatalogueToken string
	switch {
	case catalogueAnswer.Status == 304 && held != nil:
		catalogue = nil
	case catalogueAnswer.Status == 200:
		json, ok := catalogueAnswer.JSON()
		if !ok || !json.IsObject() {
			return nil, NewPepException("policy", "the catalogue pull is not JSON")
		}
		sync, _ := json.Obj.Get("syncToken")
		if sync.IsText() {
			freshCatalogueToken = sync.Str
		} else {
			freshCatalogueToken = unquoteETag(catalogueAnswer.ETag)
		}
		parsed, refusal := CatalogueFromPull(json)
		if refusal != nil {
			return nil, NewPepException("policy", "the catalogue was refused: "+refusal.Code+" "+refusal.Message)
		}
		catalogue = parsed
	default:
		return nil, pullRefusal("the catalogue pull", catalogueAnswer)
	}
	if !havePolicies && catalogue == nil {
		return &PullResult{Changed: false}, nil
	}
	var compiled *engine.Policies
	keptPolicy := freshPolicyToken
	if havePolicies {
		compiled, err = engine.Compile(policyRows)
		if err != nil {
			return nil, NewPepException("policy", "the pulled set does not compile: "+err.Error())
		}
	} else {
		compiled = held.Policies
		keptPolicy = held.PolicyToken
	}
	keptCatalogue := catalogue
	keptCatalogueToken := freshCatalogueToken
	if catalogue == nil {
		keptCatalogue = held.Catalogue
		keptCatalogueToken = held.CatalogueToken
	}
	return &PullResult{Changed: true, Held: &Held{
		Policies: compiled, Catalogue: keptCatalogue, PolicyToken: keptPolicy,
		CatalogueToken: keptCatalogueToken, SubjectDesignators: compiled.Designators(engine.AccessSubject),
	}}, nil
}

// DecideLocal evaluates one request against the held set.
func DecideLocal(credential *Credential, base string, held *Held, body *Object, trusted Trusted, subjectID string, applicationSubject bool, now time.Time) (Decision, *Outcome) {
	mapped, refusal := MapEvaluation(ObjectNode(body), held.Catalogue, trusted)
	if refusal != nil {
		return Deny("the evaluation was refused (" + refusal.Code + "): " + refusal.Message), nil
	}
	pip := resolveSubject(credential, base, held, &mapped.Request, subjectID, applicationSubject)
	response := held.Policies.Evaluate(&mapped.Request, now, pip)
	result := OutcomeOf(response, mapped.Supported, mapped.Declared, held.Catalogue.ObligationsProfile)
	var decision Decision
	switch {
	case result.Fault:
		decision = Unavailable(result.Why)
	case result.Decision:
		var obligations []Obligation
		for _, handed := range result.Handed {
			if item, ok := ObligationFrom(ObjectNode(handed.Obligation)); ok {
				obligations = append(obligations, item)
			}
		}
		var advice []Obligation
		for _, item := range response.Advice {
			advice = append(advice, adviceOf(item))
		}
		decision = Permit(obligations, advice)
	default:
		decision = Deny(result.Why)
	}
	return decision, &result
}

// PipQuery is the PIP request for one subject and the designators the
// request did not already carry.
func PipQuery(subjectID string, applicationSubject bool, designators []engine.Designator) string {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<PIPRequest xmlns=\"" + pipNS + "\">\n")
	b.WriteString("  <Request xmlns=\"" + xacmlNS + "\" CombinedDecision=\"false\" ReturnPolicyIdList=\"false\">\n")
	b.WriteString("    <Attributes Category=\"" + engine.AccessSubject + "\">\n")
	b.WriteString("      <Attribute AttributeId=\"" + pipSubjectID + "\" IncludeInResult=\"true\">\n")
	b.WriteString("        <AttributeValue DataType=\"" + engine.StringURI + "\">" + xmlEscape(subjectID) + "</AttributeValue>\n")
	b.WriteString("      </Attribute>\n")
	if applicationSubject {
		b.WriteString("      <Attribute AttributeId=\"" + pipSubjectKind + "\" IncludeInResult=\"false\">\n")
		b.WriteString("        <AttributeValue DataType=\"" + engine.StringURI + "\">application</AttributeValue>\n")
		b.WriteString("      </Attribute>\n")
	}
	b.WriteString("    </Attributes>\n  </Request>\n")
	for _, designator := range designators {
		b.WriteString("  <AttributeDesignator xmlns=\"" + xacmlNS + "\" Category=\"" + xmlEscape(designator.Category) +
			"\" AttributeId=\"" + xmlEscape(designator.AttributeID) + "\" DataType=\"" +
			xmlEscape(designator.DataType) + "\" MustBePresent=\"false\"/>\n")
	}
	b.WriteString("</PIPRequest>\n")
	return b.String()
}

// ReadPipAnswer reads a PIP response. Garbage and a DOCTYPE are nothing.
func ReadPipAnswer(text string) *PipAnswers {
	out := &PipAnswers{answers: map[string][]engine.AttributeValue{}}
	if text == "" || strings.Contains(strings.ToUpper(text), "<!DOCTYPE") {
		return out
	}
	dec := xml.NewDecoder(strings.NewReader(text))
	root := ""
	var category, attributeID, dataType string
	inValue := false
	var valueText strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if root == "" {
				return &PipAnswers{answers: map[string][]engine.AttributeValue{}}
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if root == "" {
				root = t.Name.Local
				if root != "PIPResponse" {
					return &PipAnswers{answers: map[string][]engine.AttributeValue{}}
				}
			}
			switch t.Name.Local {
			case "Attributes":
				category = xmlAttr(t, "Category")
			case "Attribute":
				attributeID = xmlAttr(t, "AttributeId")
			case "AttributeValue":
				dataType = xmlAttr(t, "DataType")
				if dataType == "" {
					dataType = engine.StringURI
				}
				inValue = true
				valueText.Reset()
			}
		case xml.EndElement:
			if t.Name.Local == "AttributeValue" && inValue {
				key := pipKey(category, attributeID, dataType)
				lexical := strings.TrimSpace(valueText.String())
				out.answers[key] = append(out.answers[key], engine.AttributeValue{DataType: dataType, Value: lexical})
				inValue = false
			}
		case xml.CharData:
			if inValue {
				valueText.Write(t)
			}
		}
	}
	return out
}

func resolveSubject(credential *Credential, base string, held *Held, request *engine.Request, subjectID string, applicationSubject bool) *PipAnswers {
	carried := map[string]bool{}
	for _, category := range request.Categories {
		if category.Category != engine.AccessSubject {
			continue
		}
		for _, attribute := range category.Attributes {
			carried[category.Category+"\n"+attribute.AttributeID] = true
		}
	}
	var wanted []engine.Designator
	for _, designator := range held.SubjectDesignators {
		if len(wanted) >= maxDesignators {
			break
		}
		if !carried[designator.Category+"\n"+designator.AttributeID] {
			wanted = append(wanted, designator)
		}
	}
	if len(wanted) == 0 || subjectID == "" {
		return &PipAnswers{answers: map[string][]engine.AttributeValue{}}
	}
	query := PipQuery(subjectID, applicationSubject, wanted)
	answer, err := credential.Call(AudiencePEP, "POST", base+"/xacml/pip", "application/xml", nil, XMLBody(query))
	if err != nil || answer.Status != 200 {
		return &PipAnswers{answers: map[string][]engine.AttributeValue{}}
	}
	return ReadPipAnswer(answer.Body)
}

func adviceOf(advice engine.Obligation) Obligation {
	properties := NewObject()
	for _, assignment := range advice.Assignments {
		existing, found := properties.Get(assignment.AttributeID)
		switch {
		case !found:
			properties.Set(assignment.AttributeID, StringNode(assignment.Value))
		case existing.IsArray():
			existing.Arr = append(existing.Arr, StringNode(assignment.Value))
			properties.Set(assignment.AttributeID, existing)
		default:
			properties.Set(assignment.AttributeID, ArrayNode([]Node{existing, StringNode(assignment.Value)}))
		}
	}
	return NewObligation(advice.ID, advice.ID, properties)
}

func policyDocuments(json Node) ([]engine.PolicyDocument, error) {
	listed, ok := json.Obj.Get("policies")
	if !ok || !listed.IsArray() {
		return nil, NewPepException("policy", "the policy pull has no policies array")
	}
	rows := make([]engine.PolicyDocument, 0, len(listed.Arr))
	roots := 0
	for _, row := range listed.Arr {
		document := engine.PolicyDocument{
			PolicyID: nodeText(row, "policyId"),
			Kind:     nodeText(row, "kind"),
			Version:  nodeText(row, "version"),
			IsRoot:   nodeBool(row, "isRoot"),
			Document: nodeText(row, "document"),
		}
		if document.IsRoot {
			roots++
		}
		rows = append(rows, document)
	}
	if roots != 1 {
		note := nodeText(json, "rootNote")
		message := strings.TrimRight("the pulled set has no single root policy "+note, " ")
		return nil, NewPepException("policy", message)
	}
	return rows, nil
}

func pullRefusal(what string, answer Answer) *PepException {
	json, _ := answer.JSON()
	errorCode := ""
	description := ""
	if json.IsObject() {
		if text := TextField(json, "error"); text != "" {
			errorCode = text
		}
		if text := TextField(json, "error_description"); text != "" {
			description = text
		}
	}
	return NewPepException("refused", strings.TrimRight(what+" answered "+itoa(int64(answer.Status))+" "+errorCode+" "+description, " "))
}

func etagHeader(token string) []Field {
	if token == "" {
		return nil
	}
	return []Field{{Name: "If-None-Match", Value: `"` + token + `"`}}
}

func unquoteETag(etag string) string {
	text := strings.TrimSpace(etag)
	if strings.HasPrefix(text, "W/") {
		text = strings.TrimSpace(text[2:])
	}
	for strings.HasPrefix(text, `"`) {
		text = text[1:]
	}
	for strings.HasSuffix(text, `"`) {
		text = text[:len(text)-1]
	}
	return text
}

func nodeText(node Node, field string) string {
	if !node.IsObject() {
		return ""
	}
	return TextField(node, field)
}

func nodeBool(node Node, field string) bool {
	if !node.IsObject() {
		return false
	}
	value, ok := node.Obj.Get(field)
	return ok && value.IsBool() && value.Bool
}

func xmlEscape(text string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return replacer.Replace(text)
}

func xmlAttr(start xml.StartElement, name string) string {
	for _, attr := range start.Attr {
		if attr.Name.Local == name {
			return attr.Value
		}
	}
	return ""
}

func pipKey(category, attributeID, dataType string) string {
	return category + "\n" + attributeID + "\n" + dataType
}
