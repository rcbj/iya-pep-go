// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	ns      = `xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"`
	funcURN = "urn:oasis:names:tc:xacml:1.0:function:"
	integer = "http://www.w3.org/2001/XMLSchema#integer"
)

func row(id string, isRoot bool, document string) PolicyDocument {
	kind := "Policy"
	if strings.HasPrefix(strings.TrimSpace(document), "<PolicySet") {
		kind = "PolicySet"
	}
	return PolicyDocument{PolicyID: id, Kind: kind, Version: "1.0", IsRoot: isRoot, Document: document}
}

func designatorXML(category, id, dataType string, must bool) string {
	return fmt.Sprintf(
		`<AttributeDesignator Category="%s" AttributeId="%s" DataType="%s" MustBePresent="%t"/>`,
		category, id, dataType, must)
}

func permitFor(id, who string) string {
	return fmt.Sprintf(
		`<Policy %s PolicyId="%s" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">
            <Target><AnyOf><AllOf>
              <Match MatchId="%sstring-equal"><AttributeValue DataType="%s">%s</AttributeValue>%s</Match>
            </AllOf></AnyOf></Target>
            <Rule RuleId="r" Effect="Permit"/>
           </Policy>`,
		ns, id, funcURN, StringURI, who, designatorXML(AccessSubject, "subject-id", StringURI, false))
}

func subject(id string) *Request {
	return &Request{Categories: []Category{{
		Category: AccessSubject,
		Attributes: []Attribute{{
			AttributeID: "subject-id",
			Values:      []AttributeValue{StringValue(id)},
		}},
	}}}
}

func setOf(id, alg, children string) string {
	return fmt.Sprintf(
		`<PolicySet %s PolicySetId="%s" PolicyCombiningAlgId="urn:oasis:names:tc:xacml:%s"><Target/>%s</PolicySet>`,
		ns, id, alg, children)
}

func TestDesignatorsCoverReferencedPolicies(t *testing.T) {
	referenced := fmt.Sprintf(
		`<Policy %s PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable">
            <VariableDefinition VariableId="age">
              <Apply FunctionId="%sinteger-one-and-only">%s</Apply>
            </VariableDefinition>
            <Rule RuleId="r" Effect="Permit">
              <Condition><Apply FunctionId="%sinteger-greater-than"><VariableReference VariableId="age"/>
                <AttributeValue DataType="%s">17</AttributeValue></Apply></Condition>
              <ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="Permit">
                <AttributeAssignmentExpression AttributeId="mail">%s</AttributeAssignmentExpression>
              </ObligationExpression></ObligationExpressions>
            </Rule>
           </Policy>`,
		ns, funcURN, designatorXML(AccessSubject, "age", integer, true),
		funcURN, integer, designatorXML(AccessSubject, "mail", StringURI, false))
	root := setOf("root", "3.0:policy-combining-algorithm:deny-overrides",
		"<PolicyIdReference>p</PolicyIdReference>"+permitFor("inline", "alice"))
	policies, err := Compile([]PolicyDocument{row("root", true, root), row("p", false, referenced)})
	if err != nil {
		t.Fatal(err)
	}
	if policies.Len() != 2 {
		t.Fatalf("len %d", policies.Len())
	}
	found := policies.Designators(AccessSubject)
	ids := make([]string, len(found))
	for i, d := range found {
		ids[i] = d.AttributeID
	}
	if strings.Join(ids, ",") != "age,mail,subject-id" {
		t.Fatalf("designators %v", ids)
	}
	if len(policies.Designators(Resource)) != 0 {
		t.Fatal("resource designators")
	}
	request := subject("bob")
	request.Categories[0].Attributes = append(request.Categories[0].Attributes, Attribute{
		AttributeID: "age",
		Values:      []AttributeValue{{DataType: integer, Value: "42"}},
	})
	response := policies.Evaluate(request, time.Unix(0, 0), NoResolver{})
	if response.Decision != DecisionPermit {
		t.Fatalf("decision %s", response.Decision)
	}
	if len(response.Obligations) != 1 {
		t.Fatalf("obligations %d", len(response.Obligations))
	}
	if len(response.Obligations[0].Assignments) != 0 {
		t.Fatal("mail is absent, so no assignment")
	}
	if response.StatusCode != StatusOK {
		t.Fatal(response.StatusCode)
	}
}

func TestCompileErrorNamesItsPolicy(t *testing.T) {
	bad := strings.ReplaceAll(permitFor("broken", "x"), "string-equal", "string-equal-ish")
	root := setOf("root", "3.0:policy-combining-algorithm:deny-overrides", "<PolicyIdReference>broken</PolicyIdReference>")
	_, err := Compile([]PolicyDocument{row("root", true, root), row("broken", false, bad)})
	ce, ok := err.(*CompileError)
	if !ok {
		t.Fatalf("%v", err)
	}
	if ce.PolicyID != "broken" || !strings.Contains(ce.Message, "string-equal-ish") {
		t.Fatal(ce)
	}
	_, err = Compile([]PolicyDocument{row("root", true, root)})
	ce, ok = err.(*CompileError)
	if !ok || ce.PolicyID != "root" || !strings.Contains(ce.Message, "broken") {
		t.Fatal(err)
	}
	looped := setOf("a", "3.0:policy-combining-algorithm:deny-overrides", "<PolicySetIdReference>a</PolicySetIdReference>")
	_, err = Compile([]PolicyDocument{row("a", true, looped)})
	ce, ok = err.(*CompileError)
	if !ok || ce.PolicyID != "a" {
		t.Fatal(err)
	}
	_, err = Compile([]PolicyDocument{row("x", true, "<Policy")})
	ce, ok = err.(*CompileError)
	if !ok || ce.PolicyID != "x" {
		t.Fatal(err)
	}
	cyclic := fmt.Sprintf(
		`<Policy %s PolicyId="v" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">
            <VariableDefinition VariableId="a"><VariableReference VariableId="b"/></VariableDefinition>
            <VariableDefinition VariableId="b"><Apply FunctionId="%snot"><VariableReference VariableId="a"/></Apply></VariableDefinition>
           </Policy>`, ns, funcURN)
	_, err = Compile([]PolicyDocument{row("v", true, cyclic)})
	ce, ok = err.(*CompileError)
	if !ok || !strings.Contains(ce.Message, "VariableDefinition") {
		t.Fatal(err)
	}
}

type ownerResolver struct{}

func (ownerResolver) Resolve(d Designator) []AttributeValue {
	if d.AttributeID == "owner" {
		return []AttributeValue{StringValue("a")}
	}
	return nil
}

func TestMissingMustBePresent(t *testing.T) {
	policy := fmt.Sprintf(
		`<Policy %s PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">
            <Rule RuleId="r" Effect="Permit"><Condition>
              <Apply FunctionId="%sstring-is-in"><AttributeValue DataType="%s">a</AttributeValue>%s</Apply>
            </Condition></Rule></Policy>`,
		ns, funcURN, StringURI, designatorXML(Resource, "owner", StringURI, true))
	policies, err := Compile([]PolicyDocument{row("p", true, policy)})
	if err != nil {
		t.Fatal(err)
	}
	response := policies.Evaluate(subject("alice"), time.Unix(0, 0), NoResolver{})
	if response.Decision != DecisionIndeterminate {
		t.Fatalf("%s", response.Decision)
	}
	if response.StatusCode != "urn:oasis:names:tc:xacml:1.0:status:missing-attribute" {
		t.Fatal(response.StatusCode)
	}
	response = policies.Evaluate(subject("alice"), time.Unix(0, 0), ownerResolver{})
	if response.Decision != DecisionPermit {
		t.Fatalf("resolved %s %s", response.Decision, response.StatusCode)
	}
}

func TestTargetIndexSkips(t *testing.T) {
	var children strings.Builder
	for i := 0; i < 20; i++ {
		children.WriteString(permitFor(fmt.Sprintf("p%d", i), fmt.Sprintf("user%d", i)))
	}
	children.WriteString(strings.ReplaceAll(permitFor("catch", "user7"), `Effect="Permit"`, `Effect="Deny"`))
	root := setOf("root", "1.0:policy-combining-algorithm:first-applicable", children.String())
	policies, err := Compile([]PolicyDocument{row("root", true, root)})
	if err != nil {
		t.Fatal(err)
	}
	if policies.tree.Nodes[policies.tree.Root].Index == nil {
		t.Fatal("expected an index")
	}
	decide := func(who string) Decision {
		return policies.Evaluate(subject(who), time.Unix(0, 0), NoResolver{}).Decision
	}
	if decide("user3") != DecisionPermit || decide("user19") != DecisionPermit || decide("nobody") != DecisionNotApplicable {
		t.Fatalf("%s %s %s", decide("user3"), decide("user19"), decide("nobody"))
	}
	integerPolicy := strings.ReplaceAll(strings.ReplaceAll(permitFor("q", "1"), StringURI, integer), "string-equal", "integer-equal")
	integerSet := setOf("root", "3.0:policy-combining-algorithm:deny-overrides",
		integerPolicy+strings.ReplaceAll(integerPolicy, `PolicyId="q"`, `PolicyId="r"`))
	policies, err = Compile([]PolicyDocument{row("root", true, integerSet)})
	if err != nil {
		t.Fatal(err)
	}
	request := subject("x")
	request.Categories[0].Attributes[0].Values = []AttributeValue{{DataType: integer, Value: "one"}}
	response := policies.Evaluate(request, time.Unix(0, 0), NoResolver{})
	if response.Decision != DecisionIndeterminate || response.StatusCode != "urn:oasis:names:tc:xacml:1.0:status:syntax-error" {
		t.Fatalf("%s %s", response.Decision, response.StatusCode)
	}
}

func TestGarbageDoesNotPanic(t *testing.T) {
	for _, document := range []string{
		"",
		"not xml",
		"<Policy/>",
		"<PolicySet PolicySetId='x' PolicyCombiningAlgId='nope'/>",
		"<!DOCTYPE x [<!ENTITY a 'b'>]><Policy/>",
		strings.Repeat("<Apply>", 100000),
		"<Policy>" + strings.Repeat("<a>", 300) + strings.Repeat("</a>", 300) + "</Policy>",
	} {
		if _, err := Compile([]PolicyDocument{row("x", true, document)}); err == nil {
			t.Fatalf("compiled %q", document[:min(40, len(document))])
		}
	}
	deep := fmt.Sprintf(
		`<Policy %s PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">
            <Rule RuleId="r" Effect="Permit"><Condition>%s<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#boolean">true</AttributeValue>%s</Condition></Rule></Policy>`,
		ns, strings.Repeat(fmt.Sprintf(`<Apply FunctionId="%snot">`, funcURN), 150), strings.Repeat("</Apply>", 150))
	policies, err := Compile([]PolicyDocument{row("p", true, deep)})
	if err != nil {
		t.Fatal(err)
	}
	if policies.Evaluate(subject("x"), time.Unix(0, 0), NoResolver{}).Decision != DecisionPermit {
		t.Fatal("deep")
	}
	if _, err := Compile(nil); err == nil {
		t.Fatal("empty set")
	}
	odd := [][2]string{
		{"integer", "170141183460469231731687303715884105727"},
		{"integer", "-170141183460469231731687303715884105728"},
		{"double", "NaN"},
		{"double", "-INF"},
		{"string", "\U0001F600\u0000"},
		{"dateTime", "999999999-12-31T24:59:60.999Z"},
		{"dateTime", "-999999999-01-01T00:00:00+99:99"},
		{"date", "0000-02-29"},
		{"dayTimeDuration", "P99999999999DT1S"},
		{"yearMonthDuration", "-P9999999999Y"},
		{"hexBinary", ""},
		{"base64Binary", "===="},
		{"anyURI", ""},
	}
	functions := [][2]string{
		{"1.0", "integer-add"},
		{"1.0", "integer-multiply"},
		{"1.0", "integer-subtract"},
		{"1.0", "integer-divide"},
		{"1.0", "integer-mod"},
		{"1.0", "integer-abs"},
		{"1.0", "double-divide"},
		{"1.0", "double-to-integer"},
		{"1.0", "round"},
		{"1.0", "string-regexp-match"},
		{"1.0", "n-of"},
		{"1.0", "x500Name-match"},
		{"1.0", "dateTime-less-than"},
		{"3.0", "string-substring"},
		{"3.0", "dateTime-add-dayTimeDuration"},
		{"3.0", "dateTime-subtract-yearMonthDuration"},
		{"3.0", "date-add-yearMonthDuration"},
		{"3.0", "any-of"},
		{"3.0", "map"},
		{"3.0", "string-concatenate"},
	}
	var body strings.Builder
	for _, f := range functions {
		for _, pair := range odd {
			for _, pair2 := range odd[:4] {
				value := strings.ReplaceAll(pair[1], "\u0000", "")
				body.WriteString(fmt.Sprintf(
					`<Rule RuleId="%d" Effect="Permit"><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:%s:function:%s">
                        <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#%s">%s</AttributeValue>
                        <AttributeValue DataType="http://www.w3.org/2001/XMLSchema#%s">%s</AttributeValue>
                        %s</Apply></Condition></Rule>`,
					body.Len(), f[0], f[1], pair[0], value, pair2[0], pair2[1],
					designatorXML(AccessSubject, "subject-id", StringURI, false)))
			}
		}
	}
	policy := fmt.Sprintf(
		`<Policy %s PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-unless-deny">%s</Policy>`,
		ns, body.String())
	policies, err = Compile([]PolicyDocument{row("p", true, policy)})
	if err != nil {
		t.Fatal(err)
	}
	whens := []time.Time{time.Unix(0, 0), time.Now(), time.Unix(-(1 << 40), 0)}
	for _, when := range whens {
		request := subject("x")
		for _, pair := range odd {
			request.Categories[0].Attributes[0].Values = append(request.Categories[0].Attributes[0].Values,
				AttributeValue{DataType: "http://www.w3.org/2001/XMLSchema#" + pair[0], Value: pair[1]})
		}
		response := policies.Evaluate(request, when, NoResolver{})
		if response.Decision != DecisionPermit {
			t.Fatalf("%s at %s", response.Decision, when)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
