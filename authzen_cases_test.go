// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/rcbj/iya-pep-go/engine"
)

const suppliedID = "urn:sts:xacml:authzen:supplied"

func TestAgreesWithTheSharedAuthzenTable(t *testing.T) {
	table := authzenTable(t)
	// A section the table lacks, or holds empty, must fail rather than
	// pass with zero cases run.
	for _, section := range []string{"catalogue", "requests", "obligations"} {
		if len(arrayOf(table, section)) == 0 {
			t.Fatalf("the table has no %s cases", section)
		}
	}
	var failures []string
	catalogue := runCatalogue(table, &failures)
	requests := runRequests(table, &failures)
	obligations := runObligations(table, &failures)
	if len(failures) != 0 {
		t.Fatalf("%d mismatch(es):\n%s", len(failures), strings.Join(failures, "\n"))
	}
	if catalogue != len(arrayOf(table, "catalogue")) || requests != len(arrayOf(table, "requests")) || obligations != len(arrayOf(table, "obligations")) {
		t.Fatalf("counts %d %d %d", catalogue, requests, obligations)
	}
}

func TestHandsAStepUpInTheServicesShape(t *testing.T) {
	response := engine.Response{
		Decision:   engine.DecisionPermit,
		StatusCode: engine.StatusOK,
		Obligations: []engine.Obligation{{
			ID: "urn:sts:xacml:authzen:obligation:step-up",
			Assignments: []engine.Assignment{
				{AttributeID: "urn:sts:xacml:authzen:acr_value", DataType: engine.StringURI, Value: "urn:acr:loa2"},
				{AttributeID: "amr_values", DataType: engine.StringURI, Value: "pwd"},
				{AttributeID: "amr_values", DataType: engine.StringURI, Value: "otp"},
			},
		}},
	}
	got := OutcomeOf(response, []string{"step-up"}, true, true)
	if !got.Decision || got.Fault || len(got.Handed) != 1 {
		t.Fatalf("%+v", got)
	}
	want, ok := Load(`{"id":"obligation-1","type":"step-up","properties":{"acr_value":"urn:acr:loa2","amr_values":["pwd","otp"]}}`)
	if !ok || !Equal(ObjectNode(got.Handed[0].Obligation), want) {
		t.Fatal(MustDump(ObjectNode(got.Handed[0].Obligation)))
	}
	refused := OutcomeOf(response, []string{"step-up"}, true, false)
	if refused.Decision || len(refused.Handed) != 0 || len(refused.Undischargeable) != 1 ||
		refused.Undischargeable[0] != "urn:sts:xacml:authzen:obligation:step-up" {
		t.Fatalf("%+v", refused)
	}
}

func TestBuildsTheRequestTheContainerBuilds(t *testing.T) {
	table := authzenTable(t)
	catalogue := &Catalogue{Rows: catalogueRows(t, table)}
	body, _ := Load(`{"subject":{"type":"user","id":"alice","properties":{"clearance":4}},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"},"context":{"application":"portal","source_ip":"192.0.2.25"}}`)
	mapped, refusal := MapEvaluation(body, catalogue, trustedPortal())
	if refusal != nil {
		t.Fatal(refusal)
	}
	request := mapped.Request
	if !request.ReturnPolicyIDList || request.CombinedDecision {
		t.Fatal("flags")
	}
	var order []string
	for _, category := range request.Categories {
		ids := make([]string, len(category.Attributes))
		for i, attribute := range category.Attributes {
			ids[i] = attribute.AttributeID
		}
		order = append(order, category.Category+" "+strings.Join(ids, ","))
	}
	want := []string{
		engine.AccessSubject + " " + strings.Join([]string{
			"urn:oasis:names:tc:xacml:1.0:subject:subject-id",
			"urn:sts:xacml:authzen:subject-type",
			"urn:example:clearance",
		}, ","),
		engine.Action + " urn:oasis:names:tc:xacml:1.0:action:action-id",
		engine.Resource + " " + strings.Join([]string{
			"urn:oasis:names:tc:xacml:1.0:resource:resource-id",
			"urn:sts:xacml:authzen:resource-type",
		}, ","),
		engine.Environment + " " + strings.Join([]string{
			"urn:sts:xacml:protocol", "urn:sts:xacml:realm", "urn:sts:xacml:authzen:caller",
			"urn:sts:xacml:authzen:application", suppliedID, "urn:example:source-ip",
		}, ","),
	}
	if len(order) != len(want) {
		t.Fatal(order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("got %v\nwant %v", order, want)
		}
	}
	for _, category := range request.Categories {
		for _, attribute := range category.Attributes {
			if !attribute.IncludeInResult || attribute.HasIssuer {
				t.Fatal(attribute.AttributeID)
			}
		}
	}
	clearance := findAttribute(request, "", "urn:example:clearance")
	if clearance == nil || clearance.Values[0].DataType != typeInteger || clearance.Values[0].Value != "4" {
		t.Fatal("clearance")
	}
	bareBody, _ := Load(`{"subject":{"type":"user","id":"a"},"action":{"name":"r"},"resource":{"type":"d","id":"1"}}`)
	bare, refusal := MapEvaluation(bareBody, catalogue, Trusted{Caller: "c"})
	if refusal != nil {
		t.Fatal(refusal)
	}
	realm := findAttribute(bare.Request, engine.Environment, "urn:sts:xacml:realm")
	if realm == nil || len(realm.Values) != 0 {
		t.Fatal("empty realm")
	}
	other, _ := Load(`{"subject":{"type":"user","id":"a"},"action":{"name":"r"},"resource":{"type":"d","id":"1"},"context":{"application":"other"}}`)
	_, refusal = MapEvaluation(other, catalogue, trustedPortal())
	if refusal == nil || refusal.Status != 403 || refusal.Code != "STS-AUTHZEN-0025" {
		t.Fatal(refusal)
	}
}

func TestReadsAPulledCatalogue(t *testing.T) {
	body, _ := Load(`{"rows":[{"object":"resource","property":"x","attributeId":"u:1"},{"object":"resource","property":"x","attributeId":"u:2"},{"object":"subject","property":"r","attributeId":"urn:sts:xacml:role"}],"settings":{"obligationsProfile":true}}`)
	catalogue, refusal := CatalogueFromPull(body)
	if refusal != nil || len(catalogue.Rows) != 1 || catalogue.Rows[0].AttributeID != "u:1" || !catalogue.ObligationsProfile {
		t.Fatal(refusal)
	}
	empty, refusal := CatalogueFromPull(mustNode(t, `{"rows":[]}`))
	if refusal != nil || empty.ObligationsProfile {
		t.Fatal("empty")
	}
	if _, refusal = CatalogueFromPull(mustNode(t, `{}`)); refusal == nil {
		t.Fatal("no rows")
	}
}

func TestAnFGAApplicationGetsTheServicesTwoFacts(t *testing.T) {
	body, _ := Load(`{"rows":[],"settings":{},"fgaApplications":["portal"]}`)
	catalogue, refusal := CatalogueFromPull(body)
	if refusal != nil || len(catalogue.FGAApplications) != 1 || catalogue.FGAApplications[0] != "portal" {
		t.Fatal(refusal)
	}
	eval, _ := Load(`{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},"resource":{"type":"doc","id":"1"}}`)
	plain, refusal := MapEvaluation(eval, catalogue, trustedPortal())
	if refusal != nil {
		t.Fatal(refusal)
	}
	fgaTrusted := trustedPortal()
	fgaTrusted.FGA = true
	fga, refusal := MapEvaluation(eval, catalogue, fgaTrusted)
	if refusal != nil {
		t.Fatal(refusal)
	}
	if findValues(plain.Request, engine.Resource, "urn:sts:xacml:fga:application") != nil {
		t.Fatal("plain")
	}
	app := findValues(fga.Request, engine.Resource, "urn:sts:xacml:fga:application")
	stage := findValues(fga.Request, engine.Environment, "urn:sts:xacml:fga:stage")
	if len(app) != 1 || app[0] != "portal" || len(stage) != 1 || stage[0] != "access" {
		t.Fatalf("%v %v", app, stage)
	}
	var resource *engine.Category
	for i := range fga.Request.Categories {
		if fga.Request.Categories[i].Category == engine.Resource {
			resource = &fga.Request.Categories[i]
		}
	}
	if resource == nil || resource.Attributes[len(resource.Attributes)-1].AttributeID != "urn:sts:xacml:fga:application" {
		t.Fatal("order")
	}
}

func authzenTable(t *testing.T) Node {
	t.Helper()
	raw, err := os.ReadFile("src/test/resources/authzen/authzen_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	node, ok := Load(string(raw))
	if !ok || !node.IsObject() {
		t.Fatal("table")
	}
	return node
}

func mustNode(t *testing.T, text string) Node {
	t.Helper()
	node, ok := Load(text)
	if !ok {
		t.Fatal(text)
	}
	return node
}

func arrayOf(table Node, key string) []Node {
	value, ok := table.Obj.Get(key)
	if !ok || !value.IsArray() {
		return nil
	}
	return value.Arr
}

// memberOf is a member of an object, and nothing for anything else.
func memberOf(node Node, key string) (Node, bool) {
	if !node.IsObject() {
		return Node{}, false
	}
	return node.Obj.Get(key)
}

func caseText(node Node, field string) string {
	return TextField(node, field)
}

func whatOf(node Node) string {
	text := caseText(node, "what")
	if text == "" {
		return "?"
	}
	return text
}

func runCatalogue(table Node, failures *[]string) int {
	passed := 0
	for _, one := range arrayOf(table, "catalogue") {
		value, _ := one.Obj.Get("value")
		_, refusal := ReadRow(value)
		got := ""
		if refusal != nil {
			got = refusal.Code
		}
		want := caseText(one, "code")
		if got == want {
			passed++
		} else {
			*failures = append(*failures, "catalogue "+whatOf(one)+": code "+got+", want "+want)
		}
	}
	return passed
}

func catalogueRows(t *testing.T, table Node) []Row {
	t.Helper()
	var rows []Row
	for _, value := range arrayOf(table, "rows") {
		row, refusal := ReadRow(value)
		if refusal != nil {
			t.Fatal(refusal)
		}
		rows = append(rows, row)
	}
	return rows
}

func trustedPortal() Trusted {
	return Trusted{Realm: "acme", Caller: "cn=pep-1,ou=users,dc=acme", Application: "portal"}
}

func runRequests(table Node, failures *[]string) int {
	catalogue := &Catalogue{Rows: nil}
	for _, value := range arrayOf(table, "rows") {
		row, refusal := ReadRow(value)
		if refusal != nil {
			*failures = append(*failures, "row "+refusal.Error())
			continue
		}
		catalogue.Rows = append(catalogue.Rows, row)
	}
	passed := 0
	for _, one := range arrayOf(table, "requests") {
		before := len(*failures)
		body, _ := one.Obj.Get("body")
		mapped, refusal := MapEvaluation(body, catalogue, trustedPortal())
		want := caseText(one, "code")
		if mapped != nil && want != "" {
			*failures = append(*failures, "request "+whatOf(one)+": accepted, want "+want)
		} else if refusal != nil && refusal.Code != want {
			*failures = append(*failures, "request "+whatOf(one)+": code "+refusal.Code+", want "+want+" ("+refusal.Message+")")
		} else if refusal != nil && refusal.Status != 400 {
			*failures = append(*failures, "request "+whatOf(one)+": status "+strconv.Itoa(refusal.Status)+", want 400")
		}
		if mapped != nil {
			if supplied, ok := one.Obj.Get("supplied"); ok && !supplied.IsNull() {
				got := suppliedOf(mapped.Request)
				if !Equal(got, supplied) {
					*failures = append(*failures, "request "+whatOf(one)+": supplied "+MustDump(got)+", want "+MustDump(supplied))
				}
			}
			if attributes, ok := one.Obj.Get("attributes"); ok && !attributes.IsNull() {
				got := mappedOf(mapped.Request)
				if !Equal(got, attributes) {
					*failures = append(*failures, "request "+whatOf(one)+": attributes "+MustDump(got)+", want "+MustDump(attributes))
				}
			}
		}
		if len(*failures) == before {
			passed++
		}
	}
	return passed
}

var fixedIDs = []string{
	"urn:oasis:names:tc:xacml:1.0:subject:subject-id",
	"urn:sts:xacml:authzen:subject-type",
	"urn:oasis:names:tc:xacml:1.0:action:action-id",
	"urn:oasis:names:tc:xacml:1.0:resource:resource-id",
	"urn:sts:xacml:authzen:resource-type",
	"urn:sts:xacml:protocol",
	"urn:sts:xacml:realm",
	"urn:sts:xacml:authzen:caller",
	"urn:sts:xacml:authzen:application",
	suppliedID,
}

func suppliedOf(request engine.Request) Node {
	var values []Node
	for _, category := range request.Categories {
		for _, attribute := range category.Attributes {
			if attribute.AttributeID == suppliedID {
				for _, value := range attribute.Values {
					values = append(values, StringNode(value.Value))
				}
			}
		}
	}
	if values == nil {
		values = []Node{}
	}
	return ArrayNode(values)
}

func mappedOf(request engine.Request) Node {
	var mapped []Node
	for _, category := range request.Categories {
		for _, attribute := range category.Attributes {
			if containsStr(fixedIDs, attribute.AttributeID) {
				continue
			}
			values := make([]Node, len(attribute.Values))
			for i, value := range attribute.Values {
				values[i] = StringNode(value.Value)
			}
			obj := NewObject()
			obj.Set("attributeId", StringNode(attribute.AttributeID))
			obj.Set("values", ArrayNode(values))
			mapped = append(mapped, ObjectNode(obj))
		}
	}
	if mapped == nil {
		mapped = []Node{}
	}
	return ArrayNode(mapped)
}

func runObligations(table Node, failures *[]string) int {
	passed := 0
	for _, one := range arrayOf(table, "obligations") {
		said, _ := one.Obj.Get("answer")
		var obligations []engine.Obligation
		if said.IsObject() {
			if listed, ok := said.Obj.Get("obligations"); ok && listed.IsArray() {
				for _, item := range listed.Arr {
					var assignments []engine.Assignment
					if item.IsObject() {
						if raw, ok := item.Obj.Get("assignments"); ok && raw.IsArray() {
							for _, assignment := range raw.Arr {
								assignments = append(assignments, engine.Assignment{
									AttributeID: caseText(assignment, "attributeId"),
									DataType:    engine.StringURI,
									Value:       caseText(assignment, "value"),
								})
							}
						}
					}
					obligations = append(obligations, engine.Obligation{ID: caseText(item, "id"), Assignments: assignments})
				}
			}
		}
		response := engine.Response{
			Decision: engineDecision(caseText(said, "decision")), Obligations: obligations, StatusCode: engine.StatusOK,
		}
		var supported []string
		declared := false
		if node, ok := one.Obj.Get("supported"); ok && node.IsArray() {
			declared = true
			for _, item := range node.Arr {
				if item.IsText() {
					supported = append(supported, item.Str)
				}
			}
		}
		profile := false
		if node, ok := one.Obj.Get("profile"); ok && node.IsBool() && node.Bool {
			profile = true
		}
		got := OutcomeOf(response, supported, declared, profile)
		expect, _ := one.Obj.Get("expect")
		var handed []string
		for _, item := range got.Handed {
			handed = append(handed, item.Kind)
		}
		// Every expectation is required: a missing one fails the case
		// rather than defaulting to the answer a broken PEP would give.
		var wrong []string
		if !expect.IsObject() {
			wrong = append(wrong, "expect missing")
		}
		var wantHanded []string
		if listed, ok := memberOf(expect, "handed"); ok && listed.IsArray() {
			for _, item := range listed.Arr {
				if item.IsText() {
					wantHanded = append(wantHanded, item.Str)
				}
			}
		} else {
			wrong = append(wrong, "expect.handed missing")
		}
		wantDecision := false
		if flag, ok := memberOf(expect, "decision"); ok && flag.IsBool() {
			wantDecision = flag.Bool
		} else {
			wrong = append(wrong, "expect.decision missing")
		}
		if got.Decision != wantDecision {
			wrong = append(wrong, "decision "+strconv.FormatBool(got.Decision)+", want "+strconv.FormatBool(wantDecision))
		}
		if strings.Join(handed, ",") != strings.Join(wantHanded, ",") {
			wrong = append(wrong, "handed "+strings.Join(handed, ",")+", want "+strings.Join(wantHanded, ","))
		}
		wantProblems := -1
		if n, ok := memberOf(expect, "problems"); ok && n.IsIntegral() {
			if v, ok := n.AsInt(); ok && v >= 0 {
				wantProblems = int(v)
			}
		}
		if wantProblems < 0 {
			wrong = append(wrong, "expect.problems missing")
		}
		if wantProblems >= 0 && len(got.ObligationProblems) != wantProblems {
			wrong = append(wrong, strconv.Itoa(len(got.ObligationProblems))+" problem(s), want "+strconv.Itoa(wantProblems))
		}
		for index, item := range got.Handed {
			id, _ := item.Obligation.Get("id")
			kind, _ := item.Obligation.Get("type")
			props, _ := item.Obligation.Get("properties")
			if !id.IsText() || id.Str != "obligation-"+strconv.Itoa(index+1) || kind.Str != item.Kind || !props.IsObject() {
				wrong = append(wrong, "handed object "+MustDump(ObjectNode(item.Obligation)))
			}
		}
		if len(wrong) == 0 {
			passed++
		} else {
			*failures = append(*failures, "obligations "+whatOf(one)+": "+strings.Join(wrong, "; "))
		}
	}
	return passed
}

func engineDecision(name string) engine.Decision {
	switch name {
	case "Permit":
		return engine.DecisionPermit
	case "Deny":
		return engine.DecisionDeny
	case "NotApplicable":
		return engine.DecisionNotApplicable
	default:
		return engine.DecisionIndeterminate
	}
}

func findAttribute(request engine.Request, category, id string) *engine.Attribute {
	for _, one := range request.Categories {
		if category != "" && one.Category != category {
			continue
		}
		for i := range one.Attributes {
			if one.Attributes[i].AttributeID == id {
				return &one.Attributes[i]
			}
		}
	}
	return nil
}

func findValues(request engine.Request, category, id string) []string {
	attribute := findAttribute(request, category, id)
	if attribute == nil {
		return nil
	}
	out := make([]string, len(attribute.Values))
	for i, value := range attribute.Values {
		out[i] = value.Value
	}
	return out
}
