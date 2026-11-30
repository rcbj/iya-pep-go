// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"os"
	"strconv"
	"testing"

	"github.com/rcbj/iya-pep-go/engine"
)

func TestEveryRowOfTheTableIsEnforcedDenyBiased(t *testing.T) {
	raw, err := os.ReadFile("src/test/resources/corpus/enforcement.json")
	if err != nil {
		t.Fatal(err)
	}
	table, ok := Load(string(raw))
	if !ok {
		t.Fatal("table")
	}
	cases, _ := table.Obj.Get("cases")
	if !cases.IsArray() || len(cases.Arr) != 7 {
		t.Fatal(len(cases.Arr))
	}
	var wrong []string
	for index, one := range cases.Arr {
		status := engine.StatusOK
		if TextField(one, "decision") == "Indeterminate" {
			status = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
		}
		response := engine.Response{
			Decision: engineDecision(TextField(one, "decision")), StatusCode: status,
			Obligations: obligationIDs(one),
		}
		got := OutcomeOf(response, nil, false, false)
		flag, ok := one.Obj.Get("deny-biased")
		if !ok || !flag.IsBool() {
			wrong = append(wrong, "case "+strconv.Itoa(index)+": deny-biased missing")
			continue
		}
		want := flag.Bool
		if got.Decision != want {
			wrong = append(wrong, "case "+strconv.Itoa(index)+": allowed "+strconv.FormatBool(got.Decision))
		}
	}
	if len(wrong) != 0 {
		t.Fatal(wrong)
	}
}

func TestOnlyAProcessingOrSyntaxErrorIsAFault(t *testing.T) {
	missing := OutcomeOf(indeterminate("urn:oasis:names:tc:xacml:1.0:status:missing-attribute"), nil, false, false)
	if missing.Decision || missing.Fault {
		t.Fatal("missing-attribute")
	}
	for _, status := range []string{
		"urn:oasis:names:tc:xacml:1.0:status:processing-error",
		"urn:oasis:names:tc:xacml:1.0:status:syntax-error",
	} {
		got := OutcomeOf(indeterminate(status), nil, false, false)
		if got.Decision || !got.Fault {
			t.Fatal(status)
		}
	}
}

func indeterminate(status string) engine.Response {
	return engine.Response{Decision: engine.DecisionIndeterminate, StatusCode: status}
}

func obligationIDs(one Node) []engine.Obligation {
	listed, ok := one.Obj.Get("obligations")
	if !ok || !listed.IsArray() {
		return nil
	}
	out := make([]engine.Obligation, 0, len(listed.Arr))
	for _, item := range listed.Arr {
		if item.IsText() {
			out = append(out, engine.Obligation{ID: item.Str})
		}
	}
	return out
}
