// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	corpusVersion = 1
	corpusSHA256  = "d28672aefda0f4c4d6135afce21ac32030b66f4502043d5ebc6f17351d31cc91"
)

func corpusDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "src", "test", "resources", "corpus")
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestManifestIsThePinnedCorpus(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(corpusDir(t), "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	version, _ := manifest["version"].(float64)
	if int(version) != corpusVersion {
		t.Fatalf("version %v", manifest["version"])
	}
	if manifest["sha256"] != corpusSHA256 {
		t.Fatalf("sha256 %v", manifest["sha256"])
	}
}

func TestEveryCaseFileIsPresent(t *testing.T) {
	dir := corpusDir(t)
	raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Cases struct {
			Oasis int `json:"oasis"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "oasis", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != manifest.Cases.Oasis {
		t.Fatalf("files %d wanted %d", len(matches), manifest.Cases.Oasis)
	}
}

type corpusAssignment struct {
	AttributeID string  `json:"attributeId"`
	Category    *string `json:"category"`
	Issuer      *string `json:"issuer"`
	DataType    string  `json:"dataType"`
	Value       string  `json:"value"`
}

type corpusObligation struct {
	ID          string             `json:"id"`
	Assignments []corpusAssignment `json:"assignments"`
}

type corpusCase struct {
	Name     string `json:"name"`
	Policies []struct {
		PolicyID string `json:"policyId"`
		Kind     string `json:"kind"`
		Version  string `json:"version"`
		IsRoot   bool   `json:"isRoot"`
		Document string `json:"document"`
	} `json:"policies"`
	Request struct {
		ReturnPolicyIDList bool `json:"returnPolicyIdList"`
		CombinedDecision   bool `json:"combinedDecision"`
		Categories         []struct {
			Category   string `json:"category"`
			HasContent bool   `json:"hasContent"`
			Attributes []struct {
				AttributeID     string  `json:"attributeId"`
				Issuer          *string `json:"issuer"`
				IncludeInResult bool    `json:"includeInResult"`
				Values          []struct {
					DataType string `json:"dataType"`
					Value    string `json:"value"`
				} `json:"values"`
			} `json:"attributes"`
		} `json:"categories"`
	} `json:"request"`
	Expected struct {
		Decision    string             `json:"decision"`
		Obligations []corpusObligation `json:"obligations"`
		Advice      []corpusObligation `json:"advice"`
	} `json:"expected"`
}

func sameAssignment(want corpusAssignment, got Assignment) bool {
	if want.AttributeID != got.AttributeID || want.DataType != got.DataType || want.Value != got.Value {
		return false
	}
	if (want.Category == nil) != !got.HasCategory {
		return false
	}
	if want.Category != nil && *want.Category != got.Category {
		return false
	}
	if (want.Issuer == nil) != !got.HasIssuer {
		return false
	}
	if want.Issuer != nil && *want.Issuer != got.Issuer {
		return false
	}
	return true
}

func sameObligations(want []corpusObligation, got []Obligation) bool {
	if len(want) != len(got) {
		return false
	}
	used := make([]bool, len(got))
	for _, w := range want {
		found := false
		for i, g := range got {
			if used[i] || w.ID != g.ID || len(w.Assignments) != len(g.Assignments) {
				continue
			}
			usedA := make([]bool, len(g.Assignments))
			ok := true
			for _, wa := range w.Assignments {
				match := false
				for j, ga := range g.Assignments {
					if !usedA[j] && sameAssignment(wa, ga) {
						usedA[j] = true
						match = true
						break
					}
				}
				if !match {
					ok = false
					break
				}
			}
			if ok {
				used[i] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func decisionOf(text string) (Decision, bool) {
	switch text {
	case "Permit":
		return DecisionPermit, true
	case "Deny":
		return DecisionDeny, true
	case "NotApplicable":
		return DecisionNotApplicable, true
	case "Indeterminate":
		return DecisionIndeterminate, true
	default:
		return 0, false
	}
}

func TestEveryOasisCaseGetsTheReferenceAnswer(t *testing.T) {
	dir := corpusDir(t)
	raw, err := os.ReadFile(filepath.Join(dir, "MANIFEST.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Now string `json:"now"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Now) != 20 || !strings.HasSuffix(manifest.Now, "Z") {
		t.Fatal(manifest.Now)
	}
	year := int64(mustAtoi(manifest.Now[0:4]))
	month := int64(mustAtoi(manifest.Now[5:7]))
	day := int64(mustAtoi(manifest.Now[8:10]))
	hour := int64(mustAtoi(manifest.Now[11:13]))
	minute := int64(mustAtoi(manifest.Now[14:16]))
	second := int64(mustAtoi(manifest.Now[17:19]))
	seconds := DaysFromCivil(year, month, day)*86400 + hour*3600 + minute*60 + second
	now := time.Unix(seconds, 0).UTC()
	files, err := filepath.Glob(filepath.Join(dir, "oasis", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mismatches []string
	for _, path := range files {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var one corpusCase
		if err := json.Unmarshal(body, &one); err != nil {
			t.Fatal(path, err)
		}
		docs := make([]PolicyDocument, len(one.Policies))
		for i, p := range one.Policies {
			docs[i] = PolicyDocument{
				PolicyID: p.PolicyID, Kind: p.Kind, Version: p.Version, IsRoot: p.IsRoot, Document: p.Document,
			}
		}
		compiled, err := Compile(docs)
		if err != nil {
			mismatches = append(mismatches, one.Name+": does not compile: "+err.Error())
			continue
		}
		request := &Request{
			ReturnPolicyIDList: one.Request.ReturnPolicyIDList,
			CombinedDecision:   one.Request.CombinedDecision,
		}
		for _, c := range one.Request.Categories {
			cat := Category{Category: c.Category, HasContent: c.HasContent}
			for _, a := range c.Attributes {
				attr := Attribute{AttributeID: a.AttributeID, IncludeInResult: a.IncludeInResult}
				if a.Issuer != nil {
					attr.Issuer = *a.Issuer
					attr.HasIssuer = true
				}
				for _, v := range a.Values {
					attr.Values = append(attr.Values, AttributeValue{DataType: v.DataType, Value: v.Value})
				}
				cat.Attributes = append(cat.Attributes, attr)
			}
			request.Categories = append(request.Categories, cat)
		}
		response := compiled.Evaluate(request, now, NoResolver{})
		want, ok := decisionOf(one.Expected.Decision)
		if !ok || response.Decision != want {
			mismatches = append(mismatches, one.Name+": decision "+one.Expected.Decision+", got "+response.Decision.String())
		}
		if !sameObligations(one.Expected.Obligations, response.Obligations) {
			mismatches = append(mismatches, one.Name+": obligations differ")
		}
		if !sameObligations(one.Expected.Advice, response.Advice) {
			mismatches = append(mismatches, one.Name+": advice differ")
		}
		if len(mismatches) > 40 {
			break
		}
	}
	if len(mismatches) != 0 {
		t.Fatalf("%d mismatches:\n%s", len(mismatches), strings.Join(mismatches, "\n"))
	}
}

func mustAtoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
