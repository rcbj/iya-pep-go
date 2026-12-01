// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"encoding/xml"
	"strconv"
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
	// Revision is the repository revision of the set held (iya-sts#2352):
	// the one it was installed at, or a higher one a 304 named since. Nil
	// from a service that sends no revisions, which is then followed by its
	// token alone, as before.
	Revision *int64
	// Documents is each held policy's revision, by its name in the
	// repository.
	Documents map[string]int64
}

// PullResult is one pull. Held is nil when nothing is to be installed.
type PullResult struct {
	// Changed is true when a new set or catalogue is in Held.
	Changed bool
	// Raised is true when nothing new was sent but a 304 named a higher
	// revision, which Held (the same set) carries.
	Raised bool
	Held   *Held
	// Deferred is a 503 temporarily_unavailable: the service is still
	// numbering a change. The held set is kept; RetryAfter is when the
	// service asked to be asked again, zero when it did not say.
	Deferred   bool
	RetryAfter time.Duration
	// Refused is the policy set the service answered and the PEP did not
	// install, if any. The held set is kept.
	Refused *PolicySetRefusal
	// Agreeing is how many answers in a row, this one included, have named
	// the same lower revision under the same token: 1 when refusing starts
	// for that revision and token. Zero when nothing was refused.
	Agreeing int
	// Adopted is a lower revision taken as the new floor: a full pull, or
	// RegressionAgreements answers in a row that agreed on it (the
	// service's revision went down: a restore, a memory store restarted).
	// Held carries it, its documents' revisions replaced.
	Adopted bool
	// Lowered is a 304 whose lower Policy-Revision was adopted after
	// RegressionAgreements agreeing answers. Held is the same set at that
	// revision.
	Lowered bool
}

// RegressionAgreements is how many answers in a row must name the same
// LOWER revision under the same token before the PEP believes the service's
// revision really went down and adopts it. The service's revision goes down
// legitimately when its database is restored from a backup (the counter
// rolls back with the policies) or a memory store restarts (numbering
// starts again near 1); refusing it forever would enforce the pre-restore
// policies, and report "not current", until the process restarted. An
// out-of-order race (two pulls answered by two nodes a moment apart) yields
// at most one stale answer before a newer one resets the count, so three
// that agree are the service, not a race. Pulls are serialised, so each of
// the three is a separate request made after the one before was answered.
const RegressionAgreements = 3

// regressionStreak counts the answers in a row that named the same lower
// revision under the same token. Pep keeps one, guarded by its pull lock.
type regressionStreak struct {
	revision *int64
	token    string
	count    int
}

// observe counts one answer naming revision under token, and returns the
// count: 1 when it starts a new streak.
func (r *regressionStreak) observe(revision *int64, token string) int {
	if r.count > 0 && r.token == token && sameRevision(r.revision, revision) {
		r.count++
		return r.count
	}
	r.revision, r.token, r.count = copyRevision(revision), token, 1
	return 1
}

func (r *regressionStreak) reset() {
	r.revision, r.token, r.count = nil, "", 0
}

func sameRevision(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func copyRevision(revision *int64) *int64 {
	if revision == nil {
		return nil
	}
	value := *revision
	return &value
}

// PolicySetRefusalKind says why a policy set was not installed.
type PolicySetRefusalKind int

const (
	// RefusedOlder is a set whose revision is lower than the one held: a
	// node a moment behind answered. Expected, and not an error.
	RefusedOlder PolicySetRefusalKind = iota + 1
	// RefusedOlderDocument is a set one of whose documents is older than
	// the copy held.
	RefusedOlderDocument
)

// PolicySetRefusal is why a policy set was not installed.
type PolicySetRefusal struct {
	Kind    PolicySetRefusalKind
	Message string
}

// AdmitPolicySet says whether a set at revision (nil: none sent), with
// these document revisions, may replace held. Only a strictly lower
// revision is refused: the service changes the token without raising the
// revision for a change that decides nothing (a description, an orphan
// mark), so a set at the revision held under a new token is installed and
// its token adopted. A service that sends no top-level revision, or a set
// held without one, is followed by its token, but a document the answer
// numbers is still checked against the copy held.
func AdmitPolicySet(held *Held, revision *int64, documents map[string]int64) *PolicySetRefusal {
	if held == nil {
		return nil
	}
	if revision != nil && held.Revision != nil && *revision < *held.Revision {
		return &PolicySetRefusal{Kind: RefusedOlder, Message: "a policy set at revision " + itoa(*revision) +
			" was not installed over revision " + itoa(*held.Revision)}
	}
	names := make([]string, 0, len(documents))
	for name := range documents {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		kept, found := held.Documents[name]
		if found && documents[name] < kept {
			return &PolicySetRefusal{Kind: RefusedOlderDocument, Message: "a policy set was not installed: its policy " + name +
				" is at revision " + itoa(documents[name]) + ", older than the " + itoa(kept) + " held"}
		}
	}
	return nil
}

func revisionOf(node Node) *int64 {
	value, ok := node.AsInt()
	if !ok || value < 0 {
		return nil
	}
	return &value
}

func headerRevision(text string) *int64 {
	value, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	if err != nil || value < 0 {
		return nil
	}
	return &value
}

// retryAfter reads Retry-After in seconds. An HTTP date, or nothing, is no
// hint: the PEP pulls again at its next scheduled pull.
func retryAfter(text string) time.Duration {
	seconds, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	if err != nil || seconds <= 0 || seconds > 86400 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// documentRevisions is each row's revision, by its name in the repository
// (the policy id when a row has no name). A row not yet numbered is left
// out.
func documentRevisions(json Node) map[string]int64 {
	out := map[string]int64{}
	listed, ok := json.Obj.Get("policies")
	if !ok || !listed.IsArray() {
		return out
	}
	for _, row := range listed.Arr {
		name := nodeText(row, "name")
		if name == "" {
			name = nodeText(row, "policyId")
		}
		if name == "" || !row.IsObject() {
			continue
		}
		value, _ := row.Obj.Get("revision")
		if revision := revisionOf(value); revision != nil {
			out[name] = *revision
		}
	}
	return out
}

// documentsAtMost is the document revisions held that a set at revision
// can contain: none is higher than its set's revision, so after the
// service's revision went down (a 304 that carries no documents) the copies
// numbered above it are forgotten rather than kept as a floor.
func documentsAtMost(documents map[string]int64, revision int64) map[string]int64 {
	out := make(map[string]int64, len(documents))
	for name, kept := range documents {
		if kept <= revision {
			out[name] = kept
		}
	}
	return out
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
//
// The revision check is made here against held, so the caller must hold
// what it passes until it has installed what comes back: Pep's pull lock is
// held across the whole pull and the install, so a pull finishing later can
// never install a set older than the one an earlier pull did.
//
// A pull made with no held token (the first) is a FULL pull, and
// authoritative: what the service sends is installed whatever its
// revision, and becomes the revision and the document revisions held.
// PullSet keeps no count of agreeing lower answers between calls, so on
// its own it never adopts a lower revision after a token is held; Pep's
// pulls do (RegressionAgreements).
func PullSet(credential *Credential, base, name string, held *Held) (*PullResult, error) {
	return pullSet(credential, base, name, held, &regressionStreak{})
}

// pullSet is PullSet with the caller's streak of agreeing lower answers,
// which it counts and resets; the caller holds it under the same lock as
// held, so the count, the compare and the install are one step.
func pullSet(credential *Credential, base, name string, held *Held, streak *regressionStreak) (*PullResult, error) {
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
	var freshRevision *int64
	var freshDocuments map[string]int64
	var refused *PolicySetRefusal
	agreeing := 0
	adopted, lowered := false, false
	// raised is a 304 naming a higher revision than the one held: the same
	// set, now known to be current at that revision. It is lowered only
	// after RegressionAgreements answers in a row name the same lower one.
	var raised *int64
	told := headerRevision(policiesAnswer.PolicyRevision)
	full := policyToken == ""
	havePolicies := false
	switch {
	case policiesAnswer.Status == 304 && held != nil:
		havePolicies = false
		switch {
		case told != nil && held.Revision != nil && *told < *held.Revision:
			// The same set, at a revision lower than the one held: a node
			// behind, or the service's revision went down. Believed only
			// when enough answers in a row agree.
			agreeing = streak.observe(told, policyToken)
			if agreeing >= RegressionAgreements {
				raised, lowered = told, true
				streak.reset()
			}
		case told != nil && (held.Revision == nil || *told > *held.Revision):
			raised = told
			streak.reset()
		default:
			streak.reset()
		}
	case policiesAnswer.Status == 503 && answerError(policiesAnswer) == "temporarily_unavailable":
		return &PullResult{Deferred: true, RetryAfter: retryAfter(policiesAnswer.RetryAfter)}, nil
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
		revisionNode, _ := json.Obj.Get("revision")
		freshRevision = revisionOf(revisionNode)
		if freshRevision == nil {
			freshRevision = told
		}
		freshDocuments = documentRevisions(json)
		if full {
			// A full pull is authoritative: installed whatever its revision.
			adopted = held != nil && held.Revision != nil && freshRevision != nil && *freshRevision < *held.Revision
			streak.reset()
		} else if refused = AdmitPolicySet(held, freshRevision, freshDocuments); refused != nil {
			agreeing = streak.observe(freshRevision, freshPolicyToken)
			if agreeing < RegressionAgreements {
				break
			}
			// The service said the same thing RegressionAgreements times in
			// a row: its revision went down. Its set wins, and its
			// revisions replace the ones held.
			adopted = true
			streak.reset()
		} else {
			streak.reset()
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
	if adopted {
		refused = nil
	}
	if !havePolicies && catalogue == nil {
		if raised != nil {
			kept := *held
			kept.Revision = raised
			if lowered {
				kept.Documents = documentsAtMost(held.Documents, *raised)
			}
			return &PullResult{Raised: !lowered, Lowered: lowered, Held: &kept, Refused: refused, Agreeing: agreeing}, nil
		}
		return &PullResult{Changed: false, Refused: refused, Agreeing: agreeing}, nil
	}
	var compiled *engine.Policies
	keptPolicy := freshPolicyToken
	keptRevision := freshRevision
	keptDocuments := freshDocuments
	if havePolicies {
		compiled, err = engine.Compile(policyRows)
		if err != nil {
			return nil, NewPepException("policy", "the pulled set does not compile: "+err.Error())
		}
	} else {
		// Only the catalogue changed: the compiled set is kept as it is, at
		// its revision or the higher one a 304 named.
		compiled = held.Policies
		keptPolicy = held.PolicyToken
		keptRevision = held.Revision
		keptDocuments = held.Documents
		if raised != nil {
			keptRevision = raised
			if lowered {
				keptDocuments = documentsAtMost(held.Documents, *raised)
			}
		}
	}
	keptCatalogue := catalogue
	keptCatalogueToken := freshCatalogueToken
	if catalogue == nil {
		keptCatalogue = held.Catalogue
		keptCatalogueToken = held.CatalogueToken
	}
	return &PullResult{Changed: true, Refused: refused, Agreeing: agreeing, Adopted: adopted, Lowered: lowered, Held: &Held{
		Policies: compiled, Catalogue: keptCatalogue, PolicyToken: keptPolicy,
		CatalogueToken: keptCatalogueToken, SubjectDesignators: compiled.Designators(engine.AccessSubject),
		Revision: keptRevision, Documents: keptDocuments,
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

func answerError(answer Answer) string {
	json, ok := answer.JSON()
	if !ok || !json.IsObject() {
		return ""
	}
	return TextField(json, "error")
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
