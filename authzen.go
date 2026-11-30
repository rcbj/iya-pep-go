// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rcbj/iya-pep-go/engine"
)

// AuthZEN attribute identifiers and the datatypes a catalogue row may name.
const (
	recipientSubject    = "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject"
	intermediarySubject = "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject"
	codebase            = "urn:oasis:names:tc:xacml:1.0:subject-category:codebase"
	requestingMachine   = "urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine"
	subjectID           = "urn:oasis:names:tc:xacml:1.0:subject:subject-id"
	resourceID          = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"
	actionID            = "urn:oasis:names:tc:xacml:1.0:action:action-id"
	currentTime         = "urn:oasis:names:tc:xacml:1.0:environment:current-time"
	currentDate         = "urn:oasis:names:tc:xacml:1.0:environment:current-date"
	currentDateTime     = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime"
	typeBoolean         = "http://www.w3.org/2001/XMLSchema#boolean"
	typeInteger         = "http://www.w3.org/2001/XMLSchema#integer"
	typeDouble          = "http://www.w3.org/2001/XMLSchema#double"
	typeTime            = "http://www.w3.org/2001/XMLSchema#time"
	typeDate            = "http://www.w3.org/2001/XMLSchema#date"
	typeDateTime        = "http://www.w3.org/2001/XMLSchema#dateTime"
	typeDayTime         = "http://www.w3.org/2001/XMLSchema#dayTimeDuration"
	typeYearMonth       = "http://www.w3.org/2001/XMLSchema#yearMonthDuration"
	typeAnyURI          = "http://www.w3.org/2001/XMLSchema#anyURI"
	typeHexBinary       = "http://www.w3.org/2001/XMLSchema#hexBinary"
	typeBase64          = "http://www.w3.org/2001/XMLSchema#base64Binary"
	typeRFC822          = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name"
	typeX500            = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name"
	typeDNS             = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName"
	typeIP              = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress"
	authzenSubjectType  = "urn:sts:xacml:authzen:subject-type"
	authzenResourceType = "urn:sts:xacml:authzen:resource-type"
	authzenCaller       = "urn:sts:xacml:authzen:caller"
	authzenApplication  = "urn:sts:xacml:authzen:application"
	authzenSupplied     = "urn:sts:xacml:authzen:supplied"
	protocolFact        = "urn:sts:xacml:protocol"
	realmFact           = "urn:sts:xacml:realm"
)

const (
	maxPathDepth   = 6
	maxAttributeID = 512
	maxText        = 1024
	maxValue       = 8192
	maxBag         = 256
	maxNesting     = 8
	maxSafeInteger = 9007199254740991.0
	longMax        = 9223372036854775807
	logObligation  = "urn:sts:xacml:obligation:log"
	missingAttr    = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
	obligationPfx  = "urn:sts:xacml:authzen:obligation:"
	reservedPrefix = "urn:sts:xacml:"
)

var (
	rowMembers = []string{"object", "property", "attributeId", "category", "dataType", "multiplicity", "description"}
	objects    = [][2]string{
		{"subject", engine.AccessSubject},
		{"resource", engine.Resource},
		{"action", engine.Action},
		{"context", engine.Environment},
	}
	categories = [][2]string{
		{"access-subject", engine.AccessSubject},
		{"recipient-subject", recipientSubject},
		{"intermediary-subject", intermediarySubject},
		{"codebase", codebase},
		{"requesting-machine", requestingMachine},
		{"resource", engine.Resource},
		{"action", engine.Action},
		{"environment", engine.Environment},
	}
	dataTypes = [][2]string{
		{"string", engine.StringURI},
		{"boolean", typeBoolean},
		{"integer", typeInteger},
		{"double", typeDouble},
		{"time", typeTime},
		{"date", typeDate},
		{"dateTime", typeDateTime},
		{"dayTimeDuration", typeDayTime},
		{"yearMonthDuration", typeYearMonth},
		{"anyURI", typeAnyURI},
		{"hexBinary", typeHexBinary},
		{"base64Binary", typeBase64},
		{"rfc822Name", typeRFC822},
		{"x500Name", typeX500},
		{"dnsName", typeDNS},
		{"ipAddress", typeIP},
	}
	subjectCategories = []string{engine.AccessSubject, recipientSubject, intermediarySubject, codebase, requestingMachine}
	adapterIDs        = []string{subjectID, resourceID, actionID, currentTime, currentDate, currentDateTime}
	adapterContext    = []string{"supported_obligations", "approval", "application"}
	bindingContext    = []string{
		"client_id", "acr", "amr", "auth_time", "cnf", "jti", "subject_token_type",
		"actor_token_type", "subject_token", "act", "may_act",
	}
	entities = [][]string{
		{"subject", "type", "id"},
		{"action", "name"},
		{"resource", "type", "id"},
	}
	bareName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9;-]*$`)
	pathName = regexp.MustCompile(`^[A-Za-z0-9_$@:\-]{1,64}$`)
	intLex   = regexp.MustCompile(`^[+-]?[0-9]+$`)
	dblLex   = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$`)
	dateLex  = regexp.MustCompile(`^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})(?:Z|[+-][0-9]{2}:[0-9]{2})?$`)
	timeLex  = regexp.MustCompile(`^([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$`)
	dtLex    = regexp.MustCompile(`^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$`)
	ymLex    = regexp.MustCompile(`^-?P(?:([0-9]+)Y)?(?:([0-9]+)M)?$`)
	dtDurLex = regexp.MustCompile(`^-?P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\.[0-9]+)?)S)?)?$`)
)

// Refusal is an AuthZEN mapping refusal. Status is the HTTP status the
// service would have answered; an embedded PEP turns it into a Deny.
type Refusal struct {
	Status  int
	Code    string
	Message string
}

func (r *Refusal) Error() string {
	if r == nil {
		return ""
	}
	return r.Code + ": " + r.Message
}

// Row is one catalogue row: a property path and the attribute it becomes.
type Row struct {
	Object      string
	Property    string
	AttributeID string
	Category    string
	DataType    string
	Bag         bool
}

// Read reads one catalogue row. A string is JSON text of the row.
func (Row) Read(value Node) (Row, *Refusal) { return ReadRow(value) }

// ReadRow reads one catalogue row.
func ReadRow(value Node) (Row, *Refusal) {
	if value.IsText() {
		parsed, ok := Load(value.Str)
		if !ok {
			return Row{}, rowRefused("STS-AUTHZEN-0010", "a catalogue row given as text must be JSON: invalid JSON")
		}
		value = parsed
	}
	if !value.IsObject() {
		return Row{}, rowRefused("STS-AUTHZEN-0010", "a catalogue row is a JSON object: object, property, attributeId, and optionally category, dataType, multiplicity and description")
	}
	var unknown []string
	for _, key := range KeysInJSOrder(value.Obj) {
		if !containsStr(rowMembers, key) {
			unknown = append(unknown, `"`+clip(key, 40)+`"`)
		}
	}
	if len(unknown) > 0 {
		return Row{}, rowRefused("STS-AUTHZEN-0010", "a catalogue row has no member "+strings.Join(unknown, ", ")+"; its members are "+strings.Join(rowMembers, ", "))
	}
	objectName := memberText(value.Obj, "object")
	defaultCategory := pairSecond(objects, objectName)
	if defaultCategory == "" {
		return Row{}, rowRefused("STS-AUTHZEN-0010", "object is one of subject, resource, action, context")
	}
	propertyPath := memberText(value.Obj, "property")
	var segments []string
	if propertyPath != "" {
		segments = strings.Split(propertyPath, ".")
	}
	segmentsOK := len(segments) > 0 && len(segments) <= maxPathDepth
	if segmentsOK {
		for _, segment := range segments {
			if !pathName.MatchString(segment) {
				segmentsOK = false
				break
			}
		}
	}
	if !segmentsOK {
		return Row{}, rowRefused("STS-AUTHZEN-0010", "property is a member name or a dotted path of at most "+itoa(maxPathDepth)+" names, each of letters, digits, _ $ @ : or -")
	}
	if objectName == "context" && containsStr(adapterContext, segments[0]) {
		return Row{}, rowRefused("STS-AUTHZEN-0011", "context."+segments[0]+" is read by the adapter itself and is never a policy property")
	}
	if objectName == "context" && containsStr(bindingContext, segments[0]) {
		return Row{}, rowRefused("STS-AUTHZEN-0011", "context."+segments[0]+" is read by the token-exchange binding's fixed rules, which a row may add to but never override")
	}
	attributeID := memberText(value.Obj, "attributeId")
	if attributeID == "" || engine.UTF16Len(attributeID) > maxAttributeID || anyJSSpace(attributeID) {
		return Row{}, rowRefused("STS-AUTHZEN-0010", "attributeId is a non-empty identifier without white space, of at most "+itoa(maxAttributeID)+" characters")
	}
	category := defaultCategory
	if given := memberText(value.Obj, "category"); given != "" {
		category = pairEither(categories, given)
		if category == "" {
			return Row{}, rowRefused("STS-AUTHZEN-0010", "category is one of access-subject, recipient-subject, intermediary-subject, codebase, requesting-machine, resource, action, environment, or its XACML URI")
		}
	}
	typeGiven := memberText(value.Obj, "dataType")
	if typeGiven == "" {
		typeGiven = "string"
	}
	dataType := pairEither(dataTypes, typeGiven)
	if dataType == "" {
		return Row{}, rowRefused("STS-AUTHZEN-0010", "dataType is one of string, boolean, integer, double, time, date, dateTime, dayTimeDuration, yearMonthDuration, anyURI, hexBinary, base64Binary, rfc822Name, x500Name, dnsName, ipAddress, or its URI")
	}
	multiplicity := memberText(value.Obj, "multiplicity")
	bag := false
	switch multiplicity {
	case "", "single":
		bag = false
	case "bag":
		bag = true
	default:
		return Row{}, rowRefused("STS-AUTHZEN-0010", "multiplicity is single or bag")
	}
	if refusal := reserved(attributeID, category); refusal != nil {
		return Row{}, refusal
	}
	return Row{objectName, strings.Join(segments, "."), attributeID, category, dataType, bag}, nil
}

// Catalogue is the realm's attribute catalogue, as pulled.
type Catalogue struct {
	Rows               []Row
	ObligationsProfile bool
	FGAApplications    []string
}

// FromPull reads a catalogue pull. A row the grammar refuses is left out.
// The first row for one object and property is the one that is kept.
func (Catalogue) FromPull(body Node) (*Catalogue, *Refusal) { return CatalogueFromPull(body) }

// CatalogueFromPull reads a catalogue pull.
func CatalogueFromPull(body Node) (*Catalogue, *Refusal) {
	if !body.IsObject() {
		return nil, &Refusal{500, "STS-AUTHZEN-0010", "The catalogue pull's answer is not an AuthZEN catalogue: it has no rows array."}
	}
	rows, ok := body.Obj.Get("rows")
	if !ok || !rows.IsArray() {
		return nil, &Refusal{500, "STS-AUTHZEN-0010", "The catalogue pull's answer is not an AuthZEN catalogue: it has no rows array."}
	}
	var kept []Row
	for _, value := range rows.Arr {
		row, err := ReadRow(value)
		if err != nil {
			continue
		}
		dup := false
		for _, held := range kept {
			if held.Object == row.Object && held.Property == row.Property {
				dup = true
				break
			}
		}
		if !dup {
			kept = append(kept, row)
		}
	}
	profile := false
	if settings, ok := body.Obj.Get("settings"); ok && settings.IsObject() {
		if flag, ok := settings.Obj.Get("obligationsProfile"); ok && flag.IsBool() && flag.Bool {
			profile = true
		}
	}
	var fga []string
	if applications, ok := body.Obj.Get("fgaApplications"); ok && applications.IsArray() {
		for _, item := range applications.Arr {
			if item.IsText() {
				fga = append(fga, item.Str)
			}
		}
	}
	return &Catalogue{Rows: kept, ObligationsProfile: profile, FGAApplications: fga}, nil
}

// Trusted is what the PEP itself knows, not what the caller sent.
type Trusted struct {
	Realm       string
	Caller      string
	Application string
	FGA         bool
}

// Mapped is the XACML request and the obligations the caller declared.
// Supported is nil when the request did not declare any.
type Mapped struct {
	Request   engine.Request
	Supported []string
	Declared  bool
}

// Handed is one obligation in the service's shape.
type Handed struct {
	Kind       string
	Obligation *Object
}

// Outcome is the deny-biased reading of one XACML response.
type Outcome struct {
	Decision           bool
	Fault              bool
	XACMLDecision      engine.Decision
	Why                string
	Discharged         []string
	Undischargeable    []string
	Handed             []Handed
	ObligationProblems []string
}

// MapEvaluation builds the XACML request for one AuthZEN evaluation.
func MapEvaluation(body Node, catalogue *Catalogue, trusted Trusted) (*Mapped, *Refusal) {
	var rows []Row
	if catalogue != nil {
		rows = catalogue.Rows
	}
	reading, err := readEvaluation(body, rows)
	if err != nil {
		return nil, err
	}
	if reading.application != "" && reading.application != trusted.Application {
		return nil, &Refusal{403, "STS-AUTHZEN-0025", `context.application "` + clip(reading.application, 120) + `" is not an application this PEP may ask about.`}
	}
	request := buildRequest(reading, trusted)
	if trusted.FGA {
		addFGA(&request, trusted.Application)
	}
	return &Mapped{Request: request, Supported: reading.supported, Declared: reading.declared}, nil
}

// OutcomeOf is the deny-biased decision. A missing attribute is a Deny.
// A processing or syntax error is a fault, which the PEP answers Unavailable.
func OutcomeOf(response engine.Response, supported []string, declared, profile bool) Outcome {
	fault := response.Decision == engine.DecisionIndeterminate && response.StatusCode != missingAttr
	return outcomeWithFault(response, fault, supported, declared, profile)
}

func outcomeWithFault(response engine.Response, fault bool, supported []string, declared, profile bool) Outcome {
	var discharged, undischargeable []string
	for _, obligation := range response.Obligations {
		if obligation.ID == logObligation {
			discharged = append(discharged, obligation.ID)
		} else {
			undischargeable = append(undischargeable, obligation.ID)
		}
	}
	permit := response.Decision == engine.DecisionPermit
	decision := !fault && permit && len(undischargeable) == 0
	var why string
	switch {
	case fault:
		why = "The PDP could not evaluate the request (it said " + response.Decision.String() + ")."
	case !permit:
		why = "The policy said " + response.Decision.String() + ", and anything that is not Permit is a refusal."
	case len(undischargeable) == 0:
		why = "The policy said Permit."
	default:
		why = "The policy said Permit, but the decision carries obligation(s) this PEP cannot discharge (" +
			strings.Join(undischargeable, ", ") + "); a PEP that cannot fulfil an obligation must not grant the access."
	}
	var handed []Handed
	var problems []string
	if !fault && profile && declared {
		profiled, noted := profileObligations(response)
		problems = noted
		allDeclared := len(profiled) > 0 && len(problems) == 0
		if allDeclared {
			for _, item := range profiled {
				if !containsStr(supported, item.Kind) {
					allDeclared = false
					break
				}
			}
		}
		if allDeclared {
			handed = profiled
			undischargeable = nil
			if permit {
				decision = true
				why = "The policy said Permit, with obligations the caller declared it carries out."
			}
		}
	}
	if discharged == nil {
		discharged = []string{}
	}
	if undischargeable == nil {
		undischargeable = []string{}
	}
	if problems == nil {
		problems = []string{}
	}
	return Outcome{
		Decision: decision, Fault: fault, XACMLDecision: response.Decision, Why: why,
		Discharged: discharged, Undischargeable: undischargeable, Handed: handed,
		ObligationProblems: problems,
	}
}

// NumberText is JavaScript's string of a finite number.
func NumberText(n float64) string { return engine.JSNumber(n) }

// KeysInJSOrder is Object.keys order: index-like names ascending, then the
// rest in insertion order.
func KeysInJSOrder(o *Object) []string {
	if o == nil {
		return nil
	}
	type pair struct {
		i int64
		k string
	}
	var indexed []pair
	var rest []string
	for _, key := range o.Keys {
		if i, ok := arrayIndex(key); ok {
			indexed = append(indexed, pair{i, key})
		} else {
			rest = append(rest, key)
		}
	}
	sort.SliceStable(indexed, func(a, b int) bool { return indexed[a].i < indexed[b].i })
	out := make([]string, 0, len(o.Keys))
	for _, item := range indexed {
		out = append(out, item.k)
	}
	return append(out, rest...)
}

// Lexical is the lexical form of a JSON scalar at a datatype. The second
// result is false when that JSON type may not reach the datatype.
func Lexical(dataType string, value Node) (string, bool) {
	switch {
	case value.Kind == NodeAbsent || value.IsNull():
		return "", false
	case value.IsText():
		if engine.UTF16Len(value.Str) <= maxValue {
			return value.Str, true
		}
		return "", false
	case value.IsBool():
		if dataType != typeBoolean {
			return "", false
		}
		if value.Bool {
			return "true", true
		}
		return "false", true
	case value.IsNumber():
		n, ok := value.Float64()
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			return "", false
		}
		switch dataType {
		case typeInteger:
			if n != math.Trunc(n) || math.Abs(n) > maxSafeInteger {
				return "", false
			}
			return engine.JSNumber(n), true
		case typeDouble:
			return engine.JSNumber(n), true
		default:
			return "", false
		}
	default:
		return "", false
	}
}

// LexicallyValid reports whether text parses at the datatype, by the
// engine's rules.
func LexicallyValid(dataType, text string) bool {
	switch dataType {
	case typeBoolean:
		switch strings.TrimSpace(text) {
		case "true", "false", "1", "0":
			return true
		default:
			return false
		}
	case typeInteger:
		return intLex.MatchString(strings.TrimSpace(text))
	case typeDouble:
		return validDouble(strings.TrimSpace(text))
	case typeDate:
		return temporal(dateLex, text, true, false)
	case typeTime:
		return temporal(timeLex, text, false, true)
	case typeDateTime:
		return temporal(dtLex, text, true, true)
	case typeYearMonth:
		return validYearMonth(strings.TrimSpace(text))
	case typeDayTime:
		return validDayTime(strings.TrimSpace(text))
	case typeHexBinary:
		trimmed := strings.TrimSpace(text)
		if len(trimmed)%2 != 0 {
			return false
		}
		for _, c := range trimmed {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	case typeBase64:
		return validBase64(text)
	case typeRFC822:
		return validRFC822(strings.TrimSpace(text))
	case typeX500:
		return validX500(strings.TrimSpace(text))
	case typeDNS:
		return validDNS(strings.TrimSpace(text))
	case typeIP:
		return validIP(strings.TrimSpace(text))
	default:
		return true
	}
}

func rowRefused(code, message string) *Refusal { return &Refusal{400, code, message} }

func refused(code, message string) *Refusal { return &Refusal{400, code, message} }

func reserved(attributeID, category string) *Refusal {
	if strings.HasPrefix(strings.ToLower(attributeID), reservedPrefix) {
		return rowRefused("STS-AUTHZEN-0011", `"`+attributeID+`" is in `+reservedPrefix+
			", where the trusted facts live; a request-supplied value suppresses the PIP, so a row onto it would let a caller forge one")
	}
	if containsStr(adapterIDs, attributeID) {
		return rowRefused("STS-AUTHZEN-0011", `"`+attributeID+`" is written from subject.id, action.name or resource.id, or supplied by the PDP, and from nothing else`)
	}
	if containsStr(subjectCategories, category) && bareName.MatchString(attributeID) {
		return rowRefused("STS-AUTHZEN-0012", `"`+attributeID+`" in a subject category names a directory attribute, which the directory answers; map the property onto an identifier of your own, such as urn:example:`+attributeID)
	}
	return nil
}

func addFGA(request *engine.Request, application string) {
	include := true
	for _, category := range request.Categories {
		for _, attribute := range category.Attributes {
			include = attribute.IncludeInResult
			putAttribute(request, engine.Resource, "urn:sts:xacml:fga:application", application, include)
			putAttribute(request, engine.Environment, "urn:sts:xacml:fga:stage", "access", include)
			return
		}
	}
	putAttribute(request, engine.Resource, "urn:sts:xacml:fga:application", application, include)
	putAttribute(request, engine.Environment, "urn:sts:xacml:fga:stage", "access", include)
}

func putAttribute(request *engine.Request, category, attributeID, value string, include bool) {
	var values []engine.AttributeValue
	if value != "" {
		values = append(values, engine.StringValue(value))
	}
	attribute := engine.Attribute{AttributeID: attributeID, IncludeInResult: include, Values: values}
	for i := range request.Categories {
		if request.Categories[i].Category == category {
			request.Categories[i].Attributes = append(request.Categories[i].Attributes, attribute)
			return
		}
	}
	request.Categories = append(request.Categories, engine.Category{Category: category, Attributes: []engine.Attribute{attribute}})
}

type reading struct {
	required    []string
	application string
	supported   []string
	declared    bool
	supplied    []string
	attributes  []mappedAttribute
}

type mappedAttribute struct {
	row    Row
	values []string
}

func readEvaluation(body Node, rows []Row) (*reading, *Refusal) {
	if !body.IsObject() {
		return nil, refused("STS-AUTHZEN-0001", "An access evaluation is a JSON object with subject, action, resource and, optionally, context.")
	}
	var required []string
	for _, entity := range entities {
		obj, ok := body.Obj.Get(entity[0])
		if !ok {
			var wanted []string
			for _, member := range entity[1:] {
				wanted = append(wanted, entity[0]+"."+member)
			}
			return nil, refused("STS-AUTHZEN-0002", "The request has no "+entity[0]+"; AuthZEN requires "+strings.Join(wanted, " and ")+".")
		}
		if !obj.IsObject() {
			return nil, refused("STS-AUTHZEN-0003", entity[0]+" is a JSON object.")
		}
		for _, member := range entity[1:] {
			value, present := obj.Obj.Get(member)
			if !present || value.IsNull() || (value.IsText() && value.Str == "") {
				return nil, refused("STS-AUTHZEN-0002", entity[0]+"."+member+" is required, as a non-empty string.")
			}
			if value.IsText() && engine.UTF16Len(value.Str) <= maxText {
				required = append(required, value.Str)
			} else {
				return nil, refused("STS-AUTHZEN-0003", entity[0]+"."+member+" is a string of at most "+itoa(maxText)+" characters.")
			}
		}
		if props, ok := obj.Obj.Get("properties"); ok && !props.IsObject() {
			return nil, refused("STS-AUTHZEN-0003", entity[0]+".properties is a JSON object.")
		}
	}
	var context *Object
	if raw, ok := body.Obj.Get("context"); !ok {
		context = NewObject()
	} else if raw.IsObject() {
		context = raw.Obj
	} else {
		return nil, refused("STS-AUTHZEN-0003", "context is a JSON object.")
	}
	application := ""
	if node, ok := context.Get("application"); ok && !node.IsNull() {
		if node.IsText() && node.Str != "" && engine.UTF16Len(node.Str) <= maxText {
			application = node.Str
		} else {
			return nil, refused("STS-AUTHZEN-0003", "context.application is a non-empty string naming an application this caller may ask about.")
		}
	}
	var supported []string
	declared := false
	if node, ok := context.Get("supported_obligations"); ok && !node.IsNull() {
		list, err := declaredObligations(node)
		if err != nil {
			return nil, err
		}
		supported = list
		declared = true
	}
	approval := false
	if node, ok := context.Get("approval"); ok && !node.IsNull() {
		var ident Node
		if node.IsObject() {
			ident, _ = node.Obj.Get("id")
		}
		if !(node.IsObject() && ident.IsText() && ident.Str != "" && engine.UTF16Len(ident.Str) <= maxText) {
			return nil, refused("STS-AUTHZEN-0003", "context.approval is the approval object a completed access request returned, with its id.")
		}
		approval = true
	}
	supplied := []string{"subject.type", "subject.id", "action.name", "resource.type", "resource.id"}
	if application != "" {
		supplied = append(supplied, "context.application")
	}
	if declared {
		supplied = append(supplied, "context.supported_obligations")
	}
	if approval {
		supplied = append(supplied, "context.approval")
	}
	walker := &walker{rows: rows, supplied: supplied}
	for _, entity := range []string{"subject", "action", "resource"} {
		obj, _ := body.Obj.Get(entity)
		if props, ok := obj.Obj.Get("properties"); ok && props.IsObject() {
			if err := walker.walk(entity, entity+".properties.", props.Obj, "", 0); err != nil {
				return nil, err
			}
		}
	}
	rest := NewObject()
	for _, key := range context.Keys {
		if !containsStr(adapterContext, key) {
			rest.Set(key, context.Vals[key])
		}
	}
	if err := walker.walk("context", "context.", rest, "", 0); err != nil {
		return nil, err
	}
	return &reading{
		required: required, application: application, supported: supported, declared: declared,
		supplied: walker.supplied, attributes: walker.attributes,
	}, nil
}

func declaredObligations(value Node) ([]string, *Refusal) {
	bad := refused("STS-AUTHZEN-0003", "context.supported_obligations is an array of at most 32 obligation type names.")
	if !value.IsArray() || len(value.Arr) > 32 {
		return nil, bad
	}
	out := make([]string, 0, len(value.Arr))
	for _, item := range value.Arr {
		if !item.IsText() || engine.UTF16Len(item.Str) > 64 {
			return nil, bad
		}
		out = append(out, item.Str)
	}
	return out, nil
}

type walker struct {
	rows       []Row
	supplied   []string
	attributes []mappedAttribute
}

func (w *walker) walk(objectName, shown string, members *Object, prefix string, depth int) *Refusal {
	for _, key := range KeysInJSOrder(members) {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		named := shown + path
		value, _ := members.Get(key)
		var row *Row
		branch := false
		for i := range w.rows {
			candidate := &w.rows[i]
			if candidate.Object != objectName {
				continue
			}
			if candidate.Property == path {
				row = candidate
			} else if strings.HasPrefix(candidate.Property, path+".") {
				branch = true
			}
		}
		if row == nil && !(branch && value.IsObject()) {
			return refused("STS-AUTHZEN-0004", clip(named, 200)+" is not in this realm's AuthZEN attribute catalogue, and an undeclared property is refused in every mode.")
		}
		if value.IsNull() || value.Kind == NodeAbsent {
			return refused("STS-AUTHZEN-0005", clip(named, 200)+" is null, which is neither absent nor empty: leave it out, or send a value.")
		}
		w.supplied = append(w.supplied, named)
		if row != nil {
			values, err := rowValues(*row, value, named)
			if err != nil {
				return err
			}
			w.attributes = append(w.attributes, mappedAttribute{row: *row, values: values})
			continue
		}
		if depth+1 > maxNesting {
			return refused("STS-AUTHZEN-0008", clip(named, 200)+" is nested too deeply.")
		}
		if value.IsObject() {
			if err := w.walk(objectName, shown, value.Obj, path, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func buildRequest(reading *reading, trusted Trusted) engine.Request {
	b := &xacmlBuilder{}
	b.text(engine.AccessSubject, subjectID, []string{reading.required[1]})
	b.text(engine.AccessSubject, authzenSubjectType, oneOrNone(reading.required[0]))
	b.text(engine.Action, actionID, []string{reading.required[2]})
	b.text(engine.Resource, resourceID, []string{reading.required[4]})
	b.text(engine.Resource, authzenResourceType, oneOrNone(reading.required[3]))
	b.text(engine.Environment, protocolFact, []string{"authzen"})
	b.text(engine.Environment, realmFact, oneOrNone(trusted.Realm))
	b.text(engine.Environment, authzenCaller, oneOrNone(trusted.Caller))
	b.text(engine.Environment, authzenApplication, oneOrNone(trusted.Application))
	b.text(engine.Environment, authzenSupplied, reading.supplied)
	for _, mapped := range reading.attributes {
		b.add(mapped.row.Category, mapped.row.AttributeID, mapped.values, mapped.row.DataType)
	}
	return b.build()
}

func oneOrNone(value string) []string {
	if value == "" {
		return []string{}
	}
	return []string{value}
}

func profileObligations(response engine.Response) ([]Handed, []string) {
	var handed []Handed
	var problems []string
	for _, obligation := range response.Obligations {
		if obligation.ID == logObligation {
			continue
		}
		named := ""
		if strings.HasPrefix(obligation.ID, obligationPfx) {
			named = obligation.ID[len(obligationPfx):]
		}
		kind := "custom"
		var required, arrays []string
		switch named {
		case "step-up":
			kind, required, arrays = "step-up", []string{"acr_value"}, []string{"amr_values"}
		case "notification":
			kind, required, arrays = "notification", []string{"to", "body"}, []string{"to"}
		case "session_termination":
			kind, required = "session_termination", []string{"subject"}
		}
		properties := NewObject()
		if kind == "custom" {
			properties.Set("xacml_obligation", StringNode(obligation.ID))
		}
		for _, assignment := range obligation.Assignments {
			name := assignment.AttributeID
			if colon := strings.LastIndexByte(name, ':'); colon >= 0 {
				name = name[colon+1:]
			}
			if name == "" {
				continue
			}
			existing, found := properties.Get(name)
			switch {
			case !found && containsStr(arrays, name):
				properties.Set(name, ArrayNode([]Node{StringNode(assignment.Value)}))
			case !found:
				properties.Set(name, StringNode(assignment.Value))
			case existing.IsArray():
				existing.Arr = append(existing.Arr, StringNode(assignment.Value))
				properties.Set(name, existing)
			default:
				properties.Set(name, ArrayNode([]Node{existing, StringNode(assignment.Value)}))
			}
		}
		var missing []string
		for _, name := range required {
			held, ok := properties.Get(name)
			if !ok || (held.IsText() && held.Str == "") {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			problems = append(problems, obligation.ID+" is a "+kind+" obligation without "+strings.Join(missing, ", "))
			continue
		}
		object := NewObject()
		object.Set("id", StringNode("obligation-"+itoa(int64(len(handed)+1))))
		object.Set("type", StringNode(kind))
		object.Set("properties", ObjectNode(properties))
		handed = append(handed, Handed{Kind: kind, Obligation: object})
	}
	return handed, problems
}

func rowValues(row Row, value Node, named string) ([]string, *Refusal) {
	shown := clip(named, 200)
	if value.IsObject() {
		return nil, refused("STS-AUTHZEN-0008", shown+" is an object, which reaches a request only through rows for its own members ("+shown+".<member>).")
	}
	if value.IsArray() && !row.Bag {
		return nil, refused("STS-AUTHZEN-0007", shown+" is an array, and its row sends a single value.")
	}
	items := []Node{value}
	if value.IsArray() {
		items = value.Arr
	}
	if len(items) > maxBag {
		return nil, refused("STS-AUTHZEN-0007", shown+" carries more than "+itoa(maxBag)+" values.")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item.IsNull() || item.Kind == NodeAbsent {
			return nil, refused("STS-AUTHZEN-0005", shown+" holds a null, which is not a value.")
		}
		if item.IsObject() || item.IsArray() {
			return nil, refused("STS-AUTHZEN-0008", shown+" holds an object or an array; a bag holds scalars.")
		}
		text, ok := Lexical(row.DataType, item)
		if !ok {
			return nil, refused("STS-AUTHZEN-0006", shown+" is a JSON "+jsonKind(item)+", which does not reach its row's "+typeLabel(row.DataType)+".")
		}
		if !LexicallyValid(row.DataType, text) {
			return nil, refused("STS-AUTHZEN-0006", shown+" is not a valid "+typeLabel(row.DataType)+".")
		}
		out = append(out, text)
	}
	return out, nil
}

func typeLabel(uri string) string {
	for _, pair := range dataTypes {
		if pair[1] == uri {
			return pair[0]
		}
	}
	return uri
}

func jsonKind(value Node) string {
	switch {
	case value.IsText():
		return "string"
	case value.IsNumber():
		return "number"
	case value.IsBool():
		return "boolean"
	default:
		return "object"
	}
}

func temporal(re *regexp.Regexp, text string, dated, timed bool) bool {
	caps := re.FindStringSubmatch(strings.TrimSpace(text))
	if caps == nil {
		return false
	}
	nxt := 1
	if dated {
		year, yok := parseLong(caps[1])
		month, mok := parseLong(caps[2])
		day, dok := parseLong(caps[3])
		if !yok || !mok || !dok || month < 1 || month > 12 || day < 1 || day > 31 {
			return false
		}
		_ = year
		nxt = 4
	}
	if timed {
		hour, hok := parseLong(caps[nxt])
		minute, mok := parseLong(caps[nxt+1])
		if !hok || !mok || caps[nxt+2] == "" {
			return false
		}
		second, err := strconv.ParseFloat(caps[nxt+2], 64)
		if err != nil || hour > 24 || minute > 59 || second >= 61 {
			return false
		}
	}
	return true
}

func parseLong(text string) (int64, bool) {
	if text == "" {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	if value > longMax || value < -longMax {
		return 0, false
	}
	return value, true
}

func validYearMonth(text string) bool {
	caps := ymLex.FindStringSubmatch(text)
	if caps == nil {
		return false
	}
	anyUnit := false
	for _, i := range []int{1, 2} {
		if caps[i] != "" {
			anyUnit = true
			if _, ok := parseLong(caps[i]); !ok {
				return false
			}
		}
	}
	return anyUnit
}

func validDayTime(text string) bool {
	caps := dtDurLex.FindStringSubmatch(text)
	if caps == nil || strings.HasSuffix(text, "T") {
		return false
	}
	anyUnit := false
	for _, i := range []int{1, 2, 3, 4} {
		if caps[i] != "" {
			anyUnit = true
		}
	}
	if !anyUnit {
		return false
	}
	for _, i := range []int{1, 2, 3} {
		if caps[i] != "" {
			if _, ok := parseLong(caps[i]); !ok {
				return false
			}
		}
	}
	return true
}

func validDouble(text string) bool {
	switch text {
	case "INF", "+INF", "-INF", "NaN":
		return true
	}
	if !dblLex.MatchString(text) {
		return false
	}
	n, err := strconv.ParseFloat(text, 64)
	return err == nil && !math.IsInf(n, 0) && !math.IsNaN(n) || (err == nil && (text == "NaN" || strings.Contains(strings.ToUpper(text), "INF")))
}

func validBase64(text string) bool {
	var b strings.Builder
	for _, r := range text {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
		}
	}
	compact := b.String()
	end := len(compact)
	for end > 0 && compact[end-1] == '=' {
		end--
	}
	raw := compact[:end]
	if len(compact)%4 != 0 || len(compact)-len(raw) > 2 {
		return false
	}
	for _, c := range raw {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

func validRFC822(text string) bool {
	at := strings.LastIndexByte(text, '@')
	if at < 0 {
		return false
	}
	local, domain := text[:at], text[at+1:]
	return local != "" && domain != "" && cleanRFC822(local) && cleanRFC822(domain)
}

func cleanRFC822(text string) bool {
	for _, r := range text {
		if unicode.IsSpace(r) || r == '@' {
			return false
		}
	}
	return true
}

func validX500(text string) bool {
	if text == "" {
		return false
	}
	pieces := []string{""}
	escaped := false
	quoted := false
	for _, r := range text {
		switch {
		case escaped:
			escaped = false
			pieces[len(pieces)-1] += string(r)
		case r == '\\':
			escaped = true
			pieces[len(pieces)-1] += string(r)
		case r == '"':
			quoted = !quoted
			pieces[len(pieces)-1] += string(r)
		case r == ',' && !quoted:
			pieces = append(pieces, "")
		default:
			pieces[len(pieces)-1] += string(r)
		}
	}
	for _, piece := range pieces {
		trimmed := strings.TrimSpace(piece)
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			return false
		}
	}
	return true
}

func validPorts(ports string) bool {
	if ports == "" || strings.Contains(ports, "-") {
		return true
	}
	trimmed := strings.TrimLeftFunc(ports, unicode.IsSpace)
	if trimmed != "" && (trimmed[0] == '-' || trimmed[0] == '+') {
		trimmed = trimmed[1:]
	}
	digits := 0
	for digits < len(trimmed) && trimmed[digits] >= '0' && trimmed[digits] <= '9' {
		digits++
	}
	if digits == 0 {
		return false
	}
	_, ok := parseLong(trimmed[:digits])
	return ok
}

func validDNS(text string) bool {
	colon := strings.IndexByte(text, ':')
	host := text
	ports := ""
	if colon >= 0 {
		host = text[:colon]
		ports = text[colon+1:]
	}
	if host == "" {
		return false
	}
	for _, r := range host {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return validPorts(ports)
}

func validIP(text string) bool {
	if text == "" {
		return false
	}
	var rest string
	if text[0] == '[' {
		close := strings.IndexByte(text, ']')
		if close < 0 {
			return false
		}
		rest = text[close+1:]
	} else {
		colon := strings.IndexByte(text, ':')
		if colon >= 0 {
			rest = text[colon:]
		}
	}
	if strings.HasPrefix(rest, ":") {
		rest = rest[1:]
	}
	return validPorts(rest)
}

func isJSSpace(r rune) bool {
	return r == 0xFEFF || r == 0x200E || r == 0x200F || unicode.IsSpace(r)
}

func jsTrim(text string) string {
	start, end := 0, len(text)
	for start < end {
		r, size := utf8Decode(text[start:])
		if !isJSSpace(r) {
			break
		}
		start += size
	}
	for end > start {
		r, size := utf8Last(text[:end])
		if !isJSSpace(r) {
			break
		}
		end -= size
	}
	return text[start:end]
}

func anyJSSpace(text string) bool {
	for _, r := range text {
		if isJSSpace(r) {
			return true
		}
	}
	return false
}

func clip(text string, limit int) string {
	used := 0
	var b strings.Builder
	for _, r := range text {
		width := 1
		if r > 0xFFFF {
			width = 2
		}
		if used+width > limit {
			break
		}
		b.WriteRune(r)
		used += width
	}
	return b.String()
}

func arrayIndex(key string) (int64, bool) {
	if key == "" {
		return 0, false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return 0, false
		}
	}
	if key != "0" && key[0] == '0' {
		return 0, false
	}
	value, err := strconv.ParseInt(key, 10, 64)
	if err != nil || value < 0 || value >= 4294967295 {
		return 0, false
	}
	return value, true
}

func memberText(o *Object, name string) string {
	value, ok := o.Get(name)
	if !ok || !value.IsText() {
		return ""
	}
	return jsTrim(value.Str)
}

type xacmlBuilder struct {
	categories []engine.Category
}

func (b *xacmlBuilder) add(category, attributeID string, values []string, dataType string) {
	index := -1
	for i := range b.categories {
		if b.categories[i].Category == category {
			index = i
			break
		}
	}
	if index < 0 {
		b.categories = append(b.categories, engine.Category{Category: category})
		index = len(b.categories) - 1
	}
	typed := make([]engine.AttributeValue, len(values))
	for i, value := range values {
		typed[i] = engine.AttributeValue{DataType: dataType, Value: value}
	}
	b.categories[index].Attributes = append(b.categories[index].Attributes, engine.Attribute{
		AttributeID: attributeID, IncludeInResult: true, Values: typed,
	})
}

func (b *xacmlBuilder) text(category, attributeID string, values []string) {
	b.add(category, attributeID, values, engine.StringURI)
}

func (b *xacmlBuilder) build() engine.Request {
	return engine.Request{ReturnPolicyIDList: true, CombinedDecision: false, Categories: b.categories}
}

func pairSecond(pairs [][2]string, name string) string {
	for _, pair := range pairs {
		if pair[0] == name {
			return pair[1]
		}
	}
	return ""
}

func pairEither(pairs [][2]string, name string) string {
	for _, pair := range pairs {
		if pair[0] == name || pair[1] == name {
			return pair[1]
		}
	}
	return ""
}

func containsStr(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func utf8Decode(s string) (rune, int) { return utf8.DecodeRuneInString(s) }

func utf8Last(s string) (rune, int) { return utf8.DecodeLastRuneInString(s) }
