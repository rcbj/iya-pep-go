// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/rcbj/iya-pep-go/engine"
)

func TestASectionReadsWithDefaultsAndRefusesUnknownMembers(t *testing.T) {
	defaults, err := new(PepConfig).FromJSON(
		mustObject(t, `{"name":"pep-1","assertionKey":"/k.pem"}`),
		"https://sts.example/realm/r1/", "app")
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Mode != ModeLocal {
		t.Fatalf("mode %s", defaults.Mode)
	}
	central, err := new(PepConfig).FromJSON(
		mustObject(t, `{"name":"pep-1","assertionKey":"/k.pem","mode":"central"}`),
		"https://sts.example/realm/r1/", "app")
	if err != nil {
		t.Fatal(err)
	}
	if central.ClientID != DefaultClientID || central.Base() != "https://sts.example/realm/r1" || central.Realm() != "r1" {
		t.Fatalf("client %s base %s realm %s", central.ClientID, central.Base(), central.Realm())
	}
	if central.FallbackPollMS != 300000 {
		t.Fatal(central.FallbackPollMS)
	}
	_, err = new(PepConfig).FromJSON(
		mustObject(t, `{"name":"p","assertionKey":"k","polIntervalMs":5}`),
		"https://s", "a")
	pe := asPep(err)
	if pe == nil || !strings.Contains(pe.Detail(), "polIntervalMs") {
		t.Fatal(err)
	}
}

func TestBadValuesAreRefused(t *testing.T) {
	refused := []string{
		`{"mode":"remote"}`,
		`{"name":"a b"}`,
		`{"pdpUrl":"ftp://x"}`,
		`{"pollIntervalMs":10}`,
		`{"permitCacheMs":120000}`,
		`{"application":""}`,
		// A number written as a float is refused even when it is whole.
		`{"timeoutMs":1000.0}`,
		`{"heartbeatIntervalMs":30000.0}`,
		`{"timeoutMs":1e3}`,
		`{"permitCacheMs":0.0}`,
		`{"timeoutMs":-1}`,
	}
	for _, extra := range refused {
		if _, err := readSection(t, extra); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
	whole, err := readSection(t, `{"timeoutMs":1000,"permitCacheMs":0}`)
	if err != nil || whole.TimeoutMS != 1000 || whole.PermitCacheMS != 0 {
		t.Fatal("an integer literal was refused", err)
	}
	bare, err := readSection(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if bare.Realm() != "" {
		t.Fatal(bare.Realm())
	}
}

func readSection(t *testing.T, extra string) (*PepConfig, error) {
	t.Helper()
	section := mustObject(t, `{"name":"pep-1","assertionKey":"/k.pem","mode":"central"}`)
	over, ok := ParseObject(extra)
	if !ok {
		t.Fatal(extra)
	}
	for _, key := range over.Keys {
		section.Set(key, over.Vals[key].Copy())
	}
	return new(PepConfig).FromJSON(section, "https://sts.example", "app")
}

func TestAPermitIs200AndEverythingElse403(t *testing.T) {
	if Permit(nil, nil).HTTPStatus() != 200 {
		t.Fatal("permit")
	}
	if Deny("no").HTTPStatus() != 403 || Unavailable("down").HTTPStatus() != 403 {
		t.Fatal("403")
	}
	if Deny("no").IsPermit() {
		t.Fatal("deny is not a permit")
	}
}

func TestTheBodyCarriesTheBoundApplicationAndNoEmptyProperties(t *testing.T) {
	access := Access{}.Of("read", "document", "42")
	access.Context.Set("application", StringNode("someone-else"))
	access.Context.Set("ip", StringNode("10.0.0.1"))
	body := EvaluationBody(Subject{}.User("alice", NewObject()), access, "app-a", []string{"step-up"})
	got := ObjectNode(body)
	want, ok := Load(`{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},"resource":{"type":"document","id":"42"},"context":{"application":"app-a","ip":"10.0.0.1","supported_obligations":["step-up"]}}`)
	if !ok || !Equal(got, want) {
		t.Fatalf("body %s", MustDump(got))
	}
}

func TestAnECKeySignsES256WithA64ByteSignature(t *testing.T) {
	key, err := FromPEM(ecPEM(7))
	if err != nil {
		t.Fatal(err)
	}
	if key.Alg() != "ES256" {
		t.Fatal(key.Alg())
	}
	header := NewObject()
	header.Set("typ", StringNode("JWT"))
	claims := NewObject()
	claims.Set("a", IntNode(1))
	jws, err := key.JWS(header, claims)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatal(jws)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("sig %d %v", len(sig), err)
	}
	parsed := jwtPart(jws, 0)
	alg, _ := parsed.Obj.Get("alg")
	if !alg.IsText() || alg.Str != "ES256" {
		t.Fatal(MustDump(parsed))
	}
	thumb, ok := JWKThumbprint(key.JWK())
	if !ok || thumb != key.Thumbprint() {
		t.Fatal(thumb)
	}
}

func TestAPEMThumbprintIsTheKeys(t *testing.T) {
	pemText := ecPEM(7)
	key, err := FromPEM(pemText)
	if err != nil {
		t.Fatal(err)
	}
	thumb, ok := PEMThumbprint(pemText)
	if !ok || thumb != key.Thumbprint() {
		t.Fatal(thumb)
	}
	if _, ok := PEMThumbprint("garbage"); ok {
		t.Fatal("garbage")
	}
}

func TestASmallRSAKeyAndGarbageAreRefused(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(small)
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	_, err = FromPEM(text)
	pe := asPep(err)
	if pe == nil || !strings.Contains(pe.Detail(), "1024") {
		t.Fatal(err)
	}
	_, err = FromPEM("not a key")
	pe = asPep(err)
	if pe == nil || pe.Code() != "config" {
		t.Fatal(err)
	}
}

func TestAnRSAKeySignsRS256AndHasAStableThumbprint(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	loaded, err := FromPEM(text)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Alg() != "RS256" {
		t.Fatal(loaded.Alg())
	}
	thumb, ok := JWKThumbprint(loaded.JWK())
	if !ok || thumb != loaded.Thumbprint() {
		t.Fatal(thumb)
	}
}

func TestThePIPQueryEscapesAndNamesEachDesignator(t *testing.T) {
	designator := engine.Designator{
		Category: engine.AccessSubject, AttributeID: "dept", DataType: engine.StringURI,
	}
	query := PipQuery("a<b", true, []engine.Designator{designator})
	if !strings.Contains(query, "a&lt;b") || !strings.Contains(query, "subject-kind") || !strings.Contains(query, `AttributeId="dept"`) {
		t.Fatal(query)
	}
	// The query must be well-formed XML, not merely hold the right text.
	if err := wellFormed(query); err != nil {
		t.Fatalf("%v: %s", err, query)
	}
	if wellFormed("<a><b></a>") == nil {
		t.Fatal("the check accepts malformed XML")
	}
}

// wellFormed reads every token of text, failing on the first error or on
// anything but exactly one root element.
func wellFormed(text string) error {
	decoder := xml.NewDecoder(strings.NewReader(text))
	depth, roots := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch token.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
	if depth != 0 || roots != 1 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func TestAPIPAnswerIsReadByDesignatorAndGarbageIsNothing(t *testing.T) {
	text := `<PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="` +
		engine.AccessSubject + `"><Attribute AttributeId="dept" IncludeInResult="false">` +
		`<AttributeValue DataType="` + engine.StringURI + `">eng</AttributeValue>` +
		`<AttributeValue DataType="` + engine.StringURI + `">ops</AttributeValue>` +
		`</Attribute></Attributes></PIPResponse>`
	designator := engine.Designator{
		Category: engine.AccessSubject, AttributeID: "dept", DataType: engine.StringURI,
	}
	if len(ReadPipAnswer(text).Resolve(designator)) != 2 {
		t.Fatal("two values")
	}
	if ReadPipAnswer("<nope").Resolve(designator) != nil {
		t.Fatal("garbage")
	}
}

func TestAPanicWhileDecidingIsUnavailableAndNoted(t *testing.T) {
	noted := ""
	failed := Guarded(func() Decision { panic("engine bug") }, func(why string) { noted = why })
	if failed.Kind() != KindUnavailable || !strings.Contains(failed.Why(), "engine bug") || !strings.Contains(noted, "engine bug") {
		t.Fatalf("%s %s", failed.Kind(), failed.Why())
	}
	if failed.HTTPStatus() != 403 {
		t.Fatal(failed.HTTPStatus())
	}
	ok := Guarded(func() Decision { return Deny("policy") }, func(string) { panic("not noted") })
	if ok.Kind() != KindDeny || ok.Why() != "policy" {
		t.Fatal(ok)
	}
}

func TestDaysBecomeDates(t *testing.T) {
	y, m, d := CivilFromDays(0)
	if y != 1970 || m != 1 || d != 1 {
		t.Fatalf("%d-%d-%d", y, m, d)
	}
	y, m, d = CivilFromDays(20454)
	if y != 2026 || m != 1 || d != 1 {
		t.Fatalf("2026 %d-%d-%d", y, m, d)
	}
	y, m, d = CivilFromDays(11016)
	if y != 2000 || m != 2 || d != 29 {
		t.Fatalf("leap %d-%d-%d", y, m, d)
	}
	if !strings.HasSuffix(NowRFC3339(), "Z") {
		t.Fatal(NowRFC3339())
	}
}

func TestAFullQueueDropsTheOldest(t *testing.T) {
	records := NewRecords("i")
	for i := 0; i < recordsBuffer+3; i++ {
		records.Push(mustObject(t, `{"kind":"authzen"}`))
	}
	if records.Queued() != recordsBuffer {
		t.Fatal(records.Queued())
	}
	if _, dropped := records.Counts(); dropped != 3 {
		t.Fatal(dropped)
	}
}

func TestNumbersReadAsJavaScriptWritesThem(t *testing.T) {
	if NumberText(1.0) != "1" || NumberText(1.5) != "1.5" || NumberText(-0.25) != "-0.25" {
		t.Fatal("small")
	}
	if NumberText(1e21) != "1e+21" || NumberText(1e20) != "100000000000000000000" {
		t.Fatal("large")
	}
	if NumberText(1.5e-7) != "1.5e-7" || NumberText(0.000001) != "0.000001" || NumberText(123.456) != "123.456" {
		t.Fatal("fractions")
	}
	three, _ := Load("3.0")
	if text, ok := Lexical(typeInteger, three); !ok || text != "3" {
		t.Fatalf("3.0 %q %v", text, ok)
	}
	half, _ := Load("1.5")
	if _, ok := Lexical(typeInteger, half); ok {
		t.Fatal("1.5")
	}
	huge, _ := Load("9007199254740993")
	if _, ok := Lexical(typeInteger, huge); ok {
		t.Fatal("huge")
	}
	num, _ := Load("3")
	if _, ok := Lexical(engine.StringURI, num); ok {
		t.Fatal("string of a number")
	}
	flag, _ := Load("true")
	if text, ok := Lexical(typeBoolean, flag); !ok || text != "true" {
		t.Fatal(text)
	}
}

func TestKeysFollowObjectKeysOrder(t *testing.T) {
	value, ok := Load(`{"b":1,"10":1,"a":1,"2":1,"01":1}`)
	if !ok {
		t.Fatal("json")
	}
	got := KeysInJSOrder(value.Obj)
	want := []string{"2", "10", "b", "a", "01"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatal(got)
		}
	}
}

func TestLexicalFormsParseByTheEnginesRules(t *testing.T) {
	if !LexicallyValid(typeDateTime, "2026-01-02T03:04:05Z") || LexicallyValid(typeDateTime, "2026-13-02T03:04:05Z") {
		t.Fatal("datetime")
	}
	if !LexicallyValid(typeDayTime, "P1DT2H") || LexicallyValid(typeDayTime, "P1DT") {
		t.Fatal("dayTime")
	}
	if !LexicallyValid(typeYearMonth, "-P1Y2M") || LexicallyValid(typeYearMonth, "P") {
		t.Fatal("yearMonth")
	}
	if !LexicallyValid(typeBase64, "AAA=") || LexicallyValid(typeBase64, "A===") {
		t.Fatal("base64")
	}
	if !LexicallyValid(typeIP, "[::1]:443") || LexicallyValid(typeIP, "[::1") {
		t.Fatal("ip")
	}
	if !LexicallyValid(typeX500, `cn=a\,b,o=x`) || LexicallyValid(typeX500, "=a") {
		t.Fatal("x500")
	}
	if !LexicallyValid(typeRFC822, "a@example.com") || LexicallyValid(typeRFC822, "a@") {
		t.Fatal("rfc822")
	}
}
