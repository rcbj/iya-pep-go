// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Type is a datatype by URI. Other is a datatype this engine does not know.
type Type int

const (
	TypeString Type = iota
	TypeBoolean
	TypeInteger
	TypeDouble
	TypeTime
	TypeDate
	TypeDateTime
	TypeDayTimeDuration
	TypeYearMonthDuration
	TypeAnyURI
	TypeHexBinary
	TypeBase64Binary
	TypeRfc822Name
	TypeX500Name
	TypeDNSName
	TypeIPAddress
	TypeXPathExpression
	TypeOther
)

const (
	xs       = "http://www.w3.org/2001/XMLSchema#"
	legacyXQ = "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#"
)

// Family is every known type but XPathExpression and Other.
var Family = []Type{
	TypeString, TypeBoolean, TypeInteger, TypeDouble, TypeTime, TypeDate,
	TypeDateTime, TypeDayTimeDuration, TypeYearMonthDuration, TypeAnyURI,
	TypeHexBinary, TypeBase64Binary, TypeRfc822Name, TypeX500Name,
	TypeDNSName, TypeIPAddress,
}

// TypeFromURI is the type a URI names. The two pre-3.0 XQuery spellings of
// the durations are accepted.
func TypeFromURI(uri string) Type {
	if strings.HasPrefix(uri, xs) {
		switch uri[len(xs):] {
		case "string":
			return TypeString
		case "boolean":
			return TypeBoolean
		case "integer":
			return TypeInteger
		case "double":
			return TypeDouble
		case "time":
			return TypeTime
		case "date":
			return TypeDate
		case "dateTime":
			return TypeDateTime
		case "dayTimeDuration":
			return TypeDayTimeDuration
		case "yearMonthDuration":
			return TypeYearMonthDuration
		case "anyURI":
			return TypeAnyURI
		case "hexBinary":
			return TypeHexBinary
		case "base64Binary":
			return TypeBase64Binary
		default:
			return TypeOther
		}
	}
	switch uri {
	case "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name":
		return TypeRfc822Name
	case "urn:oasis:names:tc:xacml:1.0:data-type:x500Name":
		return TypeX500Name
	case "urn:oasis:names:tc:xacml:2.0:data-type:dnsName":
		return TypeDNSName
	case "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress":
		return TypeIPAddress
	case "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression":
		return TypeXPathExpression
	}
	if strings.HasPrefix(uri, legacyXQ) {
		switch uri[len(legacyXQ):] {
		case "dayTimeDuration":
			return TypeDayTimeDuration
		case "yearMonthDuration":
			return TypeYearMonthDuration
		}
	}
	return TypeOther
}

// URI is the canonical URI, or "" for Other.
func (t Type) URI() string {
	switch t {
	case TypeString:
		return xs + "string"
	case TypeBoolean:
		return xs + "boolean"
	case TypeInteger:
		return xs + "integer"
	case TypeDouble:
		return xs + "double"
	case TypeTime:
		return xs + "time"
	case TypeDate:
		return xs + "date"
	case TypeDateTime:
		return xs + "dateTime"
	case TypeDayTimeDuration:
		return xs + "dayTimeDuration"
	case TypeYearMonthDuration:
		return xs + "yearMonthDuration"
	case TypeAnyURI:
		return xs + "anyURI"
	case TypeHexBinary:
		return xs + "hexBinary"
	case TypeBase64Binary:
		return xs + "base64Binary"
	case TypeRfc822Name:
		return "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name"
	case TypeX500Name:
		return "urn:oasis:names:tc:xacml:1.0:data-type:x500Name"
	case TypeDNSName:
		return "urn:oasis:names:tc:xacml:2.0:data-type:dnsName"
	case TypeIPAddress:
		return "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress"
	case TypeXPathExpression:
		return "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression"
	default:
		return ""
	}
}

// Name is the short name function identifiers are built from.
func (t Type) Name() string {
	switch t {
	case TypeString:
		return "string"
	case TypeBoolean:
		return "boolean"
	case TypeInteger:
		return "integer"
	case TypeDouble:
		return "double"
	case TypeTime:
		return "time"
	case TypeDate:
		return "date"
	case TypeDateTime:
		return "dateTime"
	case TypeDayTimeDuration:
		return "dayTimeDuration"
	case TypeYearMonthDuration:
		return "yearMonthDuration"
	case TypeAnyURI:
		return "anyURI"
	case TypeHexBinary:
		return "hexBinary"
	case TypeBase64Binary:
		return "base64Binary"
	case TypeRfc822Name:
		return "rfc822Name"
	case TypeX500Name:
		return "x500Name"
	case TypeDNSName:
		return "dnsName"
	case TypeIPAddress:
		return "ipAddress"
	case TypeXPathExpression:
		return "xpathExpression"
	default:
		return ""
	}
}

// Ordered reports whether the type has the four comparison functions.
func (t Type) Ordered() bool {
	switch t {
	case TypeString, TypeInteger, TypeDouble, TypeTime, TypeDate, TypeDateTime,
		TypeDayTimeDuration, TypeYearMonthDuration:
		return true
	default:
		return false
	}
}

// CanonicalURI maps the legacy duration spellings onto XML Schema's.
func CanonicalURI(uri string) string {
	switch TypeFromURI(uri) {
	case TypeDayTimeDuration, TypeYearMonthDuration:
		if u := TypeFromURI(uri).URI(); u != "" {
			return u
		}
	}
	return uri
}

// Shape is which of the three date/time grammars a Temporal is.
type Shape int

const (
	ShapeDate Shape = iota
	ShapeTime
	ShapeDateTime
)

// Temporal is a date, time or dateTime. Tz is minutes east of UTC; a nil
// timezone is not UTC.
type Temporal struct {
	Shape  Shape
	Year   int64
	Month  int
	Day    int
	Hour   int
	Minute int
	Second float64
	HasTz  bool
	Tz     int32
}

// Ports is a port range. Missing ends are unbounded.
type Ports struct {
	Low, High int64
	HasLow    bool
	HasHigh   bool
}

// Rdn is one relative distinguished name. Attribute is lower-cased.
type Rdn struct {
	Attribute string
	Value     string
}

// IPAddress is an ipAddress value. The port range is not written back.
type IPAddress struct {
	Address string
	Mask    string
	HasMask bool
	Ports   Ports
}

// Value is a parsed value.
type Value struct {
	Kind    Type
	Str     string
	Bool    bool
	Int     *big.Int
	Float   float64
	When    Temporal
	Months  int64
	Seconds float64
	Bytes   []byte
	Local   string
	Domain  string
	Rdns    []Rdn
	Host    string
	Ports   Ports
	IP      IPAddress
}

// Text is the text of a string or an anyURI.
func (v Value) Text() (string, bool) {
	if v.Kind == TypeString || v.Kind == TypeAnyURI {
		return v.Str, true
	}
	return "", false
}

// Clone copies a value, including its integer.
func (v Value) Clone() Value {
	if v.Int != nil {
		v.Int = new(big.Int).Set(v.Int)
	}
	if v.Bytes != nil {
		b := make([]byte, len(v.Bytes))
		copy(b, v.Bytes)
		v.Bytes = b
	}
	if v.Rdns != nil {
		r := make([]Rdn, len(v.Rdns))
		copy(r, v.Rdns)
		v.Rdns = r
	}
	return v
}

var (
	i128Max = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	i128Min = new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 127))
)

// FitsI128 reports whether v is in the closed 128-bit range.
func FitsI128(v *big.Int) bool {
	return v.Cmp(i128Min) >= 0 && v.Cmp(i128Max) <= 0
}

const maxYear int64 = 999_999_999

// Parse parses a lexical form at a type. Nil is a syntax error.
func Parse(ty Type, lexical string) (Value, bool) {
	text := strings.TrimSpace(lexical)
	switch ty {
	case TypeString:
		return Value{Kind: TypeString, Str: lexical}, true
	case TypeBoolean:
		switch text {
		case "true", "1":
			return Value{Kind: TypeBoolean, Bool: true}, true
		case "false", "0":
			return Value{Kind: TypeBoolean, Bool: false}, true
		default:
			return Value{}, false
		}
	case TypeInteger:
		n, ok := parseInteger(text)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeInteger, Int: n}, true
	case TypeDouble:
		d, ok := parseDouble(text)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeDouble, Float: d}, true
	case TypeDate:
		t, ok := parseTemporal(text, ShapeDate)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeDate, When: t}, true
	case TypeTime:
		t, ok := parseTemporal(text, ShapeTime)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeTime, When: t}, true
	case TypeDateTime:
		t, ok := parseTemporal(text, ShapeDateTime)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeDateTime, When: t}, true
	case TypeYearMonthDuration:
		m, ok := parseYearMonth(text)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeYearMonthDuration, Months: m}, true
	case TypeDayTimeDuration:
		s, ok := parseDayTime(text)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeDayTimeDuration, Seconds: s}, true
	case TypeAnyURI:
		return Value{Kind: TypeAnyURI, Str: text}, true
	case TypeHexBinary:
		b, ok := parseHex(text)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeHexBinary, Bytes: b}, true
	case TypeBase64Binary:
		b, ok := parseBase64(lexical)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeBase64Binary, Bytes: b}, true
	case TypeRfc822Name:
		return parseRfc822(text)
	case TypeX500Name:
		rdns, ok := parseX500(text)
		if !ok {
			return Value{}, false
		}
		return Value{Kind: TypeX500Name, Rdns: rdns}, true
	case TypeDNSName:
		return parseDNS(text)
	case TypeIPAddress:
		return parseIP(text)
	case TypeXPathExpression:
		return Value{Kind: TypeXPathExpression, Str: text}, true
	default:
		return Value{}, false
	}
}

func allDigits(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func parseInteger(text string) (*big.Int, bool) {
	digits := text
	if strings.HasPrefix(digits, "+") || strings.HasPrefix(digits, "-") {
		digits = digits[1:]
	}
	if !allDigits(digits) {
		return nil, false
	}
	body := text
	if strings.HasPrefix(body, "+") {
		body = body[1:]
	}
	n, ok := new(big.Int).SetString(body, 10)
	if !ok || !FitsI128(n) {
		return nil, false
	}
	return n, true
}

func parseDouble(text string) (float64, bool) {
	switch text {
	case "INF", "+INF":
		return math.Inf(1), true
	case "-INF":
		return math.Inf(-1), true
	case "NaN":
		return math.NaN(), true
	}
	body := text
	if strings.HasPrefix(body, "+") || strings.HasPrefix(body, "-") {
		body = body[1:]
	}
	mantissa, exponent, hasExp := strings.Cut(body, "e")
	if !hasExp {
		mantissa, exponent, hasExp = strings.Cut(body, "E")
	}
	mantissaOK := false
	if whole, frac, cut := strings.Cut(mantissa, "."); cut {
		mantissaOK = (allDigits(whole) && (frac == "" || allDigits(frac))) || (whole == "" && allDigits(frac))
	} else {
		mantissaOK = allDigits(mantissa)
	}
	exponentOK := true
	if hasExp {
		e := exponent
		if strings.HasPrefix(e, "+") || strings.HasPrefix(e, "-") {
			e = e[1:]
		}
		exponentOK = allDigits(e)
	}
	if !(mantissaOK && exponentOK) {
		return 0, false
	}
	v, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func digitsN(text string, n int) (int64, string, bool) {
	if len(text) < n {
		return 0, "", false
	}
	head := text[:n]
	if !allDigits(head) {
		return 0, "", false
	}
	v, err := strconv.ParseInt(head, 10, 64)
	if err != nil {
		return 0, "", false
	}
	return v, text[n:], true
}

func parseTimezone(text string) (has bool, minutes int32, ok bool) {
	if text == "" {
		return false, 0, true
	}
	if text == "Z" {
		return true, 0, true
	}
	if text[0] != '+' && text[0] != '-' {
		return false, 0, false
	}
	sign := int64(1)
	if text[0] == '-' {
		sign = -1
	}
	hours, rest, good := digitsN(text[1:], 2)
	if !good || !strings.HasPrefix(rest, ":") {
		return false, 0, false
	}
	mins, rest, good := digitsN(rest[1:], 2)
	if !good || rest != "" {
		return false, 0, false
	}
	return true, int32(sign * (hours*60 + mins)), true
}

func parseDatePart(text string) (year, month, day int64, rest string, ok bool) {
	negative := false
	if strings.HasPrefix(text, "-") {
		negative = true
		text = text[1:]
	}
	yearLen := 0
	for yearLen < len(text) && text[yearLen] >= '0' && text[yearLen] <= '9' {
		yearLen++
	}
	if yearLen < 4 {
		return 0, 0, 0, "", false
	}
	y, err := strconv.ParseInt(text[:yearLen], 10, 64)
	if err != nil || y > maxYear {
		return 0, 0, 0, "", false
	}
	rest = text[yearLen:]
	if !strings.HasPrefix(rest, "-") {
		return 0, 0, 0, "", false
	}
	month, rest, ok = digitsN(rest[1:], 2)
	if !ok || !strings.HasPrefix(rest, "-") {
		return 0, 0, 0, "", false
	}
	day, rest, ok = digitsN(rest[1:], 2)
	if !ok {
		return 0, 0, 0, "", false
	}
	if negative {
		y = -y
	}
	return y, month, day, rest, true
}

func parseTimePart(text string) (hour, minute int64, second float64, rest string, ok bool) {
	hour, rest, ok = digitsN(text, 2)
	if !ok || !strings.HasPrefix(rest, ":") {
		return 0, 0, 0, "", false
	}
	minute, rest, ok = digitsN(rest[1:], 2)
	if !ok || !strings.HasPrefix(rest, ":") {
		return 0, 0, 0, "", false
	}
	rest = rest[1:]
	if len(rest) < 2 || !allDigits(rest[:2]) {
		return 0, 0, 0, "", false
	}
	end := 2
	if len(rest) > 2 && rest[2] == '.' {
		frac := 0
		for i := 3; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
			frac++
		}
		if frac == 0 {
			return 0, 0, 0, "", false
		}
		end = 3 + frac
	}
	sec, err := strconv.ParseFloat(rest[:end], 64)
	if err != nil {
		return 0, 0, 0, "", false
	}
	return hour, minute, sec, rest[end:], true
}

func parseTemporal(text string, shape Shape) (Temporal, bool) {
	t := Temporal{Shape: shape, Year: 1970, Month: 1, Day: 1}
	rest := text
	switch shape {
	case ShapeDate:
		y, m, d, r, ok := parseDatePart(text)
		if !ok {
			return Temporal{}, false
		}
		t.Year, t.Month, t.Day, rest = y, int(m), int(d), r
	case ShapeTime:
		h, mi, s, r, ok := parseTimePart(text)
		if !ok {
			return Temporal{}, false
		}
		t.Hour, t.Minute, t.Second, rest = int(h), int(mi), s, r
	default:
		y, m, d, r, ok := parseDatePart(text)
		if !ok || !strings.HasPrefix(r, "T") {
			return Temporal{}, false
		}
		h, mi, s, r2, ok := parseTimePart(r[1:])
		if !ok {
			return Temporal{}, false
		}
		t.Year, t.Month, t.Day = y, int(m), int(d)
		t.Hour, t.Minute, t.Second, rest = int(h), int(mi), s, r2
	}
	has, minutes, ok := parseTimezone(rest)
	if !ok {
		return Temporal{}, false
	}
	if t.Month < 1 || t.Month > 12 || t.Day < 1 || t.Day > 31 || t.Hour > 24 || t.Minute > 59 || t.Second >= 61 {
		return Temporal{}, false
	}
	t.HasTz, t.Tz = has, minutes
	return t, true
}

func parseYearMonth(text string) (int64, bool) {
	negative := false
	if strings.HasPrefix(text, "-") {
		negative = true
		text = text[1:]
	}
	if !strings.HasPrefix(text, "P") {
		return 0, false
	}
	rest := text[1:]
	var months int64
	any := false
	for _, unit := range []struct {
		u byte
		s int64
	}{{'Y', 12}, {'M', 1}} {
		n := 0
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
		if n > 0 && n < len(rest) && rest[n] == unit.u {
			v, err := strconv.ParseInt(rest[:n], 10, 64)
			if err != nil {
				return 0, false
			}
			prod := v * unit.s
			if v != 0 && prod/unit.s != v {
				return 0, false
			}
			sum := months + prod
			if (prod > 0 && sum < months) || (prod < 0 && sum > months) {
				return 0, false
			}
			months = sum
			rest = rest[n+1:]
			any = true
		}
	}
	if !any || rest != "" {
		return 0, false
	}
	if negative {
		months = -months
	}
	return months, true
}

func parseDayTime(text string) (float64, bool) {
	negative := false
	if strings.HasPrefix(text, "-") {
		negative = true
		text = text[1:]
	}
	if !strings.HasPrefix(text, "P") {
		return 0, false
	}
	rest := text[1:]
	seconds := 0.0
	any := false
	take := func(unit byte, scale float64, fraction bool) bool {
		n := 0
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
		if n == 0 {
			return true
		}
		end := n
		if fraction && n < len(rest) && rest[n] == '.' {
			f := 0
			for i := n + 1; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
				f++
			}
			if f == 0 {
				return true
			}
			end = n + 1 + f
		}
		if end >= len(rest) || rest[end] != unit {
			return true
		}
		var value float64
		if fraction {
			v, err := strconv.ParseFloat(rest[:end], 64)
			if err != nil {
				return false
			}
			value = v
		} else {
			v, err := strconv.ParseInt(rest[:end], 10, 64)
			if err != nil {
				return false
			}
			value = float64(v)
		}
		seconds += value * scale
		any = true
		rest = rest[end+1:]
		return true
	}
	if !take('D', 86400, false) {
		return 0, false
	}
	if strings.HasPrefix(rest, "T") {
		rest = rest[1:]
		if rest == "" {
			return 0, false
		}
		if !take('H', 3600, false) || !take('M', 60, false) || !take('S', 1, true) {
			return 0, false
		}
	}
	if !any || rest != "" {
		return 0, false
	}
	if negative {
		seconds = -seconds
	}
	return seconds, true
}

func parseHex(text string) ([]byte, bool) {
	if len(text)%2 != 0 {
		return nil, false
	}
	digit := func(b byte) (byte, bool) {
		switch {
		case b >= '0' && b <= '9':
			return b - '0', true
		case b >= 'a' && b <= 'f':
			return b - 'a' + 10, true
		case b >= 'A' && b <= 'F':
			return b - 'A' + 10, true
		default:
			return 0, false
		}
	}
	out := make([]byte, len(text)/2)
	for i := 0; i < len(out); i++ {
		hi, ok1 := digit(text[i*2])
		lo, ok2 := digit(text[i*2+1])
		if !ok1 || !ok2 {
			return nil, false
		}
		out[i] = hi<<4 | lo
	}
	return out, true
}

func parseBase64(lexical string) ([]byte, bool) {
	var raw []byte
	for _, c := range lexical {
		if !unicode.IsSpace(c) {
			raw = append(raw, byte(c))
		}
	}
	if len(raw)%4 != 0 {
		return nil, false
	}
	bodyLen := 0
	for i := len(raw) - 1; i >= 0; i-- {
		if raw[i] != '=' {
			bodyLen = i + 1
			break
		}
	}
	if len(raw)-bodyLen > 2 {
		return nil, false
	}
	sextet := func(b byte) (uint32, bool) {
		switch {
		case b >= 'A' && b <= 'Z':
			return uint32(b - 'A'), true
		case b >= 'a' && b <= 'z':
			return uint32(b-'a') + 26, true
		case b >= '0' && b <= '9':
			return uint32(b-'0') + 52, true
		case b == '+':
			return 62, true
		case b == '/':
			return 63, true
		default:
			return 0, false
		}
	}
	out := make([]byte, 0, bodyLen*3/4)
	var buffer, bits uint32
	for _, b := range raw[:bodyLen] {
		s, ok := sextet(b)
		if !ok {
			return nil, false
		}
		buffer = (buffer << 6) | s
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buffer>>bits))
			buffer &= (1 << bits) - 1
		}
	}
	return out, true
}

func hasSpaceOrAt(text string) bool {
	for _, c := range text {
		if unicode.IsSpace(c) || c == '@' {
			return true
		}
	}
	return false
}

func parseRfc822(text string) (Value, bool) {
	at := strings.LastIndex(text, "@")
	if at <= 0 || at == len(text)-1 {
		return Value{}, false
	}
	local, domain := text[:at], text[at+1:]
	if hasSpaceOrAt(local) || hasSpaceOrAt(domain) {
		return Value{}, false
	}
	return Value{Kind: TypeRfc822Name, Local: local, Domain: strings.ToLower(domain)}, true
}

func parseX500(text string) ([]Rdn, bool) {
	if text == "" {
		return nil, false
	}
	var parts []string
	var current strings.Builder
	escaped, quoted := false, false
	for _, c := range text {
		if escaped {
			escaped = false
		} else if c == '\\' {
			escaped = true
		} else if c == '"' {
			quoted = !quoted
		} else if c == ',' && !quoted {
			parts = append(parts, current.String())
			current.Reset()
			continue
		}
		current.WriteRune(c)
	}
	parts = append(parts, current.String())
	out := make([]Rdn, 0, len(parts))
	for _, part := range parts {
		piece := strings.TrimSpace(part)
		eq := strings.Index(piece, "=")
		if eq <= 0 {
			return nil, false
		}
		out = append(out, Rdn{
			Attribute: strings.ToLower(strings.TrimSpace(piece[:eq])),
			Value:     strings.TrimSpace(piece[eq+1:]),
		})
	}
	return out, true
}

func jsParseInt(text string) (int64, bool) {
	text = strings.TrimLeftFunc(text, unicode.IsSpace)
	sign := int64(1)
	if strings.HasPrefix(text, "-") {
		sign = -1
		text = text[1:]
	} else if strings.HasPrefix(text, "+") {
		text = text[1:]
	}
	n := 0
	for n < len(text) && text[n] >= '0' && text[n] <= '9' {
		n++
	}
	if n == 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(text[:n], 10, 64)
	if err != nil {
		return 0, false
	}
	return sign * v, true
}

func parsePorts(text string) (Ports, bool) {
	if text == "" {
		return Ports{}, true
	}
	dash := strings.Index(text, "-")
	if dash < 0 {
		single, ok := jsParseInt(text)
		if !ok {
			return Ports{}, false
		}
		return Ports{Low: single, High: single, HasLow: true, HasHigh: true}, true
	}
	end := func(part string) (int64, bool, bool) {
		if part == "" {
			return 0, false, true
		}
		v, ok := jsParseInt(part)
		return v, true, ok
	}
	lo, hasLo, ok1 := end(text[:dash])
	hi, hasHi, ok2 := end(text[dash+1:])
	if !ok1 || !ok2 {
		return Ports{}, false
	}
	return Ports{Low: lo, High: hi, HasLow: hasLo, HasHigh: hasHi}, true
}

func parseDNS(text string) (Value, bool) {
	host, ports, _ := strings.Cut(text, ":")
	if host == "" || strings.IndexFunc(host, unicode.IsSpace) >= 0 {
		return Value{}, false
	}
	p, ok := parsePorts(ports)
	if !ok {
		return Value{}, false
	}
	return Value{Kind: TypeDNSName, Host: strings.ToLower(host), Ports: p}, true
}

func parseIP(text string) (Value, bool) {
	if text == "" {
		return Value{}, false
	}
	var address, rest string
	if strings.HasPrefix(text, "[") {
		inner := text[1:]
		close := strings.Index(inner, "]")
		if close < 0 {
			return Value{}, false
		}
		address, rest = inner[:close], inner[close+1:]
	} else if colon := strings.Index(text, ":"); colon >= 0 {
		address, rest = text[:colon], text[colon:]
	} else {
		address = text
	}
	mask := ""
	hasMask := false
	if addr, m, cut := strings.Cut(address, "/"); cut {
		address, mask, hasMask = addr, m, true
	}
	portText := rest
	if strings.HasPrefix(portText, ":") {
		portText = portText[1:]
	}
	ports, ok := parsePorts(portText)
	if !ok {
		return Value{}, false
	}
	return Value{Kind: TypeIPAddress, IP: IPAddress{
		Address: strings.ToLower(address), Mask: mask, HasMask: hasMask, Ports: ports,
	}}, true
}

// Write is a value's canonical lexical form at a type.
func Write(ty Type, value Value) (string, bool) {
	switch ty {
	case TypeString, TypeAnyURI:
		if value.Kind == TypeString || value.Kind == TypeAnyURI {
			return value.Str, true
		}
	case TypeBoolean:
		if value.Kind == TypeBoolean {
			if value.Bool {
				return "true", true
			}
			return "false", true
		}
	case TypeInteger:
		if value.Kind == TypeInteger && value.Int != nil {
			return value.Int.String(), true
		}
	case TypeDouble:
		if value.Kind == TypeDouble {
			return WriteDouble(value.Float), true
		}
	case TypeDate, TypeTime, TypeDateTime:
		if value.Kind == TypeDate || value.Kind == TypeTime || value.Kind == TypeDateTime {
			return writeTemporal(value.When), true
		}
	case TypeYearMonthDuration:
		if value.Kind == TypeYearMonthDuration {
			return writeYearMonth(value.Months), true
		}
	case TypeDayTimeDuration:
		if value.Kind == TypeDayTimeDuration {
			return writeDayTime(value.Seconds), true
		}
	case TypeHexBinary:
		if value.Kind == TypeHexBinary {
			return writeHex(value.Bytes), true
		}
	case TypeBase64Binary:
		if value.Kind == TypeBase64Binary {
			return encodeBase64(value.Bytes), true
		}
	case TypeRfc822Name:
		if value.Kind == TypeRfc822Name {
			return value.Local + "@" + value.Domain, true
		}
	case TypeX500Name:
		if value.Kind == TypeX500Name {
			return writeX500(value.Rdns), true
		}
	case TypeDNSName:
		if value.Kind == TypeDNSName {
			return writeHostPorts(value.Host, value.Ports), true
		}
	case TypeIPAddress:
		if value.Kind == TypeIPAddress {
			if value.IP.HasMask && value.IP.Mask != "" {
				return value.IP.Address + "/" + value.IP.Mask, true
			}
			return value.IP.Address, true
		}
	case TypeXPathExpression:
		if value.Kind == TypeXPathExpression {
			return value.Str, true
		}
	}
	return "", false
}

func writeYearMonth(m int64) string {
	sign := ""
	if m < 0 {
		sign = "-"
		m = -m
	}
	return sign + "P" + strconv.FormatInt(m/12, 10) + "Y" + strconv.FormatInt(m%12, 10) + "M"
}

func writeHex(b []byte) string {
	const hexdigits = "0123456789ABCDEF"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0x0f]
	}
	return string(out)
}

func writeX500(rdns []Rdn) string {
	parts := make([]string, len(rdns))
	for i, r := range rdns {
		parts[i] = strings.ToUpper(r.Attribute) + "=" + r.Value
	}
	return strings.Join(parts, ",")
}

func writeHostPorts(host string, ports Ports) string {
	if !ports.HasLow && !ports.HasHigh {
		return host
	}
	show := func(has bool, v int64) string {
		if !has {
			return ""
		}
		return strconv.FormatInt(v, 10)
	}
	if ports.HasLow == ports.HasHigh && ports.Low == ports.High {
		return host + ":" + show(ports.HasLow, ports.Low)
	}
	return host + ":" + show(ports.HasLow, ports.Low) + "-" + show(ports.HasHigh, ports.High)
}

// WriteDouble is xs:double's form. An integral value keeps a ".0".
func WriteDouble(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "INF"
	case math.IsInf(v, -1):
		return "-INF"
	case math.IsNaN(v):
		return "NaN"
	}
	if v == math.Trunc(v) && math.Abs(v) < 1e21 {
		if v == 0 {
			return "0.0"
		}
		return strconv.FormatFloat(v, 'f', 1, 64)
	}
	return JSNumber(v)
}

func writeDayTime(total float64) string {
	sign := ""
	if total < 0 {
		sign = "-"
	}
	rest := math.Abs(total)
	days := math.Floor(rest / 86400)
	rest -= days * 86400
	hours := math.Floor(rest / 3600)
	rest -= hours * 3600
	minutes := math.Floor(rest / 60)
	rest -= minutes * 60
	return sign + "P" + JSNumber(days) + "DT" + JSNumber(hours) + "H" + JSNumber(minutes) + "M" + JSNumber(rest) + "S"
}

func writeTemporal(t Temporal) string {
	year := padYear(t.Year)
	seconds := JSNumber(t.Second)
	if t.Second < 10 {
		seconds = "0" + seconds
	}
	date := year + "-" + two(t.Month) + "-" + two(t.Day)
	time := two(t.Hour) + ":" + two(t.Minute) + ":" + seconds
	var body string
	switch t.Shape {
	case ShapeDate:
		body = date
	case ShapeTime:
		body = time
	default:
		body = date + "T" + time
	}
	switch {
	case !t.HasTz:
		return body
	case t.Tz == 0:
		return body + "Z"
	default:
		sign := "+"
		m := t.Tz
		if m < 0 {
			sign = "-"
			m = -m
		}
		return body + sign + two(int(m/60)) + ":" + two(int(m%60))
	}
}

func two(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func padYear(year int64) string {
	if year >= 0 && year < 1000 {
		return strconv.FormatInt(year+10000, 10)[1:]
	}
	if year < 0 && year > -100 {
		s := strconv.FormatInt(year, 10)
		for len(s) < 4 {
			s = "0" + s
		}
		return s
	}
	return strconv.FormatInt(year, 10)
}

// JSNumber is JavaScript's Number.prototype.toString of a finite number.
func JSNumber(v float64) string {
	if math.IsNaN(v) {
		return "NaN"
	}
	if math.IsInf(v, 1) {
		return "Infinity"
	}
	if math.IsInf(v, -1) {
		return "-Infinity"
	}
	if v == 0 {
		return "0"
	}
	scientific := strconv.FormatFloat(math.Abs(v), 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(scientific, "e")
	digits := strings.ReplaceAll(mantissa, ".", "")
	k := int64(len(digits))
	exp, _ := strconv.ParseInt(exponent, 10, 64)
	n := exp + 1
	var body string
	switch {
	case k <= n && n <= 21:
		body = digits + strings.Repeat("0", int(n-k))
	case 0 < n && n <= 21:
		body = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		body = "0." + strings.Repeat("0", int(-n)) + digits
	default:
		e := n - 1
		sign := "+"
		ae := e
		if e < 0 {
			sign = "-"
			ae = -e
		}
		if k == 1 {
			body = digits + "e" + sign + strconv.FormatInt(ae, 10)
		} else {
			body = digits[:1] + "." + digits[1:] + "e" + sign + strconv.FormatInt(ae, 10)
		}
	}
	if v < 0 {
		return "-" + body
	}
	return body
}

func encodeBase64(bytes []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, (len(bytes)+2)/3*4)
	for i := 0; i < len(bytes); i += 3 {
		var n uint32
		chunk := 0
		for j := 0; j < 3 && i+j < len(bytes); j++ {
			n |= uint32(bytes[i+j]) << (16 - 8*j)
			chunk++
		}
		for j := 0; j < 4; j++ {
			if j <= chunk {
				out = append(out, alphabet[(n>>(18-6*j))&63])
			} else {
				out = append(out, '=')
			}
		}
	}
	return string(out)
}

// Equal is equality over the value space. Different kinds are unequal.
// A double's NaN equals NaN.
func Equal(a, b Value) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case TypeDouble:
		return (math.IsNaN(a.Float) && math.IsNaN(b.Float)) || a.Float == b.Float
	case TypeDate, TypeTime, TypeDateTime:
		order, ok := compareTemporal(a.When, b.When)
		return ok && order == 0
	case TypeX500Name:
		return x500Equal(a.Rdns, b.Rdns)
	case TypeString, TypeAnyURI, TypeXPathExpression:
		return a.Str == b.Str
	case TypeBoolean:
		return a.Bool == b.Bool
	case TypeInteger:
		return a.Int != nil && b.Int != nil && a.Int.Cmp(b.Int) == 0
	case TypeYearMonthDuration:
		return a.Months == b.Months
	case TypeDayTimeDuration:
		return a.Seconds == b.Seconds
	case TypeHexBinary, TypeBase64Binary:
		return string(a.Bytes) == string(b.Bytes)
	case TypeRfc822Name:
		return a.Local == b.Local && a.Domain == b.Domain
	case TypeDNSName:
		return a.Host == b.Host && a.Ports == b.Ports
	case TypeIPAddress:
		return a.IP.Address == b.IP.Address && a.IP.HasMask == b.IP.HasMask && a.IP.Mask == b.IP.Mask && a.IP.Ports == b.IP.Ports
	default:
		return false
	}
}

// Compare is the order, or false when the two are incomparable.
// The result is -1, 0 or 1.
func Compare(a, b Value) (int, bool) {
	if a.Kind != b.Kind {
		return 0, false
	}
	switch a.Kind {
	case TypeString:
		return cmpUTF16(a.Str, b.Str), true
	case TypeInteger:
		if a.Int == nil || b.Int == nil {
			return 0, false
		}
		return a.Int.Cmp(b.Int), true
	case TypeDouble:
		return partialCmp(a.Float, b.Float)
	case TypeDate, TypeTime, TypeDateTime:
		return compareTemporal(a.When, b.When)
	case TypeYearMonthDuration:
		return cmpInt(a.Months, b.Months), true
	case TypeDayTimeDuration:
		return partialCmp(a.Seconds, b.Seconds)
	default:
		return 0, false
	}
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func partialCmp(a, b float64) (int, bool) {
	if math.IsNaN(a) || math.IsNaN(b) {
		return 0, false
	}
	return cmpFloat(a, b), true
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func cmpUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	return cmpInt(int64(len(ua)), int64(len(ub)))
}

// X500Equal compares RDNs in order, values case-insensitively.
func x500Equal(a, b []Rdn) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Attribute != b[i].Attribute || strings.ToLower(a[i].Value) != strings.ToLower(b[i].Value) {
			return false
		}
	}
	return true
}

func divEuclid(a, b int64) int64 {
	q := a / b
	r := a % b
	if r < 0 {
		if b > 0 {
			q--
		} else {
			q++
		}
	}
	return q
}

func remEuclid(a, b int64) int64 {
	r := a % b
	if r < 0 {
		if b > 0 {
			r += b
		} else {
			r -= b
		}
	}
	return r
}

// DaysFromCivil is days since 1970-01-01 in the proleptic Gregorian calendar.
func DaysFromCivil(year, month, day int64) int64 {
	y := year
	if month <= 2 {
		y = year - 1
	}
	era := divEuclid(y, 400)
	yoe := y - era*400
	mp := (month + 9) % 12
	doy := (153*mp+2)/5 + day - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

// CivilFromDays is the inverse of DaysFromCivil.
func CivilFromDays(days int64) (int64, int64, int64) {
	z := days + 719468
	era := divEuclid(z, 146097)
	doe := z - era*146097
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	day := doy - (153*mp+2)/5 + 1
	month := mp + 3
	if mp >= 10 {
		month = mp - 9
	}
	year := yoe + era*400
	if month <= 2 {
		year++
	}
	return year, month, day
}

func instant(t Temporal, assumed int32) float64 {
	seconds := 0.0
	if t.Shape != ShapeTime {
		seconds += float64(DaysFromCivil(t.Year, int64(t.Month), int64(t.Day)) * 86400)
	}
	seconds += float64(t.Hour)*3600 + float64(t.Minute)*60 + t.Second
	tz := assumed
	if t.HasTz {
		tz = t.Tz
	}
	return seconds - float64(tz)*60
}

func compareTemporal(a, b Temporal) (int, bool) {
	if a.HasTz == b.HasTz {
		return partialCmp(instant(a, 0), instant(b, 0))
	}
	east, ok1 := partialCmp(instant(a, 14*60), instant(b, 14*60))
	west, ok2 := partialCmp(instant(a, -14*60), instant(b, -14*60))
	if !ok1 || !ok2 || east != west {
		return 0, false
	}
	return east, true
}

func daysInMonth(year, month int64) int64 {
	lengths := [12]int64{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	leap := (year%4 == 0 && year%100 != 0) || year%400 == 0
	if month == 2 && leap {
		return 29
	}
	if month < 1 {
		month = 1
	}
	if month > 12 {
		month = 12
	}
	return lengths[month-1]
}

// AddMonths adds months on the local components and clamps the day.
func AddMonths(t Temporal, months int64) (Temporal, bool) {
	total := t.Year*12 + int64(t.Month) - 1 + months
	if (months > 0 && total < t.Year*12) || (months < 0 && t.Year > 0 && total > t.Year*12) {
		// overflow of the addition is rare inside maxYear; checked below
	}
	year := divEuclid(total, 12)
	if year > maxYear || year < -maxYear {
		return Temporal{}, false
	}
	month := remEuclid(total, 12) + 1
	day := int64(t.Day)
	dim := daysInMonth(year, month)
	if day > dim {
		day = dim
	}
	out := t
	out.Year, out.Month, out.Day = year, int(month), int(day)
	return out, true
}

// AddSeconds adds seconds on the local components.
func AddSeconds(t Temporal, seconds float64) (Temporal, bool) {
	date := 0.0
	if t.Shape != ShapeTime {
		date = float64(DaysFromCivil(t.Year, int64(t.Month), int64(t.Day)) * 86400)
	}
	total := date + float64(t.Hour)*3600 + float64(t.Minute)*60 + t.Second + seconds
	if math.IsNaN(total) || math.IsInf(total, 0) || math.Abs(total) > float64(maxYear)*366*86400 {
		return Temporal{}, false
	}
	days := math.Floor(total / 86400)
	rest := total - days*86400
	hour := math.Floor(rest / 3600)
	rest -= hour * 3600
	minute := math.Floor(rest / 60)
	second := rest - minute*60
	year, month, day := CivilFromDays(int64(days))
	return Temporal{
		Shape: t.Shape, Year: year, Month: int(month), Day: int(day),
		Hour: int(hour), Minute: int(minute), Second: second, HasTz: t.HasTz, Tz: t.Tz,
	}, true
}

// NowTemporal is now as one of the three current-* values, in UTC, whole seconds.
func NowTemporal(seconds int64, shape Shape) Temporal {
	days := divEuclid(seconds, 86400)
	ofDay := remEuclid(seconds, 86400)
	year, month, day := CivilFromDays(days)
	t := Temporal{
		Shape: shape, Year: year, Month: int(month), Day: int(day),
		Hour: int(ofDay / 3600), Minute: int(ofDay % 3600 / 60), Second: float64(ofDay % 60),
		HasTz: true, Tz: 0,
	}
	switch shape {
	case ShapeDate:
		t.Hour, t.Minute, t.Second = 0, 0, 0
	case ShapeTime:
		t.Year, t.Month, t.Day = 1970, 1, 1
	}
	return t
}

// CheckedAdd adds two integers or reports overflow past 128 bits.
func CheckedAdd(a, b *big.Int) (*big.Int, bool) {
	s := new(big.Int).Add(a, b)
	if !FitsI128(s) {
		return nil, false
	}
	return s, true
}

// CheckedSub subtracts or reports overflow.
func CheckedSub(a, b *big.Int) (*big.Int, bool) {
	s := new(big.Int).Sub(a, b)
	if !FitsI128(s) {
		return nil, false
	}
	return s, true
}

// CheckedMul multiplies or reports overflow.
func CheckedMul(a, b *big.Int) (*big.Int, bool) {
	s := new(big.Int).Mul(a, b)
	if !FitsI128(s) {
		return nil, false
	}
	return s, true
}

// CheckedAbs is the absolute value, overflowing at -2^127.
func CheckedAbs(a *big.Int) (*big.Int, bool) {
	s := new(big.Int).Abs(a)
	if !FitsI128(s) {
		return nil, false
	}
	return s, true
}

// CheckedQuo is division toward zero, overflowing at Min/-1.
func CheckedQuo(a, b *big.Int) (*big.Int, bool) {
	s := new(big.Int).Quo(a, b)
	if !FitsI128(s) {
		return nil, false
	}
	return s, true
}

// CheckedRem is the remainder of division toward zero.
func CheckedRem(a, b *big.Int) (*big.Int, bool) {
	s := new(big.Int).Rem(a, b)
	if !FitsI128(s) {
		return nil, false
	}
	return s, true
}

// FloatToInt truncates a finite double toward zero into an integer.
func FloatToInt(t float64) *big.Int {
	f := new(big.Float).SetPrec(256).SetMode(big.ToZero).SetFloat64(t)
	i, _ := f.Int(nil)
	return i
}

// IntToFloat converts an integer to float64.
func IntToFloat(i *big.Int) float64 {
	f := new(big.Float).SetInt(i)
	v, _ := f.Float64()
	return v
}

// UTF16Len is the number of UTF-16 code units.
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xFFFF {
			n++
		}
		if r == utf8.RuneError {
			// still one unit for an unpaired byte decoded as RuneError only
			// when the string is valid UTF-8; invalid sequences are one rune
		}
	}
	return n
}
