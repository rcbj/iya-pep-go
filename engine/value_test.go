// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import "testing"

func roundTrip(ty Type, text string) (string, bool) {
	value, ok := Parse(ty, text)
	if !ok {
		return "", false
	}
	return Write(ty, value)
}

func TestCanonicalForms(t *testing.T) {
	checks := []struct {
		ty   Type
		in   string
		want string
	}{
		{TypeDouble, "1", "1.0"},
		{TypeDouble, "-INF", "-INF"},
		{TypeDouble, "1.5e-7", "1.5e-7"},
		{TypeDayTimeDuration, "P1DT2H", "P1DT2H0M0S"},
		{TypeYearMonthDuration, "-P14M", "-P1Y2M"},
		{TypeDateTime, "2002-03-22T08:23:47-05:00", "2002-03-22T08:23:47-05:00"},
		{TypeTime, "08:23:47.5Z", "08:23:47.5Z"},
		{TypeHexBinary, "0fb7", "0FB7"},
		{TypeBase64Binary, "Zm9v\nYmE=", "Zm9vYmE="},
		{TypeX500Name, "cn=Bob, o=Acme", "CN=Bob,O=Acme"},
		{TypeRfc822Name, "Bob@EXAMPLE.com", "Bob@example.com"},
	}
	for _, check := range checks {
		got, ok := roundTrip(check.ty, check.in)
		if !ok || got != check.want {
			t.Fatalf("%s %q -> %q ok=%v, want %q", check.ty.Name(), check.in, got, ok, check.want)
		}
	}
}

func TestRejectsBadLexicalForms(t *testing.T) {
	bad := []struct {
		ty   Type
		text string
	}{
		{TypeInteger, "1.0"},
		{TypeDouble, "1e"},
		{TypeDate, "2002-13-01"},
		{TypeDayTimeDuration, "P1DT"},
		{TypeDayTimeDuration, "PT"},
		{TypeYearMonthDuration, "P"},
		{TypeBoolean, "yes"},
		{TypeBase64Binary, "abc"},
		{TypeHexBinary, "abc"},
		{TypeRfc822Name, "@x"},
	}
	for _, item := range bad {
		if _, ok := Parse(item.ty, item.text); ok {
			t.Fatalf("%s %q parsed", item.ty.Name(), item.text)
		}
	}
}

func TestEqualityRules(t *testing.T) {
	nan, ok := Parse(TypeDouble, "NaN")
	if !ok || !Equal(nan, nan) {
		t.Fatal("NaN equals NaN")
	}
	bare, ok := Parse(TypeDateTime, "2002-03-22T08:23:47")
	if !ok {
		t.Fatal("bare datetime")
	}
	zoned, ok := Parse(TypeDateTime, "2002-03-22T08:23:47Z")
	if !ok {
		t.Fatal("zoned datetime")
	}
	if _, comparable := Compare(bare, zoned); comparable {
		t.Fatal("a datetime without a zone is not ordered against Z")
	}
	if Equal(bare, zoned) {
		t.Fatal("a datetime without a zone is not equal to Z")
	}
	left, ok := Parse(TypeX500Name, "CN=Bob,O=Acme")
	if !ok {
		t.Fatal("x500")
	}
	right, ok := Parse(TypeX500Name, "cn=bob, o=ACME")
	if !ok || !Equal(left, right) {
		t.Fatal("x500 names compare case-insensitively")
	}
}

func TestCalendarRoundTripAndMonthClamp(t *testing.T) {
	for _, days := range []int64{-800000, -1, 0, 1, 19000, 2000000} {
		year, month, day := CivilFromDays(days)
		if DaysFromCivil(year, int64(month), int64(day)) != days {
			t.Fatalf("days %d -> %d-%d-%d", days, year, month, day)
		}
	}
	jan, ok := Parse(TypeDate, "2024-01-31")
	if !ok {
		t.Fatal("2024-01-31")
	}
	feb, ok := AddMonths(jan.When, 1)
	if !ok || feb.Year != 2024 || feb.Month != 2 || feb.Day != 29 {
		t.Fatalf("month clamp %+v ok=%v", feb, ok)
	}
}

func TestJSNumbers(t *testing.T) {
	if JSNumber(1.0) != "1" || JSNumber(1e21) != "1e+21" || JSNumber(1e20) != "100000000000000000000" {
		t.Fatalf("%s %s %s", JSNumber(1.0), JSNumber(1e21), JSNumber(1e20))
	}
	if JSNumber(0.000001) != "0.000001" || JSNumber(-0.25) != "-0.25" {
		t.Fatalf("%s %s", JSNumber(0.000001), JSNumber(-0.25))
	}
}
