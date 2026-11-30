// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"math/big"
	"testing"
)

func TestIdentifiersResolveWithTheirVersions(t *testing.T) {
	equal, ok := Lookup("urn:oasis:names:tc:xacml:1.0:function:string-equal")
	if !ok || equal.Kind != FnEqual || equal.Type != TypeString {
		t.Fatalf("string-equal %+v %v", equal, ok)
	}
	day, ok := Lookup("urn:oasis:names:tc:xacml:3.0:function:dayTimeDuration-equal")
	if !ok || day.Kind != FnEqual {
		t.Fatal("dayTimeDuration-equal 3.0")
	}
	if _, ok := Lookup("urn:oasis:names:tc:xacml:1.0:function:dayTimeDuration-equal"); ok {
		t.Fatal("dayTimeDuration-equal 1.0")
	}
	if _, ok := Lookup("urn:oasis:names:tc:xacml:1.0:function:boolean-greater-than"); ok {
		t.Fatal("boolean-greater-than")
	}
	from, ok := Lookup("urn:oasis:names:tc:xacml:3.0:function:string-from-dateTime")
	if !ok || from.Kind != FnStringFrom || from.Type != TypeDateTime {
		t.Fatal("string-from-dateTime")
	}
	back, ok := Lookup("urn:oasis:names:tc:xacml:3.0:function:dateTime-from-string")
	if !ok || back.Kind != FnFromString || back.Type != TypeDateTime {
		t.Fatal("dateTime-from-string")
	}
	ip, ok := Lookup("urn:oasis:names:tc:xacml:2.0:function:ipAddress-regexp-match")
	if !ok || ip.Kind != FnRegexpMatch {
		t.Fatal("ipAddress-regexp-match")
	}
	if _, ok := Lookup("urn:oasis:names:tc:xacml:1.0:function:no-such-thing"); ok {
		t.Fatal("no-such-thing")
	}
}

func TestPrimitivesInsistOnOneValue(t *testing.T) {
	one := oneBag(TypeInteger, Value{Kind: TypeInteger, Int: big.NewInt(1)})
	two := bagFrom(TypeInteger, []Value{
		{Kind: TypeInteger, Int: big.NewInt(1)},
		{Kind: TypeInteger, Int: big.NewInt(2)},
	})
	if _, err := Call(Func{Kind: FnEqual, Type: TypeInteger}, []Bag{one, two}); err == nil {
		t.Fatal("equal of one value and a bag of two")
	}
	zero := oneBag(TypeInteger, Value{Kind: TypeInteger, Int: big.NewInt(0)})
	if _, err := Call(Func{Kind: FnIntegerDivide}, []Bag{one, zero}); err == nil {
		t.Fatal("integer divide by zero")
	}
	max := oneBag(TypeInteger, Value{Kind: TypeInteger, Int: new(big.Int).Set(i128Max)})
	if _, err := Call(Func{Kind: FnIntegerArith, Arith: ArithAdd}, []Bag{max, one}); err == nil {
		t.Fatal("i128 max + 1")
	}
}
