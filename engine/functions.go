// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"math"
	"math/big"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Status is why an Indeterminate is one.
type Status int

const (
	StatusMissing Status = iota
	StatusSyntax
	StatusProcessing
)

// URI is the XACML status code.
func (s Status) URI() string {
	switch s {
	case StatusMissing:
		return "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
	case StatusSyntax:
		return "urn:oasis:names:tc:xacml:1.0:status:syntax-error"
	default:
		return "urn:oasis:names:tc:xacml:1.0:status:processing-error"
	}
}

// Indet is an evaluation failure. The message is for a debugger.
type Indet struct {
	Status  Status
	Message string
}

func (e *Indet) Error() string { return e.Message }

func processing(message string) *Indet { return &Indet{StatusProcessing, message} }
func syntax(message string) *Indet     { return &Indet{StatusSyntax, message} }
func missing(message string) *Indet    { return &Indet{StatusMissing, message} }

// Bag is a typed bag of values.
type Bag struct {
	Ty     Type
	Values []Value
}

func emptyBag(ty Type) Bag { return Bag{Ty: ty} }

func oneBag(ty Type, v Value) Bag { return Bag{Ty: ty, Values: []Value{v}} }

func boolBag(b bool) Bag { return oneBag(TypeBoolean, Value{Kind: TypeBoolean, Bool: b}) }

func bagFrom(ty Type, values []Value) Bag {
	if len(values) == 0 {
		return emptyBag(ty)
	}
	return Bag{Ty: ty, Values: values}
}

func (b Bag) single() (Value, *Indet) {
	if len(b.Values) != 1 {
		return Value{}, processing("a single-value argument was given a bag of zero or several")
	}
	return b.Values[0], nil
}

func (b Bag) asBoolean() (bool, *Indet) {
	if b.Ty == TypeBoolean && len(b.Values) == 1 && b.Values[0].Kind == TypeBoolean {
		return b.Values[0].Bool, nil
	}
	return false, processing("expected exactly one boolean")
}

func (b Bag) clone() Bag {
	out := Bag{Ty: b.Ty, Values: make([]Value, len(b.Values))}
	for i, v := range b.Values {
		out.Values[i] = v.Clone()
	}
	return out
}

// PatternKind is a regexp-match pattern compiled at compile time when it is a literal.
type PatternKind int

const (
	PatternDynamic PatternKind = iota
	PatternReady
	PatternInvalid
)

// Pattern is a compiled or deferred regular expression.
type Pattern struct {
	Kind PatternKind
	Re   *regexp.Regexp
}

// Cmp is a comparison.
type Cmp int

const (
	CmpGt Cmp = iota
	CmpGe
	CmpLt
	CmpLe
)

// Arith is integer or double arithmetic.
type Arith int

const (
	ArithAdd Arith = iota
	ArithSub
	ArithMul
)

// TextTest is a string predicate.
type TextTest int

const (
	TextContains TextTest = iota
	TextStarts
	TextEnds
)

// HigherOrder is one of the six higher-order functions.
type HigherOrder int

const (
	HOAnyOf HigherOrder = iota
	HOAllOf
	HOAnyOfAny
	HOAllOfAll
	HOAllOfAny
	HOAnyOfAll
)

// FuncKind identifies a resolved function.
type FuncKind int

const (
	FnEqual FuncKind = iota
	FnCompare
	FnMakeBag
	FnBagSize
	FnOneAndOnly
	FnIsIn
	FnIntersection
	FnUnion
	FnAtLeast
	FnSubset
	FnSetEquals
	FnAnd
	FnOr
	FnNot
	FnNOf
	FnIntegerArith
	FnIntegerAbs
	FnIntegerDivide
	FnIntegerMod
	FnDoubleArith
	FnDoubleAbs
	FnDoubleDivide
	FnRound
	FnFloor
	FnDoubleToInteger
	FnIntegerToDouble
	FnText
	FnSubstring
	FnNormalizeSpace
	FnNormalizeLower
	FnConcatenate
	FnStringFrom
	FnFromString
	FnTemporalArith
	FnRegexpMatch
	FnRfc822Match
	FnX500Match
	FnHigher
	FnMap
	FnXPath
)

// Func is a standard function, resolved once at compile time.
type Func struct {
	Kind    FuncKind
	Type    Type
	Cmp     Cmp
	Arith   Arith
	Text    TextTest
	Sign    int8
	Higher  HigherOrder
	Pattern Pattern
}

const funcPrefix = "urn:oasis:names:tc:xacml:"

// Lookup is the function an identifier names.
func Lookup(uri string) (Func, bool) {
	rest, ok := strings.CutPrefix(uri, funcPrefix)
	if !ok {
		return Func{}, false
	}
	version, name, ok := strings.Cut(rest, ":function:")
	if !ok {
		return Func{}, false
	}
	fn, wanted, ok := byName(name)
	if !ok || version != wanted {
		return Func{}, false
	}
	return fn, true
}

func byName(name string) (Func, string, bool) {
	fixed := map[string]struct {
		f Func
		v string
	}{
		"and":                            {Func{Kind: FnAnd}, "1.0"},
		"or":                             {Func{Kind: FnOr}, "1.0"},
		"not":                            {Func{Kind: FnNot}, "1.0"},
		"n-of":                           {Func{Kind: FnNOf}, "1.0"},
		"integer-add":                    {Func{Kind: FnIntegerArith, Arith: ArithAdd}, "1.0"},
		"integer-subtract":               {Func{Kind: FnIntegerArith, Arith: ArithSub}, "1.0"},
		"integer-multiply":               {Func{Kind: FnIntegerArith, Arith: ArithMul}, "1.0"},
		"integer-abs":                    {Func{Kind: FnIntegerAbs}, "1.0"},
		"integer-divide":                 {Func{Kind: FnIntegerDivide}, "1.0"},
		"integer-mod":                    {Func{Kind: FnIntegerMod}, "1.0"},
		"double-add":                     {Func{Kind: FnDoubleArith, Arith: ArithAdd}, "1.0"},
		"double-subtract":                {Func{Kind: FnDoubleArith, Arith: ArithSub}, "1.0"},
		"double-multiply":                {Func{Kind: FnDoubleArith, Arith: ArithMul}, "1.0"},
		"double-abs":                     {Func{Kind: FnDoubleAbs}, "1.0"},
		"double-divide":                  {Func{Kind: FnDoubleDivide}, "1.0"},
		"round":                          {Func{Kind: FnRound}, "1.0"},
		"floor":                          {Func{Kind: FnFloor}, "1.0"},
		"double-to-integer":              {Func{Kind: FnDoubleToInteger}, "1.0"},
		"integer-to-double":              {Func{Kind: FnIntegerToDouble}, "1.0"},
		"string-contains":                {Func{Kind: FnText, Text: TextContains}, "3.0"},
		"string-starts-with":             {Func{Kind: FnText, Text: TextStarts}, "3.0"},
		"string-ends-with":               {Func{Kind: FnText, Text: TextEnds}, "3.0"},
		"anyURI-contains":                {Func{Kind: FnText, Text: TextContains}, "3.0"},
		"anyURI-starts-with":             {Func{Kind: FnText, Text: TextStarts}, "3.0"},
		"anyURI-ends-with":               {Func{Kind: FnText, Text: TextEnds}, "3.0"},
		"string-substring":               {Func{Kind: FnSubstring}, "3.0"},
		"anyURI-substring":               {Func{Kind: FnSubstring}, "3.0"},
		"string-normalize-space":         {Func{Kind: FnNormalizeSpace}, "1.0"},
		"string-normalize-to-lower-case": {Func{Kind: FnNormalizeLower}, "1.0"},
		"string-concatenate":             {Func{Kind: FnConcatenate}, "3.0"},
		"rfc822Name-match":               {Func{Kind: FnRfc822Match}, "1.0"},
		"x500Name-match":                 {Func{Kind: FnX500Match}, "1.0"},
		"any-of":                         {Func{Kind: FnHigher, Higher: HOAnyOf}, "3.0"},
		"all-of":                         {Func{Kind: FnHigher, Higher: HOAllOf}, "3.0"},
		"any-of-any":                     {Func{Kind: FnHigher, Higher: HOAnyOfAny}, "3.0"},
		"all-of-all":                     {Func{Kind: FnHigher, Higher: HOAllOfAll}, "1.0"},
		"all-of-any":                     {Func{Kind: FnHigher, Higher: HOAllOfAny}, "1.0"},
		"any-of-all":                     {Func{Kind: FnHigher, Higher: HOAnyOfAll}, "1.0"},
		"map":                            {Func{Kind: FnMap}, "3.0"},
		"xpath-node-count":               {Func{Kind: FnXPath}, "3.0"},
	}
	if row, ok := fixed[name]; ok {
		return row.f, row.v, true
	}
	switch name {
	case "dateTime-add-dayTimeDuration", "dateTime-add-yearMonthDuration":
		return Func{Kind: FnTemporalArith, Type: TypeDateTime, Sign: 1}, "3.0", true
	case "dateTime-subtract-dayTimeDuration", "dateTime-subtract-yearMonthDuration":
		return Func{Kind: FnTemporalArith, Type: TypeDateTime, Sign: -1}, "3.0", true
	case "date-add-yearMonthDuration":
		return Func{Kind: FnTemporalArith, Type: TypeDate, Sign: 1}, "3.0", true
	case "date-subtract-yearMonthDuration":
		return Func{Kind: FnTemporalArith, Type: TypeDate, Sign: -1}, "3.0", true
	}
	if rest, ok := strings.CutPrefix(name, "string-from-"); ok {
		if ty, ok := familyType(rest); ok {
			return Func{Kind: FnStringFrom, Type: ty}, "3.0", true
		}
	}
	for _, ty := range Family {
		suffix, ok := strings.CutPrefix(name, ty.Name()+"-")
		if !ok {
			continue
		}
		version := "1.0"
		if ty == TypeDayTimeDuration || ty == TypeYearMonthDuration {
			version = "3.0"
		}
		switch suffix {
		case "from-string":
			return Func{Kind: FnFromString, Type: ty}, "3.0", true
		case "regexp-match":
			switch ty {
			case TypeString:
				return Func{Kind: FnRegexpMatch, Type: ty, Pattern: Pattern{Kind: PatternDynamic}}, "1.0", true
			case TypeAnyURI, TypeRfc822Name, TypeX500Name, TypeDNSName, TypeIPAddress:
				return Func{Kind: FnRegexpMatch, Type: ty, Pattern: Pattern{Kind: PatternDynamic}}, "2.0", true
			default:
				return Func{}, "", false
			}
		case "equal":
			return Func{Kind: FnEqual, Type: ty}, version, true
		case "greater-than":
			if ty.Ordered() {
				return Func{Kind: FnCompare, Cmp: CmpGt, Type: ty}, version, true
			}
		case "greater-than-or-equal":
			if ty.Ordered() {
				return Func{Kind: FnCompare, Cmp: CmpGe, Type: ty}, version, true
			}
		case "less-than":
			if ty.Ordered() {
				return Func{Kind: FnCompare, Cmp: CmpLt, Type: ty}, version, true
			}
		case "less-than-or-equal":
			if ty.Ordered() {
				return Func{Kind: FnCompare, Cmp: CmpLe, Type: ty}, version, true
			}
		case "bag":
			return Func{Kind: FnMakeBag, Type: ty}, version, true
		case "bag-size":
			return Func{Kind: FnBagSize}, version, true
		case "one-and-only":
			return Func{Kind: FnOneAndOnly, Type: ty}, version, true
		case "is-in":
			return Func{Kind: FnIsIn}, version, true
		case "intersection":
			return Func{Kind: FnIntersection, Type: ty}, version, true
		case "union":
			return Func{Kind: FnUnion, Type: ty}, version, true
		case "at-least-one-member-of":
			return Func{Kind: FnAtLeast}, version, true
		case "subset":
			return Func{Kind: FnSubset}, version, true
		case "set-equals":
			return Func{Kind: FnSetEquals}, version, true
		default:
			continue
		}
	}
	return Func{}, "", false
}

func familyType(name string) (Type, bool) {
	for _, ty := range Family {
		if ty.Name() == name {
			return ty, true
		}
	}
	return TypeOther, false
}

// Lazy reports whether the function takes its arguments unevaluated.
func (f Func) Lazy() bool {
	switch f.Kind {
	case FnAnd, FnOr, FnNOf, FnHigher, FnMap:
		return true
	default:
		return false
	}
}

// Returns is the type of the bag the function returns. Map has none of its own.
func (f Func) Returns() (Type, bool) {
	switch f.Kind {
	case FnEqual, FnCompare, FnIsIn, FnAtLeast, FnSubset, FnSetEquals, FnAnd, FnOr, FnNot, FnNOf,
		FnText, FnRegexpMatch, FnRfc822Match, FnX500Match, FnHigher:
		return TypeBoolean, true
	case FnMakeBag, FnOneAndOnly, FnIntersection, FnUnion, FnFromString:
		return f.Type, true
	case FnBagSize, FnIntegerArith, FnIntegerAbs, FnIntegerDivide, FnIntegerMod, FnDoubleToInteger, FnXPath:
		return TypeInteger, true
	case FnDoubleArith, FnDoubleAbs, FnDoubleDivide, FnRound, FnFloor, FnIntegerToDouble:
		return TypeDouble, true
	case FnSubstring, FnNormalizeSpace, FnNormalizeLower, FnConcatenate, FnStringFrom:
		return TypeString, true
	case FnTemporalArith:
		return f.Type, true
	default:
		return TypeOther, false
	}
}

func arity(args []Bag, n int) *Indet {
	if len(args) != n {
		return processing("a function was given the wrong number of arguments")
	}
	return nil
}

func integerOf(v Value) (*big.Int, *Indet) {
	if v.Kind != TypeInteger || v.Int == nil {
		return nil, processing("expected an integer")
	}
	return v.Int, nil
}

func doubleOf(v Value) (float64, *Indet) {
	if v.Kind != TypeDouble {
		return 0, processing("expected a double")
	}
	return v.Float, nil
}

func textOf(v Value) (string, *Indet) {
	s, ok := v.Text()
	if !ok {
		return "", processing("expected a string")
	}
	return s, nil
}

func containsVal(values []Value, candidate Value) bool {
	for _, v := range values {
		if Equal(v, candidate) {
			return true
		}
	}
	return false
}

func subsetVals(left, right []Value) bool {
	for _, v := range left {
		if !containsVal(right, v) {
			return false
		}
	}
	return true
}

func stringBag(s string) Bag {
	return oneBag(TypeString, Value{Kind: TypeString, Str: s})
}

// Call applies a strict function to evaluated argument bags.
func Call(fn Func, args []Bag) (Bag, *Indet) {
	switch fn.Kind {
	case FnEqual:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		b, err := args[1].single()
		if err != nil {
			return Bag{}, err
		}
		return boolBag(Equal(a, b)), nil
	case FnCompare:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		b, err := args[1].single()
		if err != nil {
			return Bag{}, err
		}
		order, ok := Compare(a, b)
		if !ok {
			return Bag{}, processing("the two values are not comparable")
		}
		var hold bool
		switch fn.Cmp {
		case CmpGt:
			hold = order > 0
		case CmpGe:
			hold = order >= 0
		case CmpLt:
			hold = order < 0
		default:
			hold = order <= 0
		}
		return boolBag(hold), nil
	case FnMakeBag:
		values := make([]Value, 0, len(args))
		for _, a := range args {
			v, err := a.single()
			if err != nil {
				return Bag{}, err
			}
			values = append(values, v.Clone())
		}
		return bagFrom(fn.Type, values), nil
	case FnBagSize:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		return oneBag(TypeInteger, Value{Kind: TypeInteger, Int: big.NewInt(int64(len(args[0].Values)))}), nil
	case FnOneAndOnly:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		if len(args[0].Values) == 0 {
			return Bag{}, missing("one-and-only was given an empty bag")
		}
		v, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		return oneBag(fn.Type, v.Clone()), nil
	case FnIsIn:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		c, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		return boolBag(containsVal(args[1].Values, c)), nil
	case FnIntersection:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		var out []Value
		for _, v := range args[0].Values {
			if containsVal(args[1].Values, v) && !containsVal(out, v) {
				out = append(out, v.Clone())
			}
		}
		return bagFrom(fn.Type, out), nil
	case FnUnion:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		var out []Value
		for _, a := range args {
			for _, v := range a.Values {
				if !containsVal(out, v) {
					out = append(out, v.Clone())
				}
			}
		}
		return bagFrom(fn.Type, out), nil
	case FnAtLeast:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		any := false
		for _, v := range args[0].Values {
			if containsVal(args[1].Values, v) {
				any = true
				break
			}
		}
		return boolBag(any), nil
	case FnSubset:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		return boolBag(subsetVals(args[0].Values, args[1].Values)), nil
	case FnSetEquals:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, b := args[0].Values, args[1].Values
		return boolBag(subsetVals(a, b) && subsetVals(b, a)), nil
	case FnNot:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		v, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		if v.Kind != TypeBoolean {
			return Bag{}, processing("not expects a boolean")
		}
		return boolBag(!v.Bool), nil
	case FnIntegerArith:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, err := singleInt(args[0])
		if err != nil {
			return Bag{}, err
		}
		b, err := singleInt(args[1])
		if err != nil {
			return Bag{}, err
		}
		var result *big.Int
		var ok bool
		switch fn.Arith {
		case ArithAdd:
			result, ok = CheckedAdd(a, b)
		case ArithSub:
			result, ok = CheckedSub(a, b)
		default:
			result, ok = CheckedMul(a, b)
		}
		if !ok {
			return Bag{}, processing("integer arithmetic overflowed 128 bits")
		}
		return oneBag(TypeInteger, Value{Kind: TypeInteger, Int: result}), nil
	case FnIntegerAbs:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		a, err := singleInt(args[0])
		if err != nil {
			return Bag{}, err
		}
		result, ok := CheckedAbs(a)
		if !ok {
			return Bag{}, processing("integer arithmetic overflowed 128 bits")
		}
		return oneBag(TypeInteger, Value{Kind: TypeInteger, Int: result}), nil
	case FnIntegerDivide, FnIntegerMod:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, err := singleInt(args[0])
		if err != nil {
			return Bag{}, err
		}
		b, err := singleInt(args[1])
		if err != nil {
			return Bag{}, err
		}
		if b.Sign() == 0 {
			return Bag{}, processing("division by zero")
		}
		var result *big.Int
		var ok bool
		if fn.Kind == FnIntegerDivide {
			result, ok = CheckedQuo(a, b)
		} else {
			result, ok = CheckedRem(a, b)
		}
		if !ok {
			return Bag{}, processing("integer arithmetic overflowed 128 bits")
		}
		return oneBag(TypeInteger, Value{Kind: TypeInteger, Int: result}), nil
	case FnDoubleArith:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, err := singleDouble(args[0])
		if err != nil {
			return Bag{}, err
		}
		b, err := singleDouble(args[1])
		if err != nil {
			return Bag{}, err
		}
		var result float64
		switch fn.Arith {
		case ArithAdd:
			result = a + b
		case ArithSub:
			result = a - b
		default:
			result = a * b
		}
		return oneBag(TypeDouble, Value{Kind: TypeDouble, Float: result}), nil
	case FnDoubleAbs, FnRound, FnFloor:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		a, err := singleDouble(args[0])
		if err != nil {
			return Bag{}, err
		}
		var result float64
		switch fn.Kind {
		case FnDoubleAbs:
			result = math.Abs(a)
		case FnFloor:
			result = math.Floor(a)
		default:
			if math.IsNaN(a) || math.IsInf(a, 0) {
				result = a
			} else {
				floor := math.Floor(a)
				diff := a - floor
				if diff > 0.5 || (diff == 0.5 && math.Mod(floor, 2) != 0) {
					result = floor + 1
				} else {
					result = floor
				}
			}
		}
		return oneBag(TypeDouble, Value{Kind: TypeDouble, Float: result}), nil
	case FnDoubleDivide:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		a, err := singleDouble(args[0])
		if err != nil {
			return Bag{}, err
		}
		b, err := singleDouble(args[1])
		if err != nil {
			return Bag{}, err
		}
		if b == 0 {
			return Bag{}, processing("division by zero")
		}
		return oneBag(TypeDouble, Value{Kind: TypeDouble, Float: a / b}), nil
	case FnDoubleToInteger:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		a, err := singleDouble(args[0])
		if err != nil {
			return Bag{}, err
		}
		t := math.Trunc(a)
		if math.IsNaN(t) || math.IsInf(t, 0) || math.Abs(t) >= 1.7e38 {
			return Bag{}, processing("double-to-integer cannot convert this value")
		}
		n := FloatToInt(t)
		if !FitsI128(n) {
			return Bag{}, processing("double-to-integer cannot convert this value")
		}
		return oneBag(TypeInteger, Value{Kind: TypeInteger, Int: n}), nil
	case FnIntegerToDouble:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		a, err := singleInt(args[0])
		if err != nil {
			return Bag{}, err
		}
		return oneBag(TypeDouble, Value{Kind: TypeDouble, Float: IntToFloat(a)}), nil
	case FnText:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		needle, err := singleText(args[0])
		if err != nil {
			return Bag{}, err
		}
		hay, err := singleText(args[1])
		if err != nil {
			return Bag{}, err
		}
		var hold bool
		switch fn.Text {
		case TextContains:
			hold = strings.Contains(hay, needle)
		case TextStarts:
			hold = strings.HasPrefix(hay, needle)
		default:
			hold = strings.HasSuffix(hay, needle)
		}
		return boolBag(hold), nil
	case FnSubstring:
		if err := arity(args, 3); err != nil {
			return Bag{}, err
		}
		subject, err := singleText(args[0])
		if err != nil {
			return Bag{}, err
		}
		from, err := singleInt(args[1])
		if err != nil {
			return Bag{}, err
		}
		to, err := singleInt(args[2])
		if err != nil {
			return Bag{}, err
		}
		if !from.IsInt64() || !to.IsInt64() {
			return Bag{}, processing("substring indices out of range")
		}
		s, err := substring(subject, from.Int64(), to.Int64())
		if err != nil {
			return Bag{}, err
		}
		return stringBag(s), nil
	case FnNormalizeSpace, FnNormalizeLower:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		s, err := singleText(args[0])
		if err != nil {
			return Bag{}, err
		}
		if fn.Kind == FnNormalizeSpace {
			return stringBag(strings.TrimSpace(s)), nil
		}
		return stringBag(strings.ToLower(s)), nil
	case FnConcatenate:
		var out strings.Builder
		for _, arg := range args {
			s, err := singleText(arg)
			if err != nil {
				return Bag{}, err
			}
			out.WriteString(s)
		}
		return stringBag(out.String()), nil
	case FnStringFrom:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		v, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		written, ok := Write(fn.Type, v)
		if !ok {
			return Bag{}, processing("the value is not of the type")
		}
		return stringBag(written), nil
	case FnFromString:
		if err := arity(args, 1); err != nil {
			return Bag{}, err
		}
		s, err := singleText(args[0])
		if err != nil {
			return Bag{}, err
		}
		parsed, ok := Parse(fn.Type, s)
		if !ok {
			return Bag{}, syntax("not a valid lexical form")
		}
		return oneBag(fn.Type, parsed), nil
	case FnTemporalArith:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		left, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		if left.Kind != TypeDate && left.Kind != TypeDateTime && left.Kind != TypeTime {
			return Bag{}, processing("expected a date or dateTime")
		}
		right, err := args[1].single()
		if err != nil {
			return Bag{}, err
		}
		var result Temporal
		var ok bool
		switch right.Kind {
		case TypeYearMonthDuration:
			m := right.Months * int64(fn.Sign)
			result, ok = AddMonths(left.When, m)
		case TypeDayTimeDuration:
			result, ok = AddSeconds(left.When, float64(fn.Sign)*right.Seconds)
		default:
			return Bag{}, processing("expected a duration")
		}
		if !ok {
			return Bag{}, processing("the date is out of range")
		}
		kind := TypeDate
		if fn.Type == TypeDateTime {
			kind = TypeDateTime
		}
		return oneBag(fn.Type, Value{Kind: kind, When: result}), nil
	case FnRegexpMatch:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		source, err := singleText(args[0])
		if err != nil {
			return Bag{}, err
		}
		subjectV, err := args[1].single()
		if err != nil {
			return Bag{}, err
		}
		subject, ok := Write(fn.Type, subjectV)
		if !ok {
			return Bag{}, processing("the value is not of the type")
		}
		var matched bool
		switch fn.Pattern.Kind {
		case PatternReady:
			matched = fn.Pattern.Re.MatchString(subject)
		case PatternInvalid:
			return Bag{}, processing("the regular expression is refused or invalid")
		default:
			re := CompileXSD(source)
			if re == nil {
				return Bag{}, processing("the regular expression is refused or invalid")
			}
			matched = re.MatchString(subject)
		}
		return boolBag(matched), nil
	case FnRfc822Match:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		pattern, err := singleText(args[0])
		if err != nil {
			return Bag{}, err
		}
		name, err := args[1].single()
		if err != nil {
			return Bag{}, err
		}
		if name.Kind != TypeRfc822Name {
			return Bag{}, processing("expected an rfc822Name")
		}
		var matched bool
		if at := strings.LastIndex(pattern, "@"); at >= 0 {
			matched = pattern[:at] == name.Local && strings.ToLower(pattern[at+1:]) == name.Domain
		} else if strings.HasPrefix(pattern, ".") {
			matched = strings.HasSuffix(name.Domain, strings.ToLower(pattern))
		} else {
			matched = name.Domain == strings.ToLower(pattern)
		}
		return boolBag(matched), nil
	case FnX500Match:
		if err := arity(args, 2); err != nil {
			return Bag{}, err
		}
		pattern, err := args[0].single()
		if err != nil {
			return Bag{}, err
		}
		subject, err := args[1].single()
		if err != nil {
			return Bag{}, err
		}
		if pattern.Kind != TypeX500Name || subject.Kind != TypeX500Name {
			return Bag{}, processing("expected two x500Names")
		}
		matched := len(pattern.Rdns) <= len(subject.Rdns) && x500Equal(pattern.Rdns, subject.Rdns[len(subject.Rdns)-len(pattern.Rdns):])
		return boolBag(matched), nil
	case FnXPath:
		return Bag{}, processing("XPath is not evaluated by this engine")
	default:
		return Bag{}, processing("a lazy function cannot be applied to values")
	}
}

func singleInt(b Bag) (*big.Int, *Indet) {
	v, err := b.single()
	if err != nil {
		return nil, err
	}
	return integerOf(v)
}

func singleDouble(b Bag) (float64, *Indet) {
	v, err := b.single()
	if err != nil {
		return 0, err
	}
	return doubleOf(v)
}

func singleText(b Bag) (string, *Indet) {
	v, err := b.single()
	if err != nil {
		return "", err
	}
	return textOf(v)
}

func substring(subject string, from, to int64) (string, *Indet) {
	units := utf16.Encode([]rune(subject))
	length := int64(len(units))
	end := to
	if to == -1 {
		end = length
	}
	if from < 0 || from > length || end > length || (to != -1 && to < from) {
		return "", processing("substring indices out of range")
	}
	if end < from {
		end = from
	}
	return string(utf16.Decode(units[from:end])), nil
}

// CallLazy applies a lazy function. eval evaluates one argument expression.
func CallLazy(fn Func, args []Expr, eval func(Expr) (Bag, *Indet)) (Bag, *Indet) {
	switch fn.Kind {
	case FnAnd:
		for _, arg := range args {
			bag, err := eval(arg)
			if err != nil {
				return Bag{}, err
			}
			hold, err := bag.asBoolean()
			if err != nil {
				return Bag{}, err
			}
			if !hold {
				return boolBag(false), nil
			}
		}
		return boolBag(true), nil
	case FnOr:
		for _, arg := range args {
			bag, err := eval(arg)
			if err != nil {
				return Bag{}, err
			}
			hold, err := bag.asBoolean()
			if err != nil {
				return Bag{}, err
			}
			if hold {
				return boolBag(true), nil
			}
		}
		return boolBag(false), nil
	case FnNOf:
		if len(args) == 0 {
			return Bag{}, processing("n-of needs its count")
		}
		count, err := eval(args[0])
		if err != nil {
			return Bag{}, err
		}
		var needed int64
		if count.Ty == TypeInteger && len(count.Values) == 1 && count.Values[0].Kind == TypeInteger && count.Values[0].Int.IsInt64() {
			needed = count.Values[0].Int.Int64()
		} else {
			return Bag{}, processing("n-of's count must be one integer")
		}
		rest := args[1:]
		if needed < 0 || needed > int64(len(rest)) {
			return Bag{}, processing("n-of's count cannot be satisfied")
		}
		var found int64
		for _, arg := range rest {
			if found >= needed {
				break
			}
			bag, err := eval(arg)
			if err != nil {
				return Bag{}, err
			}
			hold, err := bag.asBoolean()
			if err != nil {
				return Bag{}, err
			}
			if hold {
				found++
			}
		}
		return boolBag(found >= needed), nil
	case FnHigher:
		applied, err := functionArgument(args)
		if err != nil {
			return Bag{}, err
		}
		if len(args) != 3 {
			return Bag{}, processing("a higher-order function takes a function and two arguments")
		}
		a, err := eval(args[1])
		if err != nil {
			return Bag{}, err
		}
		b, err := eval(args[2])
		if err != nil {
			return Bag{}, err
		}
		hold, err := quantify(fn.Higher, applied, a, b)
		if err != nil {
			return Bag{}, err
		}
		return boolBag(hold), nil
	case FnMap:
		applied, err := functionArgument(args)
		if err != nil {
			return Bag{}, err
		}
		if len(args) < 2 {
			return Bag{}, processing("map takes a function and a bag")
		}
		bags := make([]Bag, 0, len(args)-1)
		for _, arg := range args[1:] {
			bag, err := eval(arg)
			if err != nil {
				return Bag{}, err
			}
			bags = append(bags, bag)
		}
		target := bags[len(bags)-1]
		bags = bags[:len(bags)-1]
		var resultType Type
		haveType := false
		values := make([]Value, 0, len(target.Values))
		for _, candidate := range target.Values {
			bags = append(bags, oneBag(target.Ty, candidate.Clone()))
			produced, err := Call(applied, bags)
			if err != nil {
				return Bag{}, err
			}
			bags = bags[:len(bags)-1]
			one, err := produced.single()
			if err != nil {
				return Bag{}, err
			}
			values = append(values, one.Clone())
			resultType = produced.Ty
			haveType = true
		}
		ty := target.Ty
		if haveType {
			ty = resultType
		} else if ret, ok := applied.Returns(); ok {
			ty = ret
		}
		return bagFrom(ty, values), nil
	default:
		return Bag{}, processing("not a lazy function")
	}
}

func functionArgument(args []Expr) (Func, *Indet) {
	if len(args) == 0 || args[0].Kind != ExprFunction {
		return Func{}, processing("a higher-order function needs a <Function> first")
	}
	return args[0].Func, nil
}

func applyPair(fn Func, leftTy Type, left Value, rightTy Type, right Value) (bool, *Indet) {
	if fn.Lazy() {
		return false, processing("a lazy function cannot be applied to values")
	}
	bag, err := Call(fn, []Bag{oneBag(leftTy, left.Clone()), oneBag(rightTy, right.Clone())})
	if err != nil {
		return false, err
	}
	return bag.asBoolean()
}

func quantify(kind HigherOrder, fn Func, a, b Bag) (bool, *Indet) {
	pair := func(x, y Value) (bool, *Indet) {
		return applyPair(fn, a.Ty, x, b.Ty, y)
	}
	switch kind {
	case HOAnyOf, HOAllOf:
		valueFirst := len(a.Values) == 1 && len(b.Values) != 1
		single, many := b, a
		if valueFirst {
			single, many = a, b
		}
		if len(single.Values) == 0 {
			return false, processing("any-of and all-of need one value against a bag")
		}
		one := single.Values[0]
		any, all := false, true
		for _, candidate := range many.Values {
			var result bool
			var err *Indet
			if valueFirst {
				result, err = applyPair(fn, single.Ty, one, many.Ty, candidate)
			} else {
				result, err = applyPair(fn, many.Ty, candidate, single.Ty, one)
			}
			if err != nil {
				return false, err
			}
			any = any || result
			all = all && result
		}
		if kind == HOAnyOf {
			return any, nil
		}
		return all, nil
	case HOAnyOfAny:
		for _, x := range a.Values {
			for _, y := range b.Values {
				hold, err := pair(x, y)
				if err != nil {
					return false, err
				}
				if hold {
					return true, nil
				}
			}
		}
		return false, nil
	case HOAllOfAll:
		for _, x := range a.Values {
			for _, y := range b.Values {
				hold, err := pair(x, y)
				if err != nil {
					return false, err
				}
				if !hold {
					return false, nil
				}
			}
		}
		return true, nil
	case HOAllOfAny:
		for _, x := range a.Values {
			found := false
			for _, y := range b.Values {
				hold, err := pair(x, y)
				if err != nil {
					return false, err
				}
				if hold {
					found = true
					break
				}
			}
			if !found {
				return false, nil
			}
		}
		return true, nil
	default:
		for _, y := range b.Values {
			found := false
			for _, x := range a.Values {
				hold, err := pair(x, y)
				if err != nil {
					return false, err
				}
				if hold {
					found = true
					break
				}
			}
			if !found {
				return false, nil
			}
		}
		return true, nil
	}
}
