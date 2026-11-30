// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
)

// NodeKind is the JSON type of a Node. NodeAbsent is a missing member, which is
// not JSON null.
type NodeKind int

const (
	NodeAbsent NodeKind = iota
	NodeNull
	NodeBool
	NodeNumber
	NodeString
	NodeArray
	NodeObject
)

// Node is one JSON value. Objects keep insertion order. Numbers keep the
// lexical form the decoder saw, so an integer above 2^53 stays exact.
type Node struct {
	Kind     NodeKind
	Bool     bool
	Num      string
	Integral bool
	Str      string
	Arr      []Node
	Obj      *Object
}

// Object is a JSON object with insertion order.
type Object struct {
	Keys []string
	Vals map[string]Node
}

// NewObject is an empty object.
func NewObject() *Object {
	return &Object{Vals: map[string]Node{}}
}

// Set inserts or replaces key. A replacement keeps the key's position.
func (o *Object) Set(key string, value Node) {
	if o == nil {
		return
	}
	if o.Vals == nil {
		o.Vals = map[string]Node{}
	}
	if _, ok := o.Vals[key]; !ok {
		o.Keys = append(o.Keys, key)
	}
	o.Vals[key] = value
}

// Get returns the member. The second result is false when it is absent.
func (o *Object) Get(key string) (Node, bool) {
	if o == nil || o.Vals == nil {
		return Node{}, false
	}
	v, ok := o.Vals[key]
	return v, ok
}

// Has reports whether key was set.
func (o *Object) Has(key string) bool {
	_, ok := o.Get(key)
	return ok
}

// Delete removes key.
func (o *Object) Delete(key string) {
	if o == nil || o.Vals == nil {
		return
	}
	if _, ok := o.Vals[key]; !ok {
		return
	}
	delete(o.Vals, key)
	out := o.Keys[:0]
	for _, k := range o.Keys {
		if k != key {
			out = append(out, k)
		}
	}
	o.Keys = out
}

// Len is the number of members.
func (o *Object) Len() int {
	if o == nil {
		return 0
	}
	return len(o.Keys)
}

// Copy is a deep copy.
func (o *Object) Copy() *Object {
	if o == nil {
		return NewObject()
	}
	out := NewObject()
	for _, k := range o.Keys {
		out.Set(k, o.Vals[k].Copy())
	}
	return out
}

// NullNode is JSON null.
func NullNode() Node { return Node{Kind: NodeNull} }

// BoolNode is a JSON boolean.
func BoolNode(v bool) Node { return Node{Kind: NodeBool, Bool: v} }

// StringNode is a JSON string.
func StringNode(v string) Node { return Node{Kind: NodeString, Str: v} }

// IntNode is a JSON integer.
func IntNode(v int64) Node {
	return Node{Kind: NodeNumber, Num: strconv.FormatInt(v, 10), Integral: true}
}

// ArrayNode is a JSON array.
func ArrayNode(items []Node) Node {
	if items == nil {
		items = []Node{}
	}
	return Node{Kind: NodeArray, Arr: items}
}

// ObjectNode wraps an object.
func ObjectNode(o *Object) Node {
	if o == nil {
		o = NewObject()
	}
	return Node{Kind: NodeObject, Obj: o}
}

// Copy is a deep copy. An absent node stays absent.
func (n Node) Copy() Node {
	switch n.Kind {
	case NodeArray:
		arr := make([]Node, len(n.Arr))
		for i := range n.Arr {
			arr[i] = n.Arr[i].Copy()
		}
		n.Arr = arr
	case NodeObject:
		n.Obj = n.Obj.Copy()
	}
	return n
}

// IsObject reports a JSON object.
func (n Node) IsObject() bool { return n.Kind == NodeObject && n.Obj != nil }

// IsArray reports a JSON array.
func (n Node) IsArray() bool { return n.Kind == NodeArray }

// IsText reports a JSON string.
func (n Node) IsText() bool { return n.Kind == NodeString }

// IsBool reports a JSON boolean.
func (n Node) IsBool() bool { return n.Kind == NodeBool }

// IsNumber reports a JSON number.
func (n Node) IsNumber() bool { return n.Kind == NodeNumber }

// IsIntegral reports a JSON number with no fraction and no exponent.
func (n Node) IsIntegral() bool { return n.Kind == NodeNumber && n.Integral }

// IsNull reports JSON null.
func (n Node) IsNull() bool { return n.Kind == NodeNull }

// AsInt reads an integral number into int64 when it fits.
func (n Node) AsInt() (int64, bool) {
	if !n.IsIntegral() {
		return 0, false
	}
	v, err := strconv.ParseInt(n.Num, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// BigInt reads an integral number exactly.
func (n Node) BigInt() (*big.Int, bool) {
	if !n.IsIntegral() {
		return nil, false
	}
	v := new(big.Int)
	if _, ok := v.SetString(n.Num, 10); !ok {
		return nil, false
	}
	return v, true
}

// Dump is compact JSON: insertion order, UTF-8 left as itself, no NaN.
func Dump(n Node) (string, error) {
	var b strings.Builder
	if err := writeNode(&b, n); err != nil {
		return "", err
	}
	return b.String(), nil
}

// MustDump is Dump for values this package built.
func MustDump(n Node) string {
	s, err := Dump(n)
	if err != nil {
		return ""
	}
	return s
}

func writeNode(b *strings.Builder, n Node) error {
	switch n.Kind {
	case NodeNull, NodeAbsent:
		b.WriteString("null")
	case NodeBool:
		if n.Bool {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case NodeNumber:
		if n.Num == "" || strings.ContainsAny(n.Num, "nNiI") && !isJSONNumber(n.Num) {
			return fmt.Errorf("json: illegal number")
		}
		b.WriteString(n.Num)
	case NodeString:
		writeString(b, n.Str)
	case NodeArray:
		b.WriteByte('[')
		for i, item := range n.Arr {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeNode(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case NodeObject:
		b.WriteByte('{')
		if n.Obj != nil {
			first := true
			for _, k := range n.Obj.Keys {
				v, ok := n.Obj.Vals[k]
				if !ok {
					continue
				}
				if !first {
					b.WriteByte(',')
				}
				first = false
				writeString(b, k)
				b.WriteByte(':')
				if err := writeNode(b, v); err != nil {
					return err
				}
			}
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
	return nil
}

func isJSONNumber(s string) bool {
	if s == "" {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// Load parses JSON. Empty or invalid text yields ok false, as loads does.
func Load(text string) (Node, bool) {
	if text == "" {
		return Node{}, false
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	n, err := parseValue(dec)
	if err != nil {
		return Node{}, false
	}
	var extra json.Token
	if err := dec.Decode(&extra); err != io.EOF {
		return Node{}, false
	}
	return n, true
}

func parseValue(dec *json.Decoder) (Node, error) {
	tok, err := dec.Token()
	if err != nil {
		return Node{}, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			obj := NewObject()
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return Node{}, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return Node{}, fmt.Errorf("json: object key")
				}
				val, err := parseValue(dec)
				if err != nil {
					return Node{}, err
				}
				obj.Set(key, val)
			}
			if _, err := dec.Token(); err != nil {
				return Node{}, err
			}
			return ObjectNode(obj), nil
		}
		if t == '[' {
			var arr []Node
			for dec.More() {
				val, err := parseValue(dec)
				if err != nil {
					return Node{}, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return Node{}, err
			}
			return ArrayNode(arr), nil
		}
		return Node{}, fmt.Errorf("json: delim")
	case bool:
		return BoolNode(t), nil
	case string:
		return StringNode(t), nil
	case nil:
		return NullNode(), nil
	case json.Number:
		raw := t.String()
		return Node{Kind: NodeNumber, Num: raw, Integral: isIntegralLiteral(raw)}, nil
	default:
		return Node{}, fmt.Errorf("json: token")
	}
}

func isIntegralLiteral(raw string) bool {
	if raw == "" {
		return false
	}
	i := 0
	if raw[0] == '-' {
		i++
		if i >= len(raw) {
			return false
		}
	}
	for ; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

// TextField is a string member, or "" when the node is not an object or the
// member is not a string.
func TextField(n Node, field string) string {
	if !n.IsObject() {
		return ""
	}
	v, ok := n.Obj.Get(field)
	if !ok || !v.IsText() {
		return ""
	}
	return v.Str
}

// ParseObject parses a JSON object. It refuses anything else.
func ParseObject(text string) (*Object, bool) {
	n, ok := Load(text)
	if !ok || !n.IsObject() {
		return nil, false
	}
	return n.Obj, true
}

// Equal reports structural equality. Object key order does not matter.
func Equal(a, b Node) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case NodeAbsent, NodeNull:
		return true
	case NodeBool:
		return a.Bool == b.Bool
	case NodeNumber:
		return a.Num == b.Num
	case NodeString:
		return a.Str == b.Str
	case NodeArray:
		if len(a.Arr) != len(b.Arr) {
			return false
		}
		for i := range a.Arr {
			if !Equal(a.Arr[i], b.Arr[i]) {
				return false
			}
		}
		return true
	case NodeObject:
		if a.Obj.Len() != b.Obj.Len() {
			return false
		}
		for _, k := range a.Obj.Keys {
			bv, ok := b.Obj.Get(k)
			if !ok || !Equal(a.Obj.Vals[k], bv) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// NumberValue is the raw literal, for tests that print a mismatch.
func NumberValue(n Node) string {
	if n.IsNumber() {
		return n.Num
	}
	return ""
}

// Compact is Dump of a parsed value, used where a test compares text.
func Compact(text string) string {
	n, ok := Load(text)
	if !ok {
		return ""
	}
	return MustDump(n)
}

// BytesDump encodes n.
func BytesDump(n Node) []byte {
	s, err := Dump(n)
	if err != nil {
		return nil
	}
	return []byte(s)
}

// LoadBytes parses JSON bytes.
func LoadBytes(raw []byte) (Node, bool) {
	return Load(string(raw))
}

// ObjectFromPairs builds an object in the order given.
func ObjectFromPairs(pairs ...any) *Object {
	o := NewObject()
	for i := 0; i+1 < len(pairs); i += 2 {
		key, _ := pairs[i].(string)
		o.Set(key, asNode(pairs[i+1]))
	}
	return o
}

func asNode(v any) Node {
	switch t := v.(type) {
	case Node:
		return t
	case *Object:
		return ObjectNode(t)
	case string:
		return StringNode(t)
	case bool:
		return BoolNode(t)
	case int:
		return IntNode(int64(t))
	case int64:
		return IntNode(t)
	case []Node:
		return ArrayNode(t)
	case nil:
		return NullNode()
	default:
		return StringNode(fmt.Sprint(v))
	}
}

// StringList is a JSON array of strings, or nil when node is not one.
func StringList(n Node) ([]string, bool) {
	if !n.IsArray() {
		return nil, false
	}
	out := make([]string, len(n.Arr))
	for i, item := range n.Arr {
		if !item.IsText() {
			return nil, false
		}
		out[i] = item.Str
	}
	return out, true
}

// StringsNode is a JSON array of strings.
func StringsNode(items []string) Node {
	arr := make([]Node, len(items))
	for i, item := range items {
		arr[i] = StringNode(item)
	}
	return ArrayNode(arr)
}

// RawNumber is a number from a literal that may exceed the safe integer range.
func RawNumber(literal string) Node {
	return Node{Kind: NodeNumber, Num: literal, Integral: isIntegralLiteral(literal)}
}

// Float64 reads a JSON number as float64.
func (n Node) Float64() (float64, bool) {
	if !n.IsNumber() {
		return 0, false
	}
	v, err := strconv.ParseFloat(n.Num, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// Append adds an array element when n is an array.
func (n *Node) Append(item Node) {
	if n == nil || n.Kind != NodeArray {
		return
	}
	n.Arr = append(n.Arr, item)
}

// BufferDump writes n into buf.
func BufferDump(n Node) (*bytes.Buffer, error) {
	s, err := Dump(n)
	if err != nil {
		return nil, err
	}
	return bytes.NewBufferString(s), nil
}
