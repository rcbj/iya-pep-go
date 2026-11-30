// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

type xmlAttr struct {
	name, value string
}

type xmlNode struct {
	name  string
	attrs []xmlAttr
	kids  []*xmlNode
	text  string
}

func parseXML(s string) (*xmlNode, error) {
	dec := xml.NewDecoder(strings.NewReader(s))
	dec.CharsetReader = func(string, io.Reader) (io.Reader, error) {
		return nil, fmt.Errorf("an unsupported encoding")
	}
	doc := &xmlNode{name: "#doc"}
	stack := []*xmlNode{doc}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xmlNode{name: t.Name.Local}
			for _, a := range t.Attr {
				n.attrs = append(n.attrs, xmlAttr{name: a.Name.Local, value: a.Value})
			}
			parent := stack[len(stack)-1]
			parent.kids = append(parent.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			parent := stack[len(stack)-1]
			parent.kids = append(parent.kids, &xmlNode{text: string(t)})
		case xml.Directive:
			if bytes.HasPrefix(bytes.TrimSpace(t), []byte("DOCTYPE")) {
				return nil, fmt.Errorf("a document type declaration is refused")
			}
		}
	}
	var roots []*xmlNode
	for _, k := range doc.kids {
		if k.name != "" {
			roots = append(roots, k)
		}
	}
	if len(roots) != 1 {
		return nil, fmt.Errorf("a document must have one root element")
	}
	return roots[0], nil
}

func elements(n *xmlNode) []*xmlNode {
	var out []*xmlNode
	for _, k := range n.kids {
		if k.name != "" {
			out = append(out, k)
		}
	}
	return out
}

func named(n *xmlNode, name string) []*xmlNode {
	var out []*xmlNode
	for _, k := range elements(n) {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

func firstNamed(n *xmlNode, name string) *xmlNode {
	for _, k := range elements(n) {
		if k.name == name {
			return k
		}
	}
	return nil
}

func attribute(n *xmlNode, name string) (string, bool) {
	for _, a := range n.attrs {
		if a.name == name && a.value != "" {
			return a.value, true
		}
	}
	return "", false
}

func requiredAttr(n *xmlNode, name string) (string, error) {
	v, ok := attribute(n, name)
	if !ok {
		return "", fmt.Errorf("<%s> lacks its %s attribute", n.name, name)
	}
	return v, nil
}

func flagAttr(n *xmlNode, name string) bool {
	for _, a := range n.attrs {
		if a.name == name && (a.value == "true" || a.value == "1") {
			return true
		}
	}
	return false
}

func elementText(n *xmlNode) string {
	var b strings.Builder
	var walk func(*xmlNode)
	walk = func(n *xmlNode) {
		if n.name == "" {
			b.WriteString(n.text)
			return
		}
		for _, k := range n.kids {
			walk(k)
		}
	}
	walk(n)
	return b.String()
}

func onlyChild(n *xmlNode) (*xmlNode, error) {
	kids := elements(n)
	if len(kids) != 1 {
		return nil, fmt.Errorf("<%s> must hold exactly one expression", n.name)
	}
	return kids[0], nil
}

// nestsDeeperThan reports whether elements nest deeper than limit, by a
// linear scan that over-counts rather than under-counts.
func nestsDeeperThan(xmlText string, limit int) bool {
	raw := []byte(xmlText)
	skipPast := func(from int, end string) int {
		at := bytes.Index(raw[from:], []byte(end))
		if at < 0 {
			return len(raw)
		}
		return from + at + len(end)
	}
	i, depth := 0, 0
	for {
		at := bytes.IndexByte(raw[i:], '<')
		if at < 0 {
			return false
		}
		i += at
		rest := raw[i:]
		switch {
		case bytes.HasPrefix(rest, []byte("<!--")):
			i = skipPast(i, "-->")
		case bytes.HasPrefix(rest, []byte("<![CDATA[")):
			i = skipPast(i, "]]>")
		case bytes.HasPrefix(rest, []byte("<?")):
			i = skipPast(i, "?>")
		case bytes.HasPrefix(rest, []byte("<!")):
			i = skipPast(i, ">")
		case bytes.HasPrefix(rest, []byte("</")):
			if depth > 0 {
				depth--
			}
			i = skipPast(i, ">")
		default:
			var quote byte
			j := i + 1
			for j < len(raw) {
				b := raw[j]
				if quote == 0 && (b == '"' || b == '\'') {
					quote = b
				} else if quote != 0 && b == quote {
					quote = 0
				} else if quote == 0 && b == '>' {
					break
				}
				j++
			}
			selfClose := j > 0 && j <= len(raw) && raw[j-1] == '/' && j != i+1
			if !selfClose {
				depth++
				if depth > limit {
					return true
				}
			}
			if j+1 < len(raw) {
				i = j + 1
			} else {
				i = len(raw)
			}
		}
		if i >= len(raw) {
			return false
		}
	}
}
