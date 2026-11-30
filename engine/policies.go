// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"sort"
	"time"
)

// Policies is a compiled set: the root and everything it references.
type Policies struct {
	tree      Tree
	documents int
}

// Compile parses and compiles a pulled set. Exactly one row is the root.
func Compile(rows []PolicyDocument) (*Policies, error) {
	tree, err := compileSet(rows)
	if err != nil {
		return nil, err
	}
	return &Policies{tree: tree, documents: len(rows)}, nil
}

// Evaluate evaluates the root against request. now supplies current-time,
// current-date and current-dateTime. Sub-second precision is dropped.
func (p *Policies) Evaluate(request *Request, now time.Time, resolver Resolver) Response {
	if request == nil {
		request = &Request{}
	}
	return evaluate(&p.tree, request, now.Unix(), resolver)
}

// Designators lists every designator in category the set could ask for.
func (p *Policies) Designators(category string) []Designator {
	var found []Designator
	for _, d := range p.tree.Designators {
		if d.Category == category {
			found = append(found, d)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].less(found[j]) })
	return found
}

// Len is how many Policy and PolicySet documents were compiled.
func (p *Policies) Len() int { return p.documents }

// IsEmpty reports a set compiled from no documents.
func (p *Policies) IsEmpty() bool { return p.Len() == 0 }
