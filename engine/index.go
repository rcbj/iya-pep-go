// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import "math/big"

// Key is a value whose equality is structural, used as an index key.
type indexKey struct {
	kind byte
	text string
	b    bool
}

func keyOf(v Value) (indexKey, bool) {
	switch v.Kind {
	case TypeString:
		return indexKey{kind: 1, text: v.Str}, true
	case TypeAnyURI:
		return indexKey{kind: 2, text: v.Str}, true
	case TypeInteger:
		if v.Int == nil {
			return indexKey{}, false
		}
		return indexKey{kind: 3, text: v.Int.String()}, true
	case TypeBoolean:
		return indexKey{kind: 4, b: v.Bool}, true
	default:
		return indexKey{}, false
	}
}

type indexGroup struct {
	designator uint32
	byKey      map[indexKey][]uint32
	members    []uint32
}

// TargetIndex skips children whose target cannot match.
type TargetIndex struct {
	groups  []indexGroup
	unkeyed []uint32
	len     int
}

func keysOf(target Target) (uint32, []indexKey, bool) {
	for _, anyOf := range target {
		var designator uint32
		have := false
		keys := make([]indexKey, 0, len(anyOf))
		keyed := true
		for _, allOf := range anyOf {
			var id uint32
			var key indexKey
			found := false
			for _, m := range allOf {
				if m.Func.Kind != FnEqual {
					continue
				}
				ty := m.Func.Type
				if ty != TypeString && ty != TypeAnyURI && ty != TypeInteger && ty != TypeBoolean {
					continue
				}
				if m.Attribute.Kind != ExprDesignator || m.Attribute.Must {
					continue
				}
				if m.Literal.Kind != ExprLiteral || len(m.Literal.Bag.Values) == 0 {
					continue
				}
				k, ok := keyOf(m.Literal.Bag.Values[0])
				if !ok {
					continue
				}
				id = m.Attribute.ID
				key = k
				found = true
				break
			}
			if !found {
				keyed = false
				break
			}
			if !have {
				designator = id
				have = true
			} else if designator != id {
				keyed = false
				break
			}
			keys = append(keys, key)
		}
		if keyed && have {
			return designator, keys, true
		}
	}
	return 0, nil, false
}

// BuildIndex indexes children's targets, or nil when fewer than two are keyed.
func BuildIndex(targets []Target) *TargetIndex {
	var groups []indexGroup
	var unkeyed []uint32
	for child, target := range targets {
		designator, keys, ok := keysOf(target)
		if !ok {
			unkeyed = append(unkeyed, uint32(child))
			continue
		}
		at := -1
		for i := range groups {
			if groups[i].designator == designator {
				at = i
				break
			}
		}
		if at < 0 {
			groups = append(groups, indexGroup{designator: designator, byKey: map[indexKey][]uint32{}})
			at = len(groups) - 1
		}
		groups[at].members = append(groups[at].members, uint32(child))
		for _, key := range keys {
			children := groups[at].byKey[key]
			if len(children) == 0 || children[len(children)-1] != uint32(child) {
				groups[at].byKey[key] = append(children, uint32(child))
			}
		}
	}
	keyed := 0
	for _, g := range groups {
		keyed += len(g.members)
	}
	if keyed < 2 {
		return nil
	}
	return &TargetIndex{groups: groups, unkeyed: unkeyed, len: len(targets)}
}

// Candidates is the set of children a request must evaluate.
type Candidates struct {
	small    uint64
	hi       uint64
	large    []bool
	useSmall bool
}

func (ix *TargetIndex) candidates(bag func(uint32) (Bag, *Indet)) Candidates {
	set := Candidates{useSmall: ix.len <= 128}
	if !set.useSmall {
		set.large = make([]bool, ix.len)
	}
	for _, child := range ix.unkeyed {
		set.insert(child)
	}
	for _, group := range ix.groups {
		resolved, err := bag(group.designator)
		if err != nil {
			for _, c := range group.members {
				set.insert(c)
			}
			continue
		}
		for _, v := range resolved.Values {
			key, ok := keyOf(v)
			if !ok {
				continue
			}
			for _, child := range group.byKey[key] {
				set.insert(child)
			}
		}
	}
	return set
}

func (c *Candidates) insert(child uint32) {
	if c.useSmall {
		if child < 64 {
			c.small |= 1 << child
		} else if child < 128 {
			c.hi |= 1 << (child - 64)
		}
		return
	}
	if int(child) < len(c.large) {
		c.large[child] = true
	}
}

func (c Candidates) contains(child int) bool {
	if c.useSmall {
		if child < 0 || child >= 128 {
			return false
		}
		if child < 64 {
			return c.small&(1<<uint(child)) != 0
		}
		return c.hi&(1<<uint(child-64)) != 0
	}
	if child < 0 || child >= len(c.large) {
		return false
	}
	return c.large[child]
}

// silence unused import if big is only used via key string
var _ = big.NewInt
