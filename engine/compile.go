// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

import (
	"fmt"
	"strings"
)

// How deep an expression, a target or a policy tree may nest.
const maxDepth = 200

// How deep a document's elements may nest before it is parsed.
const maxXMLDepth = 256

// ExprKind is the kind of a compiled expression.
type ExprKind int

const (
	ExprLiteral ExprKind = iota
	ExprBadLiteral
	ExprDesignator
	ExprSelector
	ExprVariable
	ExprApply
	ExprFunction
)

// Expr is a compiled expression.
type Expr struct {
	Kind ExprKind
	Bag  Bag
	ID   uint32
	Must bool
	Func Func
	Args []Expr
}

// Match is one Match of a target.
type Match struct {
	Func      Func
	Literal   Expr
	Attribute Expr
}

// Target is AnyOf of AllOf of Match. Empty matches all.
type Target [][][]Match

// Effect is a rule effect, or the decision an obligation fires on.
type Effect int

const (
	EffectPermit Effect = iota
	EffectDeny
)

func parseEffect(text string) (Effect, bool) {
	switch text {
	case "Permit":
		return EffectPermit, true
	case "Deny":
		return EffectDeny, true
	default:
		return 0, false
	}
}

// AssignmentExpr is one attribute assignment expression.
type AssignmentExpr struct {
	AttributeID string
	Category    string
	HasCategory bool
	Issuer      string
	HasIssuer   bool
	Expr        Expr
}

// Holder is an obligation or advice expression.
type Holder struct {
	ID          string
	On          Effect
	HasOn       bool
	Assignments []AssignmentExpr
}

// Rule is one compiled rule.
type Rule struct {
	Effect      Effect
	Target      Target
	Condition   *Expr
	Obligations []Holder
	Advice      []Holder
}

// Alg is a combining algorithm.
type Alg int

const (
	AlgDenyOverrides Alg = iota
	AlgPermitOverrides
	AlgDenyUnlessPermit
	AlgPermitUnlessDeny
	AlgFirstApplicable
	AlgOnlyOneApplicable
	AlgLegacyRuleDeny
	AlgLegacyRulePermit
	AlgLegacyPolicyDeny
	AlgLegacyPolicyPermit
)

// BodyKind is rules or child policies.
type BodyKind int

const (
	BodyRules BodyKind = iota
	BodyChildren
)

// Body is a policy's rules or a policy set's children.
type Body struct {
	Kind     BodyKind
	Rules    []Rule
	Children []uint32
}

// Node is a Policy or PolicySet.
type Node struct {
	ID          string
	Target      Target
	Alg         Alg
	Body        Body
	Index       *TargetIndex
	Obligations []Holder
	Advice      []Holder
}

// Tree is a compiled set.
type Tree struct {
	Nodes           []Node
	Root            uint32
	Variables       []Expr
	Designators     []Designator
	DesignatorTypes []Type
}

type pendingRef struct {
	node   uint32
	slot   int
	target string
	row    int
}

type compiler struct {
	nodes           []Node
	variables       []Expr
	designators     []Designator
	designatorTypes []Type
	interned        map[Designator]uint32
	pending         []pendingRef
	row             int
}

func compileSet(rows []PolicyDocument) (Tree, *CompileError) {
	var roots []PolicyDocument
	for _, row := range rows {
		if row.IsRoot {
			roots = append(roots, row)
		}
	}
	if len(roots) != 1 {
		ids := make([]string, len(roots))
		for i, row := range roots {
			ids[i] = row.PolicyID
		}
		return Tree{}, compileFail(strings.Join(ids, ", "),
			fmt.Sprintf("a set needs exactly one root row, and this one has %d", len(roots)))
	}
	c := &compiler{interned: map[Designator]uint32{}}
	byID := map[string]uint32{}
	var root uint32
	for i, row := range rows {
		c.row = i
		node, err := c.document(row.Document)
		if err != nil {
			return Tree{}, compileFail(row.PolicyID, err.Error())
		}
		if _, exists := byID[row.PolicyID]; exists {
			return Tree{}, compileFail(row.PolicyID, "two rows of the set carry this policy id")
		}
		byID[row.PolicyID] = node
		if row.IsRoot {
			root = node
		}
	}
	pending := c.pending
	c.pending = nil
	for _, reference := range pending {
		row := rows[reference.row]
		target, ok := byID[reference.target]
		if !ok {
			return Tree{}, compileFail(row.PolicyID,
				fmt.Sprintf("the reference to %q names no row of the set", reference.target))
		}
		if c.nodes[reference.node].Body.Kind == BodyChildren {
			c.nodes[reference.node].Body.Children[reference.slot] = target
		}
	}
	tree := Tree{
		Nodes:           c.nodes,
		Root:            root,
		Variables:       c.variables,
		Designators:     c.designators,
		DesignatorTypes: c.designatorTypes,
	}
	if node, ok := checkAcyclic(&tree); ok {
		return Tree{}, compileFail(tree.Nodes[node].ID,
			"the policy references itself, directly or through others")
	}
	if node, ok := tooDeep(&tree); ok {
		id := tree.Nodes[node].ID
		for policyID, n := range byID {
			if n == node {
				id = policyID
				break
			}
		}
		return Tree{}, compileFail(id, fmt.Sprintf("policies nest more than %d deep", maxDepth))
	}
	buildIndexes(&tree)
	return tree, nil
}

func compileFail(policyID, message string) *CompileError {
	return &CompileError{PolicyID: policyID, Message: message}
}

const (
	markNew = iota
	markOpen
	markDone
)

func checkAcyclic(tree *Tree) (uint32, bool) {
	marks := make([]byte, len(tree.Nodes))
	for start := uint32(0); start < uint32(len(tree.Nodes)); start++ {
		if marks[start] != markNew {
			continue
		}
		stack := [][2]uint32{{start, 0}}
		marks[start] = markOpen
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			node, next := top[0], int(top[1])
			var children []uint32
			if tree.Nodes[node].Body.Kind == BodyChildren {
				children = tree.Nodes[node].Body.Children
			}
			if next < len(children) {
				stack = append(stack, [2]uint32{node, uint32(next + 1)})
				child := children[next]
				switch marks[child] {
				case markOpen:
					return node, true
				case markNew:
					marks[child] = markOpen
					stack = append(stack, [2]uint32{child, 0})
				}
			} else {
				marks[node] = markDone
			}
		}
	}
	return 0, false
}

func tooDeep(tree *Tree) (uint32, bool) {
	depth := make([]int, len(tree.Nodes))
	for i := range depth {
		depth[i] = 1
	}
	for step := 0; step <= maxDepth; step++ {
		changed := false
		for i, node := range tree.Nodes {
			if node.Body.Kind != BodyChildren {
				continue
			}
			deepest := 0
			for _, c := range node.Body.Children {
				if depth[c] > deepest {
					deepest = depth[c]
				}
			}
			next := deepest + 1
			if next > depth[i] {
				depth[i] = next
				changed = true
			}
			if depth[i] > maxDepth {
				return uint32(i), true
			}
		}
		if !changed {
			return 0, false
		}
	}
	return 0, false
}

func buildIndexes(tree *Tree) {
	for i := range tree.Nodes {
		node := &tree.Nodes[i]
		var targets []Target
		switch node.Body.Kind {
		case BodyRules:
			targets = make([]Target, len(node.Body.Rules))
			for j, rule := range node.Body.Rules {
				targets[j] = rule.Target
			}
		default:
			targets = make([]Target, len(node.Body.Children))
			for j, child := range node.Body.Children {
				targets[j] = tree.Nodes[child].Target
			}
		}
		node.Index = BuildIndex(targets)
	}
}

func algorithm(uri string, inPolicySet bool) (Alg, bool) {
	rest, ok := strings.CutPrefix(uri, "urn:oasis:names:tc:xacml:")
	if !ok {
		return 0, false
	}
	version, rest, ok := strings.Cut(rest, ":")
	if !ok {
		return 0, false
	}
	var name string
	if inPolicySet {
		name, ok = strings.CutPrefix(rest, "policy-combining-algorithm:")
	} else {
		name, ok = strings.CutPrefix(rest, "rule-combining-algorithm:")
	}
	if !ok {
		if n, ok2 := strings.CutPrefix(rest, "policy-combining-algorithm:"); ok2 {
			name = n
		} else if n, ok2 := strings.CutPrefix(rest, "rule-combining-algorithm:"); ok2 {
			name = n
		} else {
			return 0, false
		}
	}
	policyLevel := strings.HasPrefix(rest, "policy-")
	legacy := func(deny bool) Alg {
		if policyLevel {
			if deny {
				return AlgLegacyPolicyDeny
			}
			return AlgLegacyPolicyPermit
		}
		if deny {
			return AlgLegacyRuleDeny
		}
		return AlgLegacyRulePermit
	}
	switch {
	case version == "3.0" && (name == "deny-overrides" || name == "ordered-deny-overrides"):
		return AlgDenyOverrides, true
	case version == "3.0" && (name == "permit-overrides" || name == "ordered-permit-overrides"):
		return AlgPermitOverrides, true
	case version == "3.0" && name == "deny-unless-permit":
		return AlgDenyUnlessPermit, true
	case version == "3.0" && name == "permit-unless-deny":
		return AlgPermitUnlessDeny, true
	case version == "1.0" && name == "first-applicable":
		return AlgFirstApplicable, true
	case version == "1.0" && name == "only-one-applicable" && policyLevel && inPolicySet:
		return AlgOnlyOneApplicable, true
	case (version == "1.0" && name == "deny-overrides") || (version == "1.1" && name == "ordered-deny-overrides"):
		return legacy(true), true
	case (version == "1.0" && name == "permit-overrides") || (version == "1.1" && name == "ordered-permit-overrides"):
		return legacy(false), true
	default:
		return 0, false
	}
}

func (c *compiler) document(xmlText string) (uint32, error) {
	if nestsDeeperThan(xmlText, maxXMLDepth) {
		return 0, fmt.Errorf("the document's elements nest more than %d deep", maxXMLDepth)
	}
	root, err := parseXML(xmlText)
	if err != nil {
		return 0, fmt.Errorf("the document is not well-formed XML: %s", err.Error())
	}
	switch root.name {
	case "Policy":
		return c.policy(root, 1)
	case "PolicySet":
		return c.policySet(root, 1)
	default:
		return 0, fmt.Errorf("a policy document's root must be <Policy> or <PolicySet>, not <%s>", root.name)
	}
}

func (c *compiler) push(node Node) uint32 {
	c.nodes = append(c.nodes, node)
	return uint32(len(c.nodes) - 1)
}

func (c *compiler) policySet(node *xmlNode, depth int) (uint32, error) {
	if depth > maxDepth {
		return 0, fmt.Errorf("policies nest more than %d deep", maxDepth)
	}
	id, err := requiredAttr(node, "PolicySetId")
	if err != nil {
		return 0, err
	}
	algID, err := requiredAttr(node, "PolicyCombiningAlgId")
	if err != nil {
		return 0, err
	}
	alg, ok := algorithm(algID, true)
	if !ok {
		return 0, fmt.Errorf("unknown policy-combining algorithm %q", algID)
	}
	target, err := c.target(firstNamed(node, "Target"))
	if err != nil {
		return 0, err
	}
	var children []uint32
	var references []pendingRef
	for _, child := range elements(node) {
		switch child.name {
		case "Policy":
			n, err := c.policy(child, depth+1)
			if err != nil {
				return 0, err
			}
			children = append(children, n)
		case "PolicySet":
			n, err := c.policySet(child, depth+1)
			if err != nil {
				return 0, err
			}
			children = append(children, n)
		case "PolicyIdReference", "PolicySetIdReference":
			references = append(references, pendingRef{slot: len(children), target: strings.TrimSpace(elementText(child))})
			children = append(children, ^uint32(0))
		}
	}
	obligations, err := c.holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", nil)
	if err != nil {
		return 0, err
	}
	advice, err := c.holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", nil)
	if err != nil {
		return 0, err
	}
	index := c.push(Node{
		ID: id, Target: target, Alg: alg,
		Body:        Body{Kind: BodyChildren, Children: children},
		Obligations: obligations, Advice: advice,
	})
	for _, reference := range references {
		reference.node = index
		reference.row = c.row
		c.pending = append(c.pending, reference)
	}
	return index, nil
}

func (c *compiler) policy(node *xmlNode, depth int) (uint32, error) {
	if depth > maxDepth {
		return 0, fmt.Errorf("policies nest more than %d deep", maxDepth)
	}
	id, err := requiredAttr(node, "PolicyId")
	if err != nil {
		return 0, err
	}
	algID, err := requiredAttr(node, "RuleCombiningAlgId")
	if err != nil {
		return 0, err
	}
	alg, ok := algorithm(algID, false)
	if !ok {
		return 0, fmt.Errorf("unknown rule-combining algorithm %q", algID)
	}
	scope := map[string]uint32{}
	definitions := named(node, "VariableDefinition")
	base := uint32(len(c.variables))
	for i, definition := range definitions {
		variable, err := requiredAttr(definition, "VariableId")
		if err != nil {
			return 0, err
		}
		if _, exists := scope[variable]; exists {
			return 0, fmt.Errorf("VariableId %q is defined twice", variable)
		}
		scope[variable] = base + uint32(i)
		c.variables = append(c.variables, Expr{Kind: ExprBadLiteral})
	}
	for i, definition := range definitions {
		child, err := onlyChild(definition)
		if err != nil {
			return 0, err
		}
		expr, err := c.expression(child, scope, 0)
		if err != nil {
			return 0, err
		}
		c.variables[int(base)+i] = expr
	}
	if err := c.checkVariables(base, len(definitions)); err != nil {
		return 0, err
	}
	target, err := c.target(firstNamed(node, "Target"))
	if err != nil {
		return 0, err
	}
	var rules []Rule
	ruleIDs := map[string]struct{}{}
	for _, rule := range named(node, "Rule") {
		ruleID, err := requiredAttr(rule, "RuleId")
		if err != nil {
			return 0, err
		}
		if _, exists := ruleIDs[ruleID]; exists {
			return 0, fmt.Errorf("RuleId %q appears twice", ruleID)
		}
		ruleIDs[ruleID] = struct{}{}
		compiled, err := c.rule(rule, scope)
		if err != nil {
			return 0, err
		}
		rules = append(rules, compiled)
	}
	obligations, err := c.holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", scope)
	if err != nil {
		return 0, err
	}
	advice, err := c.holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", scope)
	if err != nil {
		return 0, err
	}
	return c.push(Node{
		ID: id, Target: target, Alg: alg,
		Body:        Body{Kind: BodyRules, Rules: rules},
		Obligations: obligations, Advice: advice,
	}), nil
}

func exprReferences(expr Expr, out *[]uint32) {
	switch expr.Kind {
	case ExprVariable:
		*out = append(*out, expr.ID)
	case ExprApply:
		for _, arg := range expr.Args {
			exprReferences(arg, out)
		}
	}
}

func (c *compiler) checkVariables(base uint32, count int) error {
	depends := make([][]int, count)
	for i := 0; i < count; i++ {
		var found []uint32
		exprReferences(c.variables[int(base)+i], &found)
		for _, v := range found {
			if v < base {
				continue
			}
			depends[i] = append(depends[i], int(v-base))
		}
	}
	marks := make([]byte, count)
	for start := 0; start < count; start++ {
		if marks[start] != 0 {
			continue
		}
		marks[start] = 1
		stack := [][2]int{{start, 0}}
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			v, next := top[0], top[1]
			if v < 0 || v >= len(depends) {
				continue
			}
			if next < len(depends[v]) {
				stack = append(stack, [2]int{v, next + 1})
				w := depends[v][next]
				if w < 0 || w >= count {
					continue
				}
				switch marks[w] {
				case 1:
					return fmt.Errorf("a VariableDefinition refers to itself, directly or through another")
				case 0:
					marks[w] = 1
					stack = append(stack, [2]int{w, 0})
				}
			} else {
				marks[v] = 2
			}
		}
	}
	return nil
}

func (c *compiler) rule(node *xmlNode, scope map[string]uint32) (Rule, error) {
	effectText, err := requiredAttr(node, "Effect")
	if err != nil {
		return Rule{}, err
	}
	effect, ok := parseEffect(effectText)
	if !ok {
		return Rule{}, fmt.Errorf("a Rule's Effect cannot be %q", effectText)
	}
	var condition *Expr
	if cond := firstNamed(node, "Condition"); cond != nil {
		child, err := onlyChild(cond)
		if err != nil {
			return Rule{}, err
		}
		expr, err := c.expression(child, scope, 0)
		if err != nil {
			return Rule{}, err
		}
		condition = &expr
	}
	target, err := c.target(firstNamed(node, "Target"))
	if err != nil {
		return Rule{}, err
	}
	obligations, err := c.holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", scope)
	if err != nil {
		return Rule{}, err
	}
	advice, err := c.holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", scope)
	if err != nil {
		return Rule{}, err
	}
	return Rule{Effect: effect, Target: target, Condition: condition, Obligations: obligations, Advice: advice}, nil
}

func (c *compiler) holders(parent *xmlNode, wrapper, item, idAttribute, onAttribute string, scope map[string]uint32) ([]Holder, error) {
	container := firstNamed(parent, wrapper)
	if container == nil {
		return nil, nil
	}
	var holders []Holder
	for _, node := range named(container, item) {
		var assignments []AssignmentExpr
		for _, assignment := range named(node, "AttributeAssignmentExpression") {
			attrID, err := requiredAttr(assignment, "AttributeId")
			if err != nil {
				return nil, err
			}
			child, err := onlyChild(assignment)
			if err != nil {
				return nil, err
			}
			expr, err := c.expression(child, scope, 0)
			if err != nil {
				return nil, err
			}
			category, hasCategory := attribute(assignment, "Category")
			issuer, hasIssuer := attribute(assignment, "Issuer")
			assignments = append(assignments, AssignmentExpr{
				AttributeID: attrID,
				Category:    category,
				HasCategory: hasCategory,
				Issuer:      issuer,
				HasIssuer:   hasIssuer,
				Expr:        expr,
			})
		}
		id, err := requiredAttr(node, idAttribute)
		if err != nil {
			return nil, err
		}
		onText, err := requiredAttr(node, onAttribute)
		if err != nil {
			return nil, err
		}
		on, hasOn := parseEffect(onText)
		holders = append(holders, Holder{ID: id, On: on, HasOn: hasOn, Assignments: assignments})
	}
	return holders, nil
}

func (c *compiler) target(node *xmlNode) (Target, error) {
	if node == nil {
		return nil, nil
	}
	var target Target
	for _, anyOf := range named(node, "AnyOf") {
		var alls [][]Match
		for _, allOf := range named(anyOf, "AllOf") {
			var matches []Match
			for _, m := range named(allOf, "Match") {
				compiled, err := c.matchElement(m)
				if err != nil {
					return nil, err
				}
				matches = append(matches, compiled)
			}
			if len(matches) == 0 {
				return nil, fmt.Errorf("<AllOf> must hold at least one <Match>")
			}
			alls = append(alls, matches)
		}
		if len(alls) == 0 {
			return nil, fmt.Errorf("<AnyOf> must hold at least one <AllOf>")
		}
		target = append(target, alls)
	}
	return target, nil
}

func (c *compiler) matchElement(node *xmlNode) (Match, error) {
	matchID, err := requiredAttr(node, "MatchId")
	if err != nil {
		return Match{}, err
	}
	fn, ok := Lookup(matchID)
	if !ok {
		return Match{}, fmt.Errorf("unknown function %q", matchID)
	}
	literalNode := firstNamed(node, "AttributeValue")
	if literalNode == nil {
		return Match{}, fmt.Errorf("<Match> must hold an <AttributeValue>")
	}
	attributeNode := firstNamed(node, "AttributeDesignator")
	if attributeNode == nil {
		attributeNode = firstNamed(node, "AttributeSelector")
	}
	if attributeNode == nil {
		return Match{}, fmt.Errorf("<Match> must hold an <AttributeDesignator> or an <AttributeSelector>")
	}
	literal, err := c.expression(literalNode, nil, 0)
	if err != nil {
		return Match{}, err
	}
	fn = precompile(fn, &literal)
	attribute, err := c.expression(attributeNode, nil, 0)
	if err != nil {
		return Match{}, err
	}
	return Match{Func: fn, Literal: literal, Attribute: attribute}, nil
}

func (c *compiler) intern(designator Designator) uint32 {
	if !designator.HasIssuer {
		designator.Issuer = ""
	}
	if id, ok := c.interned[designator]; ok {
		return id
	}
	id := uint32(len(c.designators))
	c.designatorTypes = append(c.designatorTypes, TypeFromURI(designator.DataType))
	c.designators = append(c.designators, designator)
	c.interned[designator] = id
	return id
}

func (c *compiler) expression(node *xmlNode, scope map[string]uint32, depth int) (Expr, error) {
	if depth > maxDepth {
		return Expr{}, fmt.Errorf("an expression nests more than %d deep", maxDepth)
	}
	switch node.name {
	case "AttributeValue":
		typeName, err := requiredAttr(node, "DataType")
		if err != nil {
			return Expr{}, err
		}
		ty := TypeFromURI(typeName)
		if v, ok := Parse(ty, elementText(node)); ok {
			return Expr{Kind: ExprLiteral, Bag: oneBag(ty, v)}, nil
		}
		return Expr{Kind: ExprBadLiteral}, nil
	case "AttributeDesignator":
		category, err := requiredAttr(node, "Category")
		if err != nil {
			return Expr{}, err
		}
		attrID, err := requiredAttr(node, "AttributeId")
		if err != nil {
			return Expr{}, err
		}
		dataType, err := requiredAttr(node, "DataType")
		if err != nil {
			return Expr{}, err
		}
		issuer, hasIssuer := attribute(node, "Issuer")
		id := c.intern(Designator{
			Category: category, AttributeID: attrID, DataType: CanonicalURI(dataType),
			Issuer: issuer, HasIssuer: hasIssuer,
		})
		return Expr{Kind: ExprDesignator, ID: id, Must: flagAttr(node, "MustBePresent")}, nil
	case "AttributeSelector":
		for _, name := range []string{"Category", "Path", "DataType"} {
			if _, err := requiredAttr(node, name); err != nil {
				return Expr{}, err
			}
		}
		return Expr{Kind: ExprSelector}, nil
	case "Apply":
		functionID, err := requiredAttr(node, "FunctionId")
		if err != nil {
			return Expr{}, err
		}
		fn, ok := Lookup(functionID)
		if !ok {
			return Expr{}, fmt.Errorf("unknown function %q", functionID)
		}
		var args []Expr
		for _, child := range elements(node) {
			if child.name == "Description" {
				continue
			}
			arg, err := c.expression(child, scope, depth+1)
			if err != nil {
				return Expr{}, err
			}
			args = append(args, arg)
		}
		if len(args) > 0 {
			fn = precompile(fn, &args[0])
		}
		return Expr{Kind: ExprApply, Func: fn, Args: args}, nil
	case "Function":
		functionID, err := requiredAttr(node, "FunctionId")
		if err != nil {
			return Expr{}, err
		}
		fn, ok := Lookup(functionID)
		if !ok {
			return Expr{}, fmt.Errorf("unknown function %q", functionID)
		}
		return Expr{Kind: ExprFunction, Func: fn}, nil
	case "VariableReference":
		variable, err := requiredAttr(node, "VariableId")
		if err != nil {
			return Expr{}, err
		}
		if scope != nil {
			if v, ok := scope[variable]; ok {
				return Expr{Kind: ExprVariable, ID: v}, nil
			}
		}
		return Expr{}, fmt.Errorf("VariableReference names %q, which no VariableDefinition of the Policy defines", variable)
	default:
		return Expr{}, fmt.Errorf("<%s> is not a XACML expression", node.name)
	}
}

func precompile(fn Func, first *Expr) Func {
	if fn.Kind != FnRegexpMatch || fn.Pattern.Kind != PatternDynamic || first == nil || first.Kind != ExprLiteral {
		return fn
	}
	if len(first.Bag.Values) != 1 || first.Bag.Values[0].Kind != TypeString {
		return fn
	}
	re := CompileXSD(first.Bag.Values[0].Str)
	if re == nil {
		fn.Pattern = Pattern{Kind: PatternInvalid}
	} else {
		fn.Pattern = Pattern{Kind: PatternReady, Re: re}
	}
	return fn
}
