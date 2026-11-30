// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package engine

// The seven decisions inside the tree. A plain Indeterminate behaves as
// Indeterminate{DP}. They fold to four at the end.

type ext int

const (
	extPermit ext = iota
	extDeny
	extNotApplicable
	extIndD
	extIndP
	extIndDP
)

func (e ext) indeterminate() bool {
	return e == extIndD || e == extIndP || e == extIndDP
}

func extOf(effect Effect) ext {
	if effect == extEffectPermit() {
		return extPermit
	}
	return extDeny
}

func extEffectPermit() Effect { return EffectPermit }

func extFailed(effect Effect) ext {
	if effect == EffectPermit {
		return extIndP
	}
	return extIndD
}

type outcome struct {
	decision    ext
	status      *Status
	obligations []Obligation
	advice      []Obligation
}

func outcomeOf(decision ext) outcome {
	return outcome{decision: decision}
}

func outcomeFailed(decision ext, error *Indet) outcome {
	status := error.Status
	return outcome{decision: decision, status: &status}
}

type matchResult int

const (
	matchYes matchResult = iota
	matchNo
	matchIndeterminate
)

const (
	currentTime     = "urn:oasis:names:tc:xacml:1.0:environment:current-time"
	currentDate     = "urn:oasis:names:tc:xacml:1.0:environment:current-date"
	currentDateTime = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime"
)

type evalCtx struct {
	tree     *Tree
	request  *Request
	resolver Resolver
	now      int64
	bags     []slot
	vars     []slot
}

type slot struct {
	done bool
	bag  Bag
	err  *Indet
}

func evaluate(tree *Tree, request *Request, now int64, resolver Resolver) Response {
	if resolver == nil {
		resolver = NoResolver{}
	}
	ctx := &evalCtx{
		tree: tree, request: request, resolver: resolver, now: now,
		bags: make([]slot, len(tree.Designators)),
		vars: make([]slot, len(tree.Variables)),
	}
	result, err := ctx.node(tree.Root)
	if err != nil {
		result = outcomeFailed(extIndDP, err)
	}
	decision := DecisionIndeterminate
	switch result.decision {
	case extPermit:
		decision = DecisionPermit
	case extDeny:
		decision = DecisionDeny
	case extNotApplicable:
		decision = DecisionNotApplicable
	}
	status := StatusOK
	if decision == DecisionIndeterminate && result.status != nil {
		status = result.status.URI()
	}
	if result.obligations == nil {
		result.obligations = []Obligation{}
	}
	if result.advice == nil {
		result.advice = []Obligation{}
	}
	return Response{
		Decision: decision, Obligations: result.obligations, Advice: result.advice, StatusCode: status,
	}
}

func (c *evalCtx) designator(id uint32) (Bag, *Indet) {
	if int(id) < len(c.bags) && c.bags[id].done {
		return c.bags[id].bag, c.bags[id].err
	}
	bag, err := c.resolve(id)
	if int(id) < len(c.bags) {
		c.bags[id] = slot{done: true, bag: bag, err: err}
	}
	return bag, err
}

func (c *evalCtx) resolve(id uint32) (Bag, *Indet) {
	designator := c.tree.Designators[id]
	ty := c.tree.DesignatorTypes[id]
	var values []Value
	parseOne := func(dataType, lexical string) (Value, bool, *Indet) {
		if CanonicalURI(dataType) != designator.DataType {
			return Value{}, false, nil
		}
		v, ok := Parse(ty, lexical)
		if !ok {
			return Value{}, false, syntax("a request value is not a valid lexical form of its type")
		}
		return v, true, nil
	}
	for i := range c.request.Categories {
		category := &c.request.Categories[i]
		if category.Category != designator.Category {
			continue
		}
		for j := range category.Attributes {
			attribute := &category.Attributes[j]
			if attribute.AttributeID != designator.AttributeID {
				continue
			}
			if designator.HasIssuer && (!attribute.HasIssuer || attribute.Issuer != designator.Issuer) {
				continue
			}
			for _, v := range attribute.Values {
				parsed, ok, err := parseOne(v.DataType, v.Value)
				if err != nil {
					return Bag{}, err
				}
				if ok {
					values = append(values, parsed)
				}
			}
		}
	}
	if len(values) == 0 && c.resolver != nil {
		for _, v := range c.resolver.Resolve(designator) {
			parsed, ok, err := parseOne(v.DataType, v.Value)
			if err != nil {
				return Bag{}, err
			}
			if ok {
				values = append(values, parsed)
			}
		}
	}
	if len(values) == 0 && designator.Category == Environment {
		var shape Shape
		have := false
		switch {
		case designator.AttributeID == currentDateTime && ty == TypeDateTime:
			shape, have = ShapeDateTime, true
		case designator.AttributeID == currentDate && ty == TypeDate:
			shape, have = ShapeDate, true
		case designator.AttributeID == currentTime && ty == TypeTime:
			shape, have = ShapeTime, true
		}
		if have {
			values = append(values, Value{Kind: ty, When: NowTemporal(c.now, shape)})
		}
	}
	return bagFrom(ty, values), nil
}

func (c *evalCtx) variable(index uint32) (Bag, *Indet) {
	if int(index) < len(c.vars) && c.vars[index].done {
		return c.vars[index].bag, c.vars[index].err
	}
	var bag Bag
	var err *Indet
	if int(index) < len(c.tree.Variables) {
		bag, err = c.expr(c.tree.Variables[index])
	} else {
		err = syntax("an unknown variable")
	}
	if int(index) < len(c.vars) {
		c.vars[index] = slot{done: true, bag: bag, err: err}
	}
	return bag, err
}

func (c *evalCtx) expr(expr Expr) (Bag, *Indet) {
	switch expr.Kind {
	case ExprLiteral:
		return expr.Bag.clone(), nil
	case ExprBadLiteral:
		return Bag{}, syntax("a literal is not a valid lexical form of its type")
	case ExprDesignator:
		bag, err := c.designator(expr.ID)
		if err != nil {
			return Bag{}, err
		}
		if expr.Must && len(bag.Values) == 0 {
			return Bag{}, missing("a MustBePresent attribute is absent")
		}
		return bag, nil
	case ExprSelector:
		return Bag{}, processing("AttributeSelector needs XPath, which this engine does not evaluate")
	case ExprVariable:
		return c.variable(expr.ID)
	case ExprFunction:
		return Bag{}, syntax("a <Function> is only an argument of a higher-order function")
	case ExprApply:
		if expr.Func.Lazy() {
			return CallLazy(expr.Func, expr.Args, c.expr)
		}
		bags := make([]Bag, len(expr.Args))
		for i, arg := range expr.Args {
			bag, err := c.expr(arg)
			if err != nil {
				return Bag{}, err
			}
			bags[i] = bag
		}
		return Call(expr.Func, bags)
	default:
		return Bag{}, syntax("an unknown expression")
	}
}

func (c *evalCtx) matches(m Match) (bool, *Indet) {
	bag, err := c.expr(m.Attribute)
	if err != nil {
		return false, err
	}
	literal, err := c.expr(m.Literal)
	if err != nil {
		return false, err
	}
	var first *Indet
	for _, v := range bag.Values {
		result, err := Call(m.Func, []Bag{literal, oneBag(bag.Ty, v.Clone())})
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if len(result.Values) == 1 && result.Values[0].Kind == TypeBoolean && result.Values[0].Bool {
			return true, nil
		}
	}
	if first != nil {
		return false, first
	}
	return false, nil
}

func (c *evalCtx) target(target Target) (matchResult, *Indet) {
	var error *Indet
	for _, anyOf := range target {
		var anyError *Indet
		indeterminate := false
		matched := false
		for _, allOf := range anyOf {
			var allError *Indet
			noMatch := false
			for _, m := range allOf {
				ok, err := c.matches(m)
				if err != nil {
					if allError == nil {
						allError = err
					}
					continue
				}
				if !ok {
					noMatch = true
					break
				}
			}
			if noMatch {
				continue
			}
			if allError == nil {
				matched = true
				break
			}
			indeterminate = true
			if anyError == nil {
				anyError = allError
			}
		}
		if matched {
			continue
		}
		if !indeterminate {
			return matchNo, nil
		}
		if anyError == nil {
			anyError = processing("a Target could not be evaluated")
		}
		if error == nil {
			error = anyError
		}
	}
	if error != nil {
		return matchIndeterminate, error
	}
	return matchYes, nil
}

func (c *evalCtx) rule(rule Rule) outcome {
	failed := extFailed(rule.Effect)
	switch result, err := c.target(rule.Target); result {
	case matchNo:
		return outcomeOf(extNotApplicable)
	case matchIndeterminate:
		if err == nil {
			err = processing("a Target could not be evaluated")
		}
		return outcomeFailed(failed, err)
	}
	if rule.Condition != nil {
		bag, err := c.expr(*rule.Condition)
		if err == nil {
			var hold bool
			hold, err = bag.asBoolean()
			if err != nil {
				err = processing("a Condition must evaluate to exactly one boolean")
			} else if !hold {
				return outcomeOf(extNotApplicable)
			}
		}
		if err != nil {
			return outcomeFailed(failed, err)
		}
	}
	decision := extOf(rule.Effect)
	obligations, err := c.collect(rule.Obligations, decision)
	if err != nil {
		return outcomeFailed(failed, err)
	}
	advice, err := c.collect(rule.Advice, decision)
	if err != nil {
		return outcomeFailed(failed, err)
	}
	return outcome{decision: decision, obligations: obligations, advice: advice}
}

func (c *evalCtx) node(index uint32) (outcome, *Indet) {
	node := &c.tree.Nodes[index]
	switch result, err := c.target(node.Target); result {
	case matchNo:
		return outcomeOf(extNotApplicable), nil
	case matchIndeterminate:
		if err == nil {
			err = processing("a Target could not be evaluated")
		}
		return outcomeFailed(extIndDP, err), nil
	}
	var candidates *Candidates
	if node.Index != nil {
		set := node.Index.candidates(c.designator)
		candidates = &set
	}
	skip := func(i int) bool {
		return candidates != nil && !candidates.contains(i)
	}
	var combined outcome
	var err *Indet
	switch {
	case node.Body.Kind == BodyRules:
		combined, err = combine(node, len(node.Body.Rules), func(i int) (outcome, *Indet) {
			if skip(i) {
				return outcomeOf(extNotApplicable), nil
			}
			return c.rule(node.Body.Rules[i]), nil
		})
	case node.Alg == AlgOnlyOneApplicable:
		selected, refusal, err2 := c.onlyOne(node.Body.Children, skip)
		if err2 != nil {
			return outcome{}, err2
		}
		if refusal != nil {
			return *refusal, nil
		}
		combined = selected
	default:
		combined, err = combine(node, len(node.Body.Children), func(i int) (outcome, *Indet) {
			if skip(i) {
				return outcomeOf(extNotApplicable), nil
			}
			return c.node(node.Body.Children[i])
		})
	}
	if err != nil {
		return outcome{}, err
	}
	return c.attach(node, combined)
}

func (c *evalCtx) onlyOne(children []uint32, skip func(int) bool) (outcome, *outcome, *Indet) {
	var selected *uint32
	for i, child := range children {
		if skip(i) {
			continue
		}
		result, err := c.target(c.tree.Nodes[child].Target)
		switch result {
		case matchIndeterminate:
			if err == nil {
				err = processing("a Target could not be evaluated")
			}
			refused := outcomeFailed(extIndDP, err)
			return outcome{}, &refused, nil
		case matchYes:
			if selected != nil {
				refused := outcomeFailed(extIndDP, processing("more than one policy of an only-one-applicable set applies"))
				return outcome{}, &refused, nil
			}
			child := child
			selected = &child
		}
	}
	if selected == nil {
		return outcomeOf(extNotApplicable), nil, nil
	}
	result, err := c.node(*selected)
	if err != nil {
		return outcome{}, nil, err
	}
	return result, nil, nil
}

func (c *evalCtx) attach(node *Node, result outcome) (outcome, *Indet) {
	if result.decision == extPermit || result.decision == extDeny {
		obligations, err := c.collect(node.Obligations, result.decision)
		if err != nil {
			return outcome{}, err
		}
		advice, err := c.collect(node.Advice, result.decision)
		if err != nil {
			return outcome{}, err
		}
		result.obligations = append(result.obligations, obligations...)
		result.advice = append(result.advice, advice...)
	}
	return result, nil
}

func (c *evalCtx) collect(holders []Holder, decision ext) ([]Obligation, *Indet) {
	var resolved []Obligation
	for _, holder := range holders {
		if !holder.HasOn || extOf(holder.On) != decision {
			continue
		}
		var assignments []Assignment
		for i := range holder.Assignments {
			if err := c.assign(&holder.Assignments[i], &assignments); err != nil {
				return nil, err
			}
		}
		if assignments == nil {
			assignments = []Assignment{}
		}
		resolved = append(resolved, Obligation{ID: holder.ID, Assignments: assignments})
	}
	return resolved, nil
}

func (c *evalCtx) assign(assignment *AssignmentExpr, out *[]Assignment) *Indet {
	bag, err := c.expr(assignment.Expr)
	if err != nil {
		return err
	}
	dataType := bag.Ty.URI()
	if dataType == "" {
		return syntax("an assignment's datatype is unknown")
	}
	for _, v := range bag.Values {
		text, ok := Write(bag.Ty, v)
		if !ok {
			return syntax("an assignment's value cannot be written")
		}
		*out = append(*out, Assignment{
			AttributeID: assignment.AttributeID,
			Category:    assignment.Category,
			HasCategory: assignment.HasCategory,
			Issuer:      assignment.Issuer,
			HasIssuer:   assignment.HasIssuer,
			DataType:    dataType,
			Value:       text,
		})
	}
	return nil
}

type gathered struct {
	status  *Status
	permitO []Obligation
	permitA []Obligation
	denyO   []Obligation
	denyA   []Obligation
}

func (g *gathered) add(result outcome) ext {
	if g.status == nil {
		g.status = result.status
	}
	switch result.decision {
	case extPermit:
		g.permitO = append(g.permitO, result.obligations...)
		g.permitA = append(g.permitA, result.advice...)
	case extDeny:
		g.denyO = append(g.denyO, result.obligations...)
		g.denyA = append(g.denyA, result.advice...)
	}
	return result.decision
}

func (g *gathered) finish(decision ext) outcome {
	var obligations, advice []Obligation
	switch decision {
	case extPermit:
		obligations, advice = g.permitO, g.permitA
	case extDeny:
		obligations, advice = g.denyO, g.denyA
	}
	return outcome{decision: decision, status: g.status, obligations: obligations, advice: advice}
}

type seen struct{ d, p, dp bool }

func (s *seen) note(decision ext) {
	switch decision {
	case extIndD:
		s.d = true
	case extIndP:
		s.p = true
	case extIndDP:
		s.dp = true
	}
}

func combine(node *Node, count int, child func(int) (outcome, *Indet)) (outcome, *Indet) {
	var g gathered
	var decision ext
	switch node.Alg {
	case AlgDenyOverrides, AlgPermitOverrides:
		wins, loses := extDeny, extPermit
		if node.Alg == AlgPermitOverrides {
			wins, loses = extPermit, extDeny
		}
		var seen seen
		sawLoser := false
		for i := 0; i < count; i++ {
			result, err := child(i)
			if err != nil {
				return outcome{}, err
			}
			got := g.add(result)
			if got == wins {
				return g.finish(wins), nil
			}
			if got == loses {
				sawLoser = true
			}
			seen.note(got)
		}
		winInd, loseInd := seen.d, seen.p
		winExt, loseExt := extIndD, extIndP
		if wins == extPermit {
			winInd, loseInd = seen.p, seen.d
			winExt, loseExt = extIndP, extIndD
		}
		switch {
		case seen.dp || (winInd && (loseInd || sawLoser)):
			decision = extIndDP
		case winInd:
			decision = winExt
		case sawLoser:
			decision = loses
		case loseInd:
			decision = loseExt
		default:
			decision = extNotApplicable
		}
	case AlgDenyUnlessPermit, AlgPermitUnlessDeny:
		wins, otherwise := extPermit, extDeny
		if node.Alg == AlgPermitUnlessDeny {
			wins, otherwise = extDeny, extPermit
		}
		for i := 0; i < count; i++ {
			result, err := child(i)
			if err != nil {
				return outcome{}, err
			}
			if g.add(result) == wins {
				return g.finish(wins), nil
			}
		}
		decision = otherwise
	case AlgFirstApplicable:
		for i := 0; i < count; i++ {
			result, err := child(i)
			if err != nil {
				return outcome{}, err
			}
			got := g.add(result)
			if got == extNotApplicable {
				continue
			}
			if got.indeterminate() {
				return g.finish(extIndDP), nil
			}
			return g.finish(got), nil
		}
		decision = extNotApplicable
	case AlgLegacyRuleDeny, AlgLegacyRulePermit, AlgLegacyPolicyDeny, AlgLegacyPolicyPermit:
		effect := EffectDeny
		if node.Alg == AlgLegacyRulePermit || node.Alg == AlgLegacyPolicyPermit {
			effect = EffectPermit
		}
		overriding := extOf(effect)
		other, could := extPermit, extIndD
		if effect == EffectPermit {
			other, could = extDeny, extIndP
		}
		error, potential, sawOther := false, false, false
		for i := 0; i < count; i++ {
			result, err := child(i)
			if err != nil {
				return outcome{}, err
			}
			got := g.add(result)
			if got == overriding {
				return g.finish(overriding), nil
			}
			if got == other {
				sawOther = true
			} else if got.indeterminate() {
				error = true
				if got == could || got == extIndDP {
					potential = true
				}
			}
		}
		ruleLevel := node.Alg == AlgLegacyRuleDeny || node.Alg == AlgLegacyRulePermit
		switch {
		case ruleLevel && potential:
			decision = extIndDP
		case ruleLevel && sawOther:
			decision = other
		case ruleLevel && error:
			decision = extIndDP
		case ruleLevel:
			decision = extNotApplicable
		case error:
			decision = overriding
		case sawOther:
			decision = other
		default:
			decision = extNotApplicable
		}
	case AlgOnlyOneApplicable:
		return outcome{}, syntax("only-one-applicable combines policies, not rules")
	}
	return g.finish(decision), nil
}
