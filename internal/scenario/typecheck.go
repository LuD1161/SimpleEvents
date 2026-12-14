package scenario

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// hexRe finds the {hex:N} placeholders of a name template; braceRe every placeholder.
var (
	hexRe   = regexp.MustCompile(`\{hex:(\d+)\}`)
	braceRe = regexp.MustCompile(`\{[^}]*\}`)
)

func atoiStrict(s string) (int, error) {
	return strconv.Atoi(strings.TrimSpace(s))
}

// intRange reads "a..b" or "a" as whole numbers.
func intRange(s string) (int, int, error) {
	if lo, hi, ok := strings.Cut(s, ".."); ok {
		a, err := atoiStrict(lo)
		if err != nil {
			return 0, 0, err
		}
		b, err := atoiStrict(hi)
		if err != nil {
			return 0, 0, err
		}
		return a, b, nil
	}
	a, err := atoiStrict(s)
	return a, a, err
}

// durRange reads "a..b" or "a" as durations.
func durRange(s string) (int64, int64, error) {
	sp, err := parseSpan(strings.TrimSpace(s))
	if err != nil {
		return 0, 0, err
	}
	if sp.Lo.Var != "" || sp.Hi.Var != "" {
		return 0, 0, fmt.Errorf("a range of literal durations is needed")
	}
	return sp.Lo.Micros, sp.Hi.Micros, nil
}

// tctx is where a value is checked: inside which repeat body, if any.
type tctx struct {
	sc  *scope
	rep *scope // innermost repeat body
	ev  *Item
}

func (c *checker) typecheck(f *File) {
	if f.Name == "" && f.NamePos.line == 0 {
		c.errf(TypeMissing, f.Path, f.top, "scenario: missing; give the file a NAME")
	}
	if len(f.Events) == 0 {
		p := f.eventsPos
		if p.line == 0 {
			p = f.top
		}
		c.errf(TypeMissing, f.Path, p, "events: a scenario needs at least one event")
	}
	c.typecheckScope(c.top, f.Vars, f.Entities, f.Times, f.Events, f.Asserts)
	for _, u := range c.uses {
		if u.frag == nil {
			continue
		}
		c.typecheckScope(u.sc, u.frag.Vars, u.frag.Entities, u.frag.Times, u.frag.Events, u.frag.Asserts)
		c.typecheckArgs(u)
	}
}

func (c *checker) typecheckScope(sc *scope, vars []*VarDecl, ents []*EntityDecl, times []*TimeDecl, items []*Item, asserts []*Assert) {
	for _, v := range vars {
		c.typecheckVar(sc, v)
	}
	for _, e := range ents {
		c.typecheckEntity(sc, e)
	}
	for _, t := range times {
		c.typecheckTime(sc, t.Expr)
	}
	for _, a := range asserts {
		c.typecheckTime(sc, a.From)
		c.typecheckTime(sc, a.To)
		if a.Min != nil && a.Max != nil && a.Min.Micros > a.Max.Micros {
			c.errf(TypeValue, sc.file, a.MinPos, "assertion min %s is above max %s", fmtDur(a.Min.Micros), fmtDur(a.Max.Micros))
		}
	}
	c.typecheckItems(sc, items)
}

func (c *checker) typecheckTime(sc *scope, te *TimeExpr) {
	if te == nil {
		return
	}
	for _, sp := range te.Spans {
		c.checkSpan(sc, sp, te.pos)
	}
}

func (c *checker) checkSpan(sc *scope, sp Span, p pos) {
	if sp.Range && sp.Lo.Var == "" && sp.Hi.Var == "" && sp.Lo.Micros > sp.Hi.Micros {
		c.errf(TypeValue, sc.file, p, "range %s..%s runs backwards", fmtDur(sp.Lo.Micros), fmtDur(sp.Hi.Micros))
	}
}

// ---- variables ----

func (c *checker) typecheckVar(sc *scope, v *VarDecl) {
	bad := func(format string, a ...any) {
		c.errf(TypeCond, sc.file, v.pos, "variable %q: "+format, append([]any{v.Name}, a...)...)
	}
	switch v.Type {
	case "int":
		if v.Range == "" && v.OneOf == nil {
			bad("an int needs range: a..b or one_of")
			return
		}
		if v.Range != "" {
			lo, hi, err := intRange(v.Range)
			if err != nil || lo > hi {
				bad("range %q is not a whole-number range a..b with a <= b", v.Range)
			}
		}
		for _, o := range v.OneOf {
			if _, err := atoiStrict(o.Value); err != nil {
				c.errf(TypeValue, sc.file, at(o), "variable %q: %q is not a whole number", v.Name, o.Value)
			}
		}
	case "bool":
		if v.Chance == nil {
			bad("a bool needs chance: a number from 0 to 1")
			return
		}
		if *v.Chance < 0 || *v.Chance > 1 {
			bad("chance %v is outside 0..1", *v.Chance)
		}
		if v.Range != "" || v.OneOf != nil {
			bad("a bool takes only chance")
		}
	case "duration":
		if v.Range == "" && v.OneOf == nil {
			bad("a duration needs range: a..b")
			return
		}
		if v.Range != "" {
			lo, hi, err := durRange(v.Range)
			if err != nil || lo > hi {
				bad("range %q is not a duration range a..b with a <= b", v.Range)
			}
		}
	case "string":
		if len(v.OneOf) == 0 {
			bad("a string needs one_of: the values it may take")
			return
		}
		for _, o := range v.OneOf {
			c.noYAML11(sc, o)
		}
	case "":
		bad("type: missing; use int, bool, duration or string, or pick: K with from:")
	default:
		if _, ok := c.v.types[v.Type]; ok {
			bad("an entity is not a variable: declare it under entities: %s:, and a draw from a set as a pick there", v.Type)
			return
		}
		bad("unknown type %q; use int, bool, duration or string", v.Type)
	}
	if v.Chance != nil && v.Type != "bool" {
		bad("chance is only for a bool")
	}
}

// noYAML11 refuses yes, no, on, off, y and n written unquoted as a value.
func (c *checker) noYAML11(sc *scope, n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode && n.Style == 0 && yaml11Words[n.Value] {
		c.errf(TypeValue, sc.file, at(n), "unquoted %q is refused: YAML 1.1 tools read it as a boolean; write true or false, or quote it", n.Value)
		return false
	}
	return true
}

// varRange returns the bounds of an int variable, or ok=false.
func (c *checker) varIntRange(s *symbol) (int, int, bool) {
	if s == nil || s.kind != symVar || s.v.Type != "int" {
		return 0, 0, false
	}
	if s.v.Range != "" {
		lo, hi, err := intRange(s.v.Range)
		return lo, hi, err == nil
	}
	lo, hi := 1<<30, -1<<30
	for _, o := range s.v.OneOf {
		n, err := atoiStrict(o.Value)
		if err != nil {
			return 0, 0, false
		}
		lo, hi = min(lo, n), max(hi, n)
	}
	return lo, hi, len(s.v.OneOf) > 0
}

// sizeOf reads a count or a set size: a whole number or an int variable. ok=false if it is neither.
func (c *checker) sizeOf(sc *scope, n *yaml.Node) (lo, hi int, sym *symbol, ok bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return 0, 0, nil, false
	}
	if v, err := atoiStrict(n.Value); err == nil {
		return v, v, nil, true
	}
	s := sc.lookup(n.Value)
	lo, hi, ok = c.varIntRange(s)
	return lo, hi, s, ok
}

// setSize returns the bounds of a set's size.
func (c *checker) setSize(ref *entRef) (int, int) {
	if ref.formed != nil {
		return c.repeatCount(ref.formed)
	}
	s := ref.sym
	if s.kind == symEntity {
		if s.ent.Pick > 0 {
			return s.ent.Pick, s.ent.Pick
		}
		if s.ent.Set == nil {
			return 1, 1
		}
		lo, hi, _, _ := c.sizeOf(s.sc, s.ent.Set)
		return lo, hi
	}
	return 1, 1
}

// repeatCount returns the bounds of a repeat's iteration count.
func (c *checker) repeatCount(r *symbol) (int, int) {
	it := r.it
	if it.Count != nil {
		lo, hi, _, ok := c.sizeOf(r.sc, it.Count)
		if !ok {
			return 1, 1
		}
		return lo, hi
	}
	if it.ForEach != nil {
		if it.ForEach.Kind == yaml.SequenceNode {
			return len(it.ForEach.Content), len(it.ForEach.Content)
		}
		if ref := c.erefs[it.ForEach]; ref != nil {
			return c.setSize(ref)
		}
	}
	return 1, 1
}

// refType returns the entity type a reference names ("string" for an item of a literal list).
func (c *checker) refType(ref *entRef) string {
	if ref == nil {
		return ""
	}
	return c.symType(ref.sym)
}

func (c *checker) symType(s *symbol) string {
	switch s.kind {
	case symEntity:
		return s.ent.Type
	case symItem:
		if s.etype != "" {
			return s.etype
		}
		fe := s.rep.ForEach
		if fe == nil {
			return "int"
		}
		if fe.Kind == yaml.SequenceNode {
			return "string"
		}
		if ref := c.erefs[fe]; ref != nil {
			return c.refType(ref)
		}
	case symVar:
		return s.v.Type
	case symInput:
		return s.in.Type
	}
	return ""
}

// ---- entities ----

func (c *checker) typecheckEntity(sc *scope, e *EntityDecl) {
	if e.Type == "" {
		c.errf(TypeMissing, sc.file, e.pos, "entity %q: type: missing", e.Name)
		return
	}
	t := c.v.types[e.Type]
	if t == nil {
		c.unknownType(sc, e.Type, e.TypePos)
		return
	}
	if e.Pick != 0 || e.From != "" {
		c.typecheckPick(sc, e)
		return
	}
	switch {
	case t.Declared && e.HasBind:
		c.errf(TypeValue, sc.file, e.BindPos, "entity %q: a %s is declared, neither bound nor created; it takes no bind", e.Name, e.Type)
	case t.NeverBound && e.HasBind:
		c.errf(TypeValue, sc.file, e.BindPos, "entity %q: a %s is always minted in the file and is never bound", e.Name, e.Type)
	case t.BoundOnly && !e.HasBind:
		c.errf(TypeValue, sc.file, e.pos, "entity %q: a %s can only be bound; give it a bind", e.Name, e.Type)
	}
	for _, b := range e.Bind {
		f := t.BindKeys[b.Key]
		if f == nil {
			var known []string
			for k := range t.BindKeys {
				known = append(known, k)
			}
			slices.Sort(known)
			msg := fmt.Sprintf("entity %q: %s has no bind key %q", e.Name, e.Type, b.Key)
			if s := suggestName(b.Key, known); s != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", s)
			} else {
				msg += fmt.Sprintf("; known: %v", known)
			}
			c.errf(TypeUnknown, sc.file, b.pos, "%s", msg)
			continue
		}
		c.checkBindValue(sc, e, b, f)
	}
	if e.Set != nil {
		lo, _, sym, ok := c.sizeOf(sc, e.Set)
		switch {
		case !ok && sym != nil:
			c.errf(TypeCond, sc.file, at(e.Set), "entity %q: set: %q is a %s, not an int variable", e.Name, e.Set.Value, describeSym(sym))
		case !ok:
			c.errf(TypeValue, sc.file, at(e.Set), "entity %q: set: expected a whole number or an int variable, got %q", e.Name, e.Set.Value)
		case lo < 1:
			c.errf(TypeValue, sc.file, at(e.Set), "entity %q: a set is never empty; its size must be 1 or more", e.Name)
		case !e.HasBind && !t.Declared:
			c.errf(TypeValue, sc.file, at(e.Set), "entity %q: set: N binds N subjects; give it a bind", e.Name)
		}
	}
	created := !e.HasBind && !t.Declared
	if e.NameT != "" {
		switch {
		case !t.Named:
			c.errf(TypeUnknown, sc.file, e.NameTP, "entity %q: a %s takes no name; its id comes from the provider", e.Name, e.Type)
		case !created:
			c.errf(TypeUnknown, sc.file, e.NameTP, "entity %q: a bound entity takes no name; bind it by name with bind: {name: ...}", e.Name)
		default:
			c.checkTemplate(sc, e.Name, e.NameT, e.NameTP)
		}
	} else if created && t.Named {
		c.errf(TypeTemplate, sc.file, e.pos, "entity %q: a created %s needs name: with {hex:N}, so the second incident of a run does not collide", e.Name, e.Type)
	}
	for k, n := range e.Keys {
		switch k {
		case "account":
			c.checkNamedValue(sc, "account", n)
		case "region":
			c.checkRegion(sc, t.provider, n)
		default:
			f := t.Keys[k]
			if f == nil {
				c.errf(TypeUnknown, sc.file, e.keyPos[k], "entity %q: a %s takes no %q", e.Name, e.Type, k)
				continue
			}
			c.checkScalar(tctx{sc: sc}, f, n, k)
		}
	}
}

// typecheckPick checks a pick: a keyed draw of K different members of a set of the same type.
func (c *checker) typecheckPick(sc *scope, e *EntityDecl) {
	bad := func(format string, a ...any) {
		c.errf(TypeCond, sc.file, e.pos, "pick %s: "+format, append([]any{e.key()}, a...)...)
	}
	switch {
	case e.Pick < 1:
		bad("pick needs a whole number of 1 or more")
		return
	case e.From == "":
		bad("a pick needs from: the set to pick from")
		return
	case e.HasBind || e.Set != nil || e.NameT != "" || len(e.Keys) > 0:
		bad("a pick takes only pick and from")
		return
	}
	ref := c.erefs[e.node]
	if ref == nil {
		return
	}
	if !ref.isSet {
		bad("from names %s, which is not a set", e.From)
		return
	}
	if lo, _ := c.setSize(ref); e.Pick > lo {
		bad("picks %d members from a set that may have only %d", e.Pick, lo)
	}
}

func (c *checker) unknownType(sc *scope, name string, p pos) {
	var known []string
	for k := range c.v.types {
		known = append(known, k)
	}
	slices.Sort(known)
	msg := fmt.Sprintf("unknown entity type %q", name)
	for prov := range c.reg.schemas {
		if strings.HasPrefix(name, prov+".") {
			msg += fmt.Sprintf("; is %s in schema:?", prov)
		}
	}
	if s := suggestName(name, known); s != "" {
		msg += fmt.Sprintf(" (did you mean %q?)", s)
	}
	c.errf(TypeUnknown, sc.file, p, "%s", msg)
}

// checkTemplate enforces the {hex:N} rule: N from 4 to 16, and only {hex:N} and {index} as placeholders.
func (c *checker) checkTemplate(sc *scope, ent, tmpl string, p pos) {
	ms := hexRe.FindAllStringSubmatch(tmpl, -1)
	if len(ms) == 0 {
		c.errf(TypeTemplate, sc.file, p, "entity %q: name %q has no {hex:N}; a fixed name collides in the second incident of a run", ent, tmpl)
		return
	}
	for _, m := range ms {
		n, _ := strconv.Atoi(m[1])
		if n < minHexDigits || n > maxHexDigits {
			c.errf(TypeTemplate, sc.file, p, "entity %q: {hex:%d}: N must be from %d to %d", ent, n, minHexDigits, maxHexDigits)
		}
	}
	for _, b := range braceRe.FindAllString(tmpl, -1) {
		if !hexRe.MatchString(b) && b != "{index}" {
			c.errf(TypeTemplate, sc.file, p, "entity %q: unknown placeholder %s; a name takes {hex:N} and, in a repeat body, {index}", ent, b)
		} else if b == "{index}" && sc.enclosingRepeat() == nil {
			c.errf(TypeTemplate, sc.file, p, "entity %q: {index} is only defined inside a repeat body", ent)
		}
	}
}

// checkBindValue checks one bind value: a value, or a matcher {in}, {not}, {not_in}, or a draw {one_of}.
func (c *checker) checkBindValue(sc *scope, e *EntityDecl, b BindKV, f *Field) {
	ctx := tctx{sc: sc}
	if b.Val.Kind == yaml.MappingNode {
		if len(b.Val.Content) != 2 {
			c.errf(TypeValue, sc.file, b.pos, "entity %q: bind %s: a matcher has exactly one key: in, not, not_in or one_of", e.Name, b.Key)
			return
		}
		op, v := b.Val.Content[0].Value, b.Val.Content[1]
		switch op {
		case "not":
			c.checkScalar(ctx, f, v, b.Key)
		case "in", "not_in", "one_of":
			if v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
				c.errf(TypeValue, sc.file, at(v), "entity %q: bind %s: %s needs a non-empty list", e.Name, b.Key, op)
				return
			}
			for _, x := range v.Content {
				c.checkScalar(ctx, f, x, b.Key)
			}
		default:
			c.errf(TypeValue, sc.file, b.pos, "entity %q: bind %s: unknown matcher %q; use in, not, not_in or one_of", e.Name, b.Key, op)
		}
		return
	}
	switch f.Type {
	case "duration_range":
		if _, _, err := durRange(b.Val.Value); err != nil {
			c.errf(TypeValue, sc.file, at(b.Val), "entity %q: bind %s: expected a duration range such as 7d..10d, got %q", e.Name, b.Key, b.Val.Value)
		}
		return
	case "int_range":
		if lo, hi, err := intRange(b.Val.Value); err != nil || lo > hi || lo < 0 {
			c.errf(TypeValue, sc.file, at(b.Val), "entity %q: bind %s: expected a whole number or a range a..b, got %q", e.Name, b.Key, b.Val.Value)
		}
		return
	}
	c.checkScalar(ctx, f, b.Val, b.Key)
}

// ---- items ----

func (c *checker) typecheckItems(sc *scope, items []*Item) {
	for _, it := range items {
		switch it.Kind {
		case itemEvent:
			c.typecheckEvent(sc, it)
		case itemRepeat:
			c.typecheckRepeat(sc, it)
		case itemUse:
			if it.When != nil {
				c.typecheckCond(sc, it.When, false)
			}
		}
	}
}

func (c *checker) typecheckRepeat(sc *scope, it *Item) {
	s := sc.syms[it.Name]
	if s == nil || s.body == nil {
		return
	}
	file := sc.file
	if it.Name == "" {
		c.errf(TypeMissing, file, it.pos, "a repeat needs a name: repeat: <name>")
	}
	if len(it.Body) == 0 {
		c.errf(TypeMissing, file, it.pos, "repeat %q has no events; a repeat repeats at least one event", it.Name)
	}
	switch {
	case it.Count != nil && it.ForEach != nil:
		c.errf(TypeCond, file, it.keys["for_each"], "repeat %q has both count and for_each; give one", it.Name)
		return
	case it.Count == nil && it.ForEach == nil:
		c.errf(TypeMissing, file, it.pos, "repeat %q needs count or for_each", it.Name)
		return
	}
	var lo, hi int
	if it.Count != nil {
		var sym *symbol
		var ok bool
		lo, hi, sym, ok = c.sizeOf(sc, it.Count)
		switch {
		case !ok && sym != nil:
			c.errf(TypeCond, file, at(it.Count), "repeat %q: count %q is a %s, not an int variable", it.Name, it.Count.Value, describeSym(sym))
			return
		case !ok:
			c.errf(TypeValue, file, at(it.Count), "repeat %q: count: expected a whole number or an int variable, got %q", it.Name, it.Count.Value)
			return
		case lo < 1:
			c.errf(TypeCond, file, at(it.Count), "repeat %q: count must be 1 or more for every value; it can be %d", it.Name, lo)
			return
		}
		if it.As != "" {
			c.errf(TypeCond, file, it.AsPos, "repeat %q: as names the item of a for_each; a count has none (use index)", it.Name)
		}
	} else {
		if it.As == "" {
			c.errf(TypeMissing, file, it.pos, "repeat %q: for_each needs as: the name of the item", it.Name)
		}
		switch it.ForEach.Kind {
		case yaml.SequenceNode:
			if len(it.ForEach.Content) == 0 {
				c.errf(TypeValue, file, at(it.ForEach), "repeat %q: for_each list is empty; a list is never empty", it.Name)
				return
			}
			for _, x := range it.ForEach.Content {
				c.noYAML11(sc, x)
			}
		case yaml.ScalarNode:
			ref := c.erefs[it.ForEach]
			if ref == nil {
				return
			}
			if !ref.isSet || (ref.sym.kind == symEntity && ref.sym.ent.Pick > 0) {
				c.errf(TypeValue, file, at(it.ForEach), "repeat %q: for_each takes a literal list, a bound set or a formed set; %q is not one", it.Name, it.ForEach.Value)
				return
			}
		default:
			c.errf(TypeValue, file, at(it.ForEach), "repeat %q: for_each takes a list or the name of a set", it.Name)
			return
		}
		lo, hi = c.repeatCount(s)
	}
	_ = lo
	if hi > 1 {
		if it.First == nil {
			c.errf(TypeMissing, file, it.pos, "repeat %q can run more than once, so it needs first: the start of the first iteration", it.Name)
		}
		switch {
		case it.Gap != nil && it.Spread != nil:
			c.errf(TypeCond, file, it.keys["spread"], "repeat %q takes exactly one of gap or spread", it.Name)
		case it.Gap == nil && it.Spread == nil:
			c.errf(TypeMissing, file, it.pos, "repeat %q can run more than once, so it needs gap or spread", it.Name)
		}
	}
	for _, se := range []*SpanExpr{it.Gap, it.Spread} {
		if se != nil {
			c.checkSpan(sc, se.Span, se.pos)
			if se.Span.Lo.Var != "" {
				c.resolveDurVar(sc, se.Span.Lo.Var, se.pos)
			}
		}
	}
	if it.When != nil {
		c.typecheckCond(sc, it.When, false)
	}
	c.typecheckTime(sc, it.First)
	for _, v := range it.Vars {
		c.typecheckVar(s.body, v)
	}
	for _, e := range it.Entities {
		c.typecheckEntity(s.body, e)
	}
	c.typecheckItems(s.body, it.Body)
}

// typecheckCond checks a condition's names and values. attrs says whether attribute conditions are allowed.
func (c *checker) typecheckCond(sc *scope, cd *Cond, attrs bool) {
	file := sc.file
	switch cd.Kind {
	case condVar:
		s := sc.lookup(cd.Var)
		if s == nil {
			return
		}
		if s.kind != symVar || s.v.Type != "bool" {
			c.errf(TypeCond, file, cd.pos, "when %q: a bare name must be a bool variable; %q is a %s", cd.Var, cd.Var, describeSym(s))
		}
	case condIs:
		s := sc.lookup(cd.Var)
		if s == nil {
			return
		}
		if s.kind != symVar {
			c.errf(TypeCond, file, cd.pos, "when {var: %s}: %q is a %s, not a variable", cd.Var, cd.Var, describeSym(s))
			return
		}
		if dom := c.varDomain(s); dom != nil && !slices.Contains(dom, cd.Is.Value) {
			c.errf(TypeCond, file, at(cd.Is), "when {var: %s, is: %s}: %s never takes that value; it takes %v", cd.Var, cd.Is.Value, cd.Var, dom)
		}
	case condAttr:
		if !attrs {
			c.errf(TypeCond, file, cd.pos, "when on a repeat or a fragment use reads variables and pick membership only; an attribute can change during it")
			return
		}
		ref := c.crefs[cd]
		if ref == nil {
			return
		}
		s := ref.sym
		if ref.isSet {
			c.errf(TypeCond, file, cd.pos, "when {entity: %s}: a set has no single attribute value; name a member", cd.Entity)
			return
		}
		t := c.v.types[c.symType(s)]
		if t == nil || (s.kind != symEntity && s.kind != symItem && s.kind != symInput) {
			c.errf(TypeCond, file, cd.pos, "when {entity: %s}: %q is not an entity", cd.Entity, cd.Entity)
			return
		}
		a := t.Attributes[cd.Attr]
		if a == nil {
			c.errf(TypeCond, file, cd.pos, "when {entity: %s, attr: %s}: a %s has no attribute %q", cd.Entity, cd.Attr, t.name, cd.Attr)
			return
		}
		if !slices.Contains(a.Values, cd.Is.Value) {
			c.errf(TypeCond, file, at(cd.Is), "when attribute %s takes %v, not %q", cd.Attr, a.Values, cd.Is.Value)
		}
	case condItem:
		ref, pref := c.crefs[cd], c.inRefs[cd]
		if ref == nil || pref == nil {
			return
		}
		pick := pref.sym
		item := ref.sym
		if item == nil {
			return
		}
		if item.kind != symItem {
			c.errf(TypeCond, file, cd.pos, "when {item: %s}: %q is not a repeat item", cd.Item, cd.Item)
			return
		}
		if pick.kind != symEntity || pick.ent.Pick == 0 {
			c.errf(TypeCond, file, cd.pos, "when {in: %s}: %s is not a pick", cd.In, cd.In)
			return
		}
		fref, iref := c.erefs[pick.ent.node], c.erefs[item.rep.ForEach]
		if fref != nil && iref != nil && (fref.sym != iref.sym || fref.formed != iref.formed) {
			c.errf(TypeCond, file, cd.pos, "when {item: %s, in: %s}: the pick is from %s, but the repeat walks %s", cd.Item, cd.In, pick.ent.From, item.rep.ForEach.Value)
		}
	case condIndex:
		if sc.enclosingRepeat() == nil {
			c.errf(TypeCond, file, cd.pos, "when {index}: index is only defined inside a repeat body")
		}
		if cd.Min != nil && cd.Max != nil && *cd.Min > *cd.Max {
			c.errf(TypeCond, file, cd.pos, "when {index}: min %d is above max %d", *cd.Min, *cd.Max)
		}
	default:
		for _, s := range cd.Sub {
			c.typecheckCond(sc, s, attrs)
		}
	}
}

// varDomain lists the values a variable may take, as written, or nil for a wide range.
func (c *checker) varDomain(s *symbol) []string {
	v := s.v
	switch v.Type {
	case "bool":
		return []string{"true", "false"}
	case "int":
		if v.Range != "" {
			lo, hi, err := intRange(v.Range)
			if err != nil || hi-lo > 4096 {
				return nil
			}
			var out []string
			for i := lo; i <= hi; i++ {
				out = append(out, strconv.Itoa(i))
			}
			return out
		}
	}
	var out []string
	for _, o := range v.OneOf {
		out = append(out, o.Value)
	}
	return out
}

func (c *checker) typecheckEvent(sc *scope, it *Item) {
	file := sc.file
	ctx := tctx{sc: sc, rep: sc.enclosingRepeat(), ev: it}
	for _, k := range []struct {
		name string
		ok   bool
	}{{"id", it.Common["id"] != nil}, {"do", it.Do != ""}, {"at", it.Common["at"] != nil}} {
		if !k.ok {
			c.errf(TypeMissing, file, it.pos, "event %s: %s: missing; id, do and at are required on every event", it.ID, k.name)
		}
	}
	if it.Do == "" {
		return
	}
	a := c.actions[it]
	if a == nil {
		c.unknownAction(sc, it)
		return
	}
	if it.When != nil {
		c.typecheckCond(sc, it.When, true)
	}
	// actor
	switch {
	case a.Fact:
		if it.Actor != nil {
			c.errf(TypeUnknown, file, it.keys["actor"], "event %s: %s is a fact, not an act; it takes no actor", it.ID, it.Do)
		}
		for _, k := range []string{"credential", "caller", "network", "expect"} {
			if it.Common[k] != nil {
				c.errf(TypeUnknown, file, it.keys[k], "event %s: %s is a fact; it takes no %s", it.ID, it.Do, k)
			}
		}
	case it.Actor == nil:
		c.errf(TypeMissing, file, it.pos, "event %s: actor: missing; who makes this call?", it.ID)
	default:
		c.typecheckActor(ctx, a, it.Actor)
	}
	if n := it.Common["credential"]; n != nil {
		if ref := c.erefs[n]; ref != nil {
			t := c.v.types[c.refType(ref)]
			if t == nil || !t.Credential {
				c.errf(TypeValue, file, at(n), "event %s: credential %q is a %s, not a credential", it.ID, n.Value, c.refType(ref))
			} else if ref.isSet {
				c.errf(TypeValue, file, at(n), "event %s: credential %q is a set; a field never takes a set", it.ID, n.Value)
			}
		}
	} else if !a.Fact && it.Actor != nil {
		if ref := c.erefs[it.Actor]; ref != nil {
			if creds := c.credentialsOf(ref.sym); len(creds) > 0 {
				c.errf(TypeMissing, file, it.pos, "event %s: credential: missing; the file declares %s as a credential of %q, so say which one signs", it.ID, strings.Join(creds, ", "), ref.sym.name)
			}
		}
	}
	if n := it.Common["caller"]; n != nil {
		if ref := c.erefs[n]; ref != nil && c.refType(ref) != "caller" {
			c.errf(TypeValue, file, at(n), "event %s: caller %q is a %s, not a caller", it.ID, n.Value, c.refType(ref))
		} else if ref != nil && ref.isSet {
			c.errf(TypeValue, file, at(n), "event %s: caller %q is a set; a field never takes a set", it.ID, n.Value)
		}
		if it.Common["network"] != nil {
			c.errf(TypeValue, file, it.keys["network"], "event %s: give caller or network, not both", it.ID)
		}
	}
	if n := it.Common["network"]; n != nil {
		c.checkNamedValue(sc, "network", n)
	}
	if n := it.Common["as"]; n != nil {
		c.typecheckAs(sc, a, it, n)
	}
	if n := it.Common["account"]; n != nil {
		c.checkNamedValue(sc, "account", n)
	}
	if n := it.Common["region"]; n != nil {
		c.checkRegion(sc, a.provider, n)
	}
	if it.Expect != nil && it.Expect.Result == "" {
		c.errf(TypeMissing, file, it.Expect.pos, "event %s: expect needs result", it.ID)
	}
	// action fields
	person := false
	if ref := c.erefs[it.Actor]; ref != nil && c.refType(ref) == "person" {
		person = true
	}
	prov := c.v.schemas[a.provider]
	given := map[string]bool{}
	for _, fv := range it.Fields {
		given[fv.Key] = true
		f := a.Fields[fv.Key]
		if f == nil {
			f = a.Creates[fv.Key]
		}
		if f == nil && prov != nil {
			if pf := prov.PersonFields[fv.Key]; pf != nil {
				if !person {
					c.errf(TypeValue, file, fv.pos, "event %s: %s is only for a person acting in %s", it.ID, fv.Key, a.provider)
					continue
				}
				f = pf
			}
		}
		if f == nil {
			var known []string
			for k := range a.Fields {
				known = append(known, k)
			}
			for k := range a.Creates {
				known = append(known, k)
			}
			slices.Sort(known)
			msg := fmt.Sprintf("event %s: %s has no field %q", it.ID, it.Do, fv.Key)
			if s := suggestName(fv.Key, append(known, commonFields...)); s != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", s)
			} else if len(known) > 0 {
				msg += fmt.Sprintf("; its fields: %v", known)
			}
			c.errf(TypeUnknown, file, fv.pos, "%s", msg)
			continue
		}
		c.checkFieldValue(ctx, f, fv, a)
	}
	for _, m := range []map[string]*Field{a.Fields, a.Creates} {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if m[k].Required && !given[k] {
				c.errf(TypeMissing, file, it.pos, "event %s: %s needs %s (%s)", it.ID, it.Do, k, describeField(m[k]))
			}
		}
	}
	c.typecheckDuration(ctx, a, it)
}

// typecheckAs checks `as:`, which names the identity a person acts as where the provider's person_acts_as is true.
func (c *checker) typecheckAs(sc *scope, a *Action, it *Item, n *yaml.Node) {
	s := c.v.schemas[a.provider]
	if s == nil || s.Identity == nil || !s.Identity.PersonActsAs {
		c.errf(TypeUnknown, sc.file, it.keys["as"], "event %s: as names the identity a person acts as; in %s a person does not act as an identity", it.ID, a.provider)
		return
	}
	if ref := c.erefs[it.Actor]; ref == nil || c.refType(ref) != "person" {
		c.errf(TypeValue, sc.file, it.keys["as"], "event %s: as is only for a person actor", it.ID)
		return
	}
	if ref := c.erefs[n]; ref != nil && c.refType(ref) != s.Identity.Type {
		c.errf(TypeValue, sc.file, at(n), "event %s: as: %s is a %s; a person acts in %s as a %s", it.ID, n.Value, c.refType(ref), a.provider, s.Identity.Type)
	}
}

func describeField(f *Field) string {
	switch {
	case f.Template != "":
		return "one of the named " + f.Template + " values"
	case len(f.Values) > 0:
		return "one of " + strings.Join(f.Values, ", ")
	}
	return "a " + f.Type
}

func (c *checker) unknownAction(sc *scope, it *Item) {
	prov, _, _ := strings.Cut(it.Do, ".")
	if prov != "core" && c.reg.hasProvider(prov) && c.v.schemas[prov] == nil {
		c.errf(TypeUnknown, sc.file, it.DoPos, "event %s: provider %q is not in schema:; add %s: 1", it.ID, prov, prov)
		return
	}
	var known []string
	for k := range c.v.actions {
		known = append(known, k)
	}
	slices.Sort(known)
	msg := fmt.Sprintf("event %s: unknown action %q", it.ID, it.Do)
	if s := suggestName(it.Do, known); s != "" {
		msg += fmt.Sprintf(" (did you mean %q?)", s)
	}
	c.errf(TypeUnknown, sc.file, it.DoPos, "%s", msg)
}

// typecheckActor checks the actor: a person, a provider identity, a session, the root user, or a service.
func (c *checker) typecheckActor(ctx tctx, a *Action, n *yaml.Node) {
	file := ctx.sc.file
	if n.Kind == yaml.MappingNode {
		var svc, res *yaml.Node
		for _, e := range (&parser{file: file, ds: c.ds}).mapping(n, "actor", []string{"service", "resource"}) {
			if e.key == "service" {
				svc = e.v
			} else {
				res = e.v
			}
		}
		if svc == nil {
			c.errf(TypeMissing, file, at(n), "a service actor needs service:")
			return
		}
		list := c.v.schemas[a.provider]
		if list == nil || list.Named["service"] == nil || !slices.Contains(list.Named["service"].Values, svc.Value) {
			c.errf(TypeValue, file, at(svc), "service %q is not a service actor of %s", svc.Value, a.provider)
		}
		if res != nil && c.erefs[res] == nil {
			c.resolveEntityText(ctx.sc, res.Value, at(res))
		}
		return
	}
	ref := c.erefs[n]
	if ref == nil {
		return
	}
	t := c.v.types[c.refType(ref)]
	if ref.isSet {
		c.errf(TypeValue, file, at(n), "actor %q is a set; a field never takes a set (use for_each or pick)", n.Value)
		return
	}
	if t == nil || !t.Actor {
		c.errf(TypeValue, file, at(n), "actor %q is a %s, which cannot act; an actor is a person, a provider identity, a session or the root user", n.Value, c.refType(ref))
		return
	}
	if t.provider != "core" && t.provider != a.provider {
		c.errf(TypeValue, file, at(n), "actor %q is a %s identity and cannot make a %s call; use the person, who acts through each provider's identity", n.Value, t.provider, a.provider)
	}
}

// credentialsOf lists the credential entities the file declares for an actor symbol.
func (c *checker) credentialsOf(actor *symbol) []string {
	var out []string
	for _, sc := range c.allScopes() {
		for _, s := range sc.ents {
			if s.kind != symEntity || s.ent.Pick != 0 {
				continue
			}
			t := c.v.types[s.ent.Type]
			if t == nil || !t.Credential {
				continue
			}
			if c.parentSymOf(s) == actor {
				out = append(out, s.name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// parentSymOf finds the parent an entity symbol names: through its bind's parent key, or through the event that
// creates it.
func (c *checker) parentSymOf(s *symbol) *symbol {
	t := c.v.types[s.ent.Type]
	if t == nil || t.ParentKey == "" {
		return nil
	}
	for _, b := range s.ent.Bind {
		if b.Key == t.ParentKey {
			if ref := c.erefs[b.Val]; ref != nil {
				return ref.sym
			}
		}
	}
	for _, e := range c.events {
		a := c.v.actions[e.it.Do]
		if a == nil {
			continue
		}
		for _, fv := range e.it.Fields {
			cf := a.Creates[fv.Key]
			if cf == nil || cf.Parent == "" {
				continue
			}
			if ref := c.erefs[fv.Val]; ref == nil || ref.sym != s {
				continue
			}
			for _, pv := range e.it.Fields {
				if pv.Key == cf.Parent {
					if ref := c.erefs[pv.Val]; ref != nil {
						return ref.sym
					}
				}
			}
		}
	}
	return nil
}

// checkFieldValue checks one action field value: a plain value, {one_of}, {by_index} or {prev}.
func (c *checker) checkFieldValue(ctx tctx, f *Field, fv FieldVal, a *Action) {
	file := ctx.sc.file
	n := fv.Val
	if n.Kind == yaml.MappingNode {
		if len(n.Content) == 0 {
			c.errf(TypeValue, file, at(n), "%s: an empty mapping is not a value", fv.Key)
			return
		}
		key := n.Content[0].Value
		switch key {
		case "one_of":
			l := n.Content[1]
			if len(n.Content) != 2 || l.Kind != yaml.SequenceNode || len(l.Content) == 0 {
				c.errf(TypeValue, file, at(n), "%s: one_of needs a non-empty list", fv.Key)
				return
			}
			for _, x := range l.Content {
				c.checkScalar(ctx, f, x, fv.Key)
			}
			if a.Creates[fv.Key] != nil {
				c.errf(TypeValue, file, at(n), "%s names the entity this event creates; it cannot be drawn", fv.Key)
			}
		case "by_index":
			l := n.Content[1]
			if ctx.rep == nil {
				c.errf(TypeValue, file, at(n), "%s: by_index is only defined inside a repeat body", fv.Key)
				return
			}
			if len(n.Content) != 2 || l.Kind != yaml.SequenceNode {
				c.errf(TypeValue, file, at(n), "%s: by_index needs a list", fv.Key)
				return
			}
			_, hi := c.repeatCount(ctx.rep.repSym)
			if len(l.Content) < hi {
				c.errf(TypeValue, file, at(n), "%s: by_index lists %d values, but repeat %q can run %d times", fv.Key, len(l.Content), ctx.rep.rep.Name, hi)
			}
			for _, x := range l.Content {
				c.checkScalar(ctx, f, x, fv.Key)
			}
		case "prev":
			c.checkPrev(ctx, f, fv)
		default:
			c.errf(TypeValue, file, at(n), "%s: expected a value, {one_of}, {by_index} or {prev}, got a mapping with %q", fv.Key, key)
		}
		return
	}
	c.checkScalar(ctx, f, n, fv.Key)
}

func (c *checker) checkPrev(ctx tctx, f *Field, fv FieldVal) {
	file := ctx.sc.file
	n := fv.Val
	var target string
	back := 1
	for _, e := range (&parser{file: file, ds: c.ds}).mapping(n, fv.Key, []string{"prev", "back"}) {
		if e.key == "prev" {
			target = e.v.Value
		} else {
			b, err := atoiStrict(e.v.Value)
			if err != nil || b < 1 {
				c.errf(TypeValue, file, at(e.v), "%s: back must be a whole number of 1 or more, got %q", fv.Key, e.v.Value)
				return
			}
			back = b
		}
	}
	if ctx.rep == nil {
		c.errf(TypeValue, file, at(n), "%s: prev is only defined inside a repeat body", fv.Key)
		return
	}
	if !c.entityTyped(f) {
		c.errf(TypeValue, file, at(n), "%s: prev names an entity, but this field is %s", fv.Key, describeField(f))
		return
	}
	ref := c.erefs[n]
	if ref == nil {
		return
	}
	if ref.sym.kind != symEntity || ref.sym.sc != ctx.rep {
		c.errf(ResolveUnknown, file, at(n), "%s: prev names %q, which is not an entity of this repeat's body", fv.Key, target)
		return
	}
	if t := c.refType(ref); f.Type != "any" && t != f.Type {
		c.errf(TypeValue, file, at(n), "%s: %q is a %s, not a %s", fv.Key, target, t, f.Type)
	}
	// The guard must imply index - back >= 1 for every iteration where the event exists.
	_, hi := c.repeatCount(ctx.rep.repSym)
	for i := 1; i <= min(hi, back); i++ {
		if c.indexAllows(ctx.ev, i) {
			c.errf(ResolveUnknown, file, at(n), "%s: {prev: %s, back: %d} does not exist in iteration %d; guard the event with when: {index: {min: %d}}", fv.Key, target, back, i, back+1)
			return
		}
	}
	c.prevUsers[ctx.rep.repSym] = true
}

// indexAllows reports whether an event's index conditions let it exist in iteration i.
func (c *checker) indexAllows(it *Item, i int) bool {
	if it.When == nil {
		return true
	}
	v, decided := evalIndex(it.When, i)
	return !decided || v
}

// evalIndex evaluates the index part of a condition in iteration i. decided=false when the result depends on
// something other than index.
func evalIndex(cd *Cond, i int) (val, decided bool) {
	switch cd.Kind {
	case condIndex:
		ok := (cd.Min == nil || i >= *cd.Min) && (cd.Max == nil || i <= *cd.Max)
		return ok, true
	case condNot:
		v, d := evalIndex(cd.Sub[0], i)
		return !v, d
	case condAll:
		all := true
		for _, s := range cd.Sub {
			v, d := evalIndex(s, i)
			if d && !v {
				return false, true
			}
			if !d {
				all = false
			}
		}
		return true, all
	case condAny:
		all := true
		for _, s := range cd.Sub {
			v, d := evalIndex(s, i)
			if d && v {
				return true, true
			}
			if !d {
				all = false
			}
		}
		return false, all
	}
	return false, false
}

// checkScalar checks one plain value against a field's type.
func (c *checker) checkScalar(ctx tctx, f *Field, n *yaml.Node, key string) {
	file := ctx.sc.file
	if n.Kind != yaml.ScalarNode {
		c.errf(TypeValue, file, at(n), "%s: expected a single value, got %s", key, kindOf(n))
		return
	}
	if !c.noYAML11(ctx.sc, n) {
		return
	}
	val := n.Value
	// a variable or input of a matching type stands for its value
	if nameRe.MatchString(val) && !c.entityTyped(f) {
		if s := ctx.sc.lookup(val); s != nil && (s.kind == symVar || s.kind == symInput) {
			c.checkVarAsValue(ctx, f, s, n, key)
			return
		}
	}
	bad := func(want string) {
		c.errf(TypeValue, file, at(n), "%s: expected %s, got %q", key, want, val)
	}
	switch {
	case c.entityTyped(f):
		ref := c.erefs[n]
		if ref == nil {
			if c.ds.errors() == 0 {
				c.resolveEntityText(ctx.sc, val, at(n))
			}
			return
		}
		if ref.isSet {
			c.errf(TypeValue, file, at(n), "%s: %q is a set; a field never takes a set (use for_each, a member such as %s[1], or pick)", key, val, val)
			return
		}
		got := c.refType(ref)
		if f.Type == "any" {
			t := c.v.types[got]
			ok := t != nil && ((slices.Contains(f.Kinds, "credential") && t.Credential) || (slices.Contains(f.Kinds, "identity") && t.Actor && got != "person"))
			if !ok {
				bad("a " + strings.Join(f.Kinds, " or "))
			}
			return
		}
		if got != f.Type {
			c.errf(TypeValue, file, at(n), "%s: %q is a %s, but this field takes a %s", key, val, got, f.Type)
		}
	case f.Template != "":
		c.checkNamedValueIn(ctx.sc, f.Template, n, key)
	case len(f.Values) > 0:
		if !slices.Contains(f.Values, val) {
			bad("one of " + strings.Join(f.Values, ", "))
		}
	case f.Type == "int":
		v, err := atoiStrict(val)
		if err != nil {
			bad("a whole number")
		} else if f.Min != nil && v < *f.Min {
			bad(fmt.Sprintf("a whole number of %d or more", *f.Min))
		}
	case f.Type == "bool":
		if n.Tag != "!!bool" {
			bad("true or false")
		}
	case f.Type == "duration":
		if d, err := parseDur(val); err != nil || d.Var != "" {
			bad("a duration such as 1h or 900s")
		}
	case f.Type == "port":
		if v, err := atoiStrict(val); err != nil || v < 1 || v > 65535 {
			bad("a port: a whole number from 1 to 65535")
		}
	case f.Type == "cidr":
		ip, _, err := net.ParseCIDR(val)
		if err != nil || ip.To4() == nil {
			bad("an IPv4 range in CIDR form, such as 10.0.0.0/8")
		}
	case f.Type == "account":
		c.checkNamedValue(ctx.sc, "account", n)
	case f.Type == "person":
		bad("a person")
	}
}

// checkVarAsValue checks a variable or input used as a field value: it must have the field's type, and a string
// variable's values must all be accepted.
func (c *checker) checkVarAsValue(ctx tctx, f *Field, s *symbol, n *yaml.Node, key string) {
	file := ctx.sc.file
	typ := c.symType(s)
	want := f.Type
	if f.Template != "" || len(f.Values) > 0 || want == "cidr" || want == "account" {
		want = "string"
	}
	if want == "port" {
		want = "int"
	}
	if typ != want {
		c.errf(TypeValue, file, at(n), "%s: %q is a %s, but this field takes %s", key, n.Value, describeSym(s), describeField(f))
		return
	}
	if s.kind == symVar && (f.Template != "" || len(f.Values) > 0) {
		for _, o := range s.v.OneOf {
			c.checkScalar(tctx{sc: s.sc}, f, o, key)
		}
	}
}

// checkRegion checks a region against the provider's region list, when it has one. A plain name may stand for a
// string variable or a literal-list item.
func (c *checker) checkRegion(sc *scope, provider string, n *yaml.Node) {
	s := c.v.schemas[provider]
	if s == nil || s.Named["region"] == nil || n.Kind != yaml.ScalarNode {
		return
	}
	if nameRe.MatchString(n.Value) {
		if sym := sc.lookup(n.Value); sym != nil {
			return
		}
	}
	c.checkNamedValueIn(sc, "region", n, "region")
}

func (c *checker) checkNamedValue(sc *scope, list string, n *yaml.Node) {
	c.checkNamedValueIn(sc, list, n, list)
}

func (c *checker) checkNamedValueIn(sc *scope, list string, n *yaml.Node, key string) {
	if n.Kind != yaml.ScalarNode {
		c.errf(TypeValue, sc.file, at(n), "%s: expected a single value, got %s", key, kindOf(n))
		return
	}
	if !c.noYAML11(sc, n) {
		return
	}
	nl := c.v.named[list]
	if nl == nil {
		c.errf(TypeValue, sc.file, at(n), "%s: no named %s values are loaded", key, list)
		return
	}
	if !slices.Contains(nl.Values, n.Value) {
		msg := fmt.Sprintf("%s: %q is not a named %s value; accepted: %s", key, n.Value, list, strings.Join(nl.Values, ", "))
		if strings.HasPrefix(n.Value, "arn:") {
			msg += " (write the short name; the renderer adds the ARN prefix)"
		}
		c.errf(TypeValue, sc.file, at(n), "%s", msg)
	}
}

// typecheckDuration checks a minting event's duration: never below the type's minimum, and at most the chain
// maximum when a session assumes a role.
func (c *checker) typecheckDuration(ctx tctx, a *Action, it *Item) {
	if a.Mints == nil {
		return
	}
	var sess *Field
	if sess = a.Creates[a.Mints.Session]; sess == nil {
		return
	}
	t := c.v.types[sess.Type]
	if t == nil || t.Lifetime == nil {
		return
	}
	var dn *yaml.Node
	for _, fv := range it.Fields {
		if fv.Key == t.Lifetime.Field {
			dn = fv.Val
		}
	}
	lo, hi, ok := c.durationValue(ctx.sc, dn, t.Lifetime.Default)
	if !ok {
		return
	}
	p := it.pos
	if dn != nil {
		p = at(dn)
	}
	if m, err := parseDur(t.Lifetime.Min); err == nil && lo < m.Micros {
		c.errf(TypeValue, ctx.sc.file, p, "event %s: duration %s is below the shortest %s, %s", it.ID, fmtDur(lo), sess.Type, fmtDur(m.Micros))
	}
	if ref := c.erefs[it.Actor]; ref != nil && c.refType(ref) == sess.Type && t.Lifetime.ChainMax != "" {
		if m, err := parseDur(t.Lifetime.ChainMax); err == nil && hi > m.Micros {
			c.errf(TypeValue, ctx.sc.file, p, "event %s: a session that assumes a role (a chain) lasts at most %s; duration %s is longer", it.ID, fmtDur(m.Micros), fmtDur(hi))
		}
	}
}

// durationValue reads a duration field's bounds: a literal, a duration variable or input, or the default.
func (c *checker) durationValue(sc *scope, n *yaml.Node, def string) (int64, int64, bool) {
	if n == nil {
		d, err := parseDur(def)
		return d.Micros, d.Micros, err == nil
	}
	if n.Kind != yaml.ScalarNode {
		return 0, 0, false
	}
	d, err := parseDur(n.Value)
	if err != nil {
		return 0, 0, false
	}
	if d.Var == "" {
		return d.Micros, d.Micros, true
	}
	s := sc.lookup(d.Var)
	if s == nil {
		return 0, 0, false
	}
	switch s.kind {
	case symVar:
		lo, hi, err := durRange(s.v.Range)
		return lo, hi, err == nil
	case symInput:
		if s.arg != nil {
			// the value passed at the use, never the declared range: a fragment adds no semantics
			return c.durationValue(s.arg.sc, s.arg.node, def)
		}
	}
	return 0, 0, false
}

// typecheckArgs checks the values a use passes against the fragment's typed inputs.
func (c *checker) typecheckArgs(u *useInst) {
	for _, in := range u.frag.Inputs {
		a := u.args[in.Name]
		if a == nil {
			continue
		}
		file := a.sc.file
		switch in.Type {
		case "time":
		case "duration":
			lo, hi, ok := c.durationValue(a.sc, a.node, "")
			if !ok {
				c.errf(TypeValue, file, a.pos, "input %q is a duration; give a duration or a duration variable", in.Name)
				continue
			}
			if in.Range != "" {
				rlo, rhi, err := durRange(in.Range)
				if err != nil {
					c.errf(TypeValue, u.frag.Path, in.pos, "input %q: range %q is not a duration range", in.Name, in.Range)
				} else if lo < rlo || hi > rhi {
					c.errf(TypeValue, file, a.pos, "input %q takes %s; %s..%s is outside it", in.Name, in.Range, fmtDur(lo), fmtDur(hi))
				}
			}
		case "int":
			if _, err := atoiStrict(a.node.Value); err != nil {
				if _, _, ok := c.varIntRange(a.sc.lookup(a.node.Value)); !ok {
					c.errf(TypeValue, file, a.pos, "input %q is an int; got %q", in.Name, a.node.Value)
				}
			}
		case "bool":
			if a.node.Value != "true" && a.node.Value != "false" {
				if s := a.sc.lookup(a.node.Value); s == nil || s.kind != symVar || s.v.Type != "bool" {
					c.errf(TypeValue, file, a.pos, "input %q is a bool; got %q", in.Name, a.node.Value)
				}
			}
		case "string":
			c.noYAML11(a.sc, a.node)
		default:
			if _, ok := c.v.types[in.Type]; !ok {
				c.unknownType(&scope{file: u.frag.Path}, in.Type, in.pos)
				continue
			}
			ref := c.resolveEntityText(a.sc, a.node.Value, a.pos)
			if ref == nil {
				continue
			}
			c.erefs[a.node] = ref
			if got := c.refType(ref); got != in.Type {
				c.errf(TypeValue, file, a.pos, "input %q takes a %s; %q is a %s", in.Name, in.Type, a.node.Value, got)
			}
		}
	}
}
