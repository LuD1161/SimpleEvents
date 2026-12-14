package scenario

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

type symKind int

const (
	symVar symKind = iota
	symEntity
	symTime
	symEvent
	symRepeat
	symUse
	symItem
	symInput
)

var symKindName = map[symKind]string{symVar: "variable", symEntity: "entity", symTime: "time", symEvent: "event",
	symRepeat: "repeat", symUse: "fragment use", symItem: "repeat item", symInput: "fragment input"}

// symbol is one declared name.
type symbol struct {
	kind symKind
	name string
	pos  pos
	file string
	sc   *scope // declaring scope

	v   *VarDecl
	ent *EntityDecl
	t   *TimeDecl
	it  *Item // event, repeat or use
	in  *Input
	arg *useArg // an input's value at the use

	body *scope   // a repeat's body scope
	use  *useInst // a fragment use
	rep  *Item    // an item symbol's repeat

	guards []*Cond // conditions an event, repeat or use carries, outermost first (its own when last)
	etype  string  // for a name in an entity namespace: its type
}

// full is how a file writes the symbol: <type>.<name> for an entity, the plain name otherwise.
func (s *symbol) full() string {
	if s.etype != "" {
		return s.etype + "." + s.name
	}
	return s.name
}

// guardKeys are the conjuncts of every guard of a symbol.
func (s *symbol) guardKeys() []string {
	var out []string
	for _, g := range s.guards {
		out = append(out, g.conjuncts()...)
	}
	return out
}

// scope is the namespace of a file's top level, of one repeat body, or of one fragment use.
type scope struct {
	parent *scope
	syms   map[string]*symbol // plain names: variables, times, events, repeats, uses, literal items, plain inputs
	ents   map[string]*symbol // entity names, keyed <type>.<name>
	file   string
	rep    *Item    // a repeat body
	repSym *symbol  // the repeat's symbol
	use    *useInst // a fragment use's top level
	guards []*Cond
	names  map[string]pos // the plain namespace of this file (shared by every scope of the file)
	enames map[string]pos // the entity namespaces of this file, keyed <type>.<name>
	depth  int            // repeat nesting
}

func (s *scope) lookup(name string) *symbol {
	for sc := s; sc != nil; sc = sc.parent {
		if sym, ok := sc.syms[name]; ok {
			return sym
		}
		if sc.use != nil {
			// A fragment's names are private: lookups stop at its top level.
			return nil
		}
	}
	return nil
}

// lookupEnt finds an entity by <type>.<name>, with the same visibility as lookup.
func (s *scope) lookupEnt(key string) *symbol {
	for sc := s; sc != nil; sc = sc.parent {
		if sym, ok := sc.ents[key]; ok {
			return sym
		}
		if sc.use != nil {
			return nil
		}
	}
	return nil
}

// enclosingRepeat returns the innermost repeat body scope at or above s, within the same file instance.
func (s *scope) enclosingRepeat() *scope {
	for sc := s; sc != nil; sc = sc.parent {
		if sc.rep != nil {
			return sc
		}
		if sc.use != nil {
			return nil
		}
	}
	return nil
}

// useInst is one expanded fragment use.
type useInst struct {
	item    *Item
	frag    *File
	sc      *scope
	caller  *scope
	outputs map[string]*symbol // time outputs, by plain name
	entOut  map[string]*symbol // entity outputs, by <type>.<name>
	args    map[string]*useArg
	depth   int
	sym     *symbol
}

// useArg is the value a use passes for one input.
type useArg struct {
	key  string
	pos  pos
	node *yaml.Node
	te   *TimeExpr
	sc   *scope // the caller's scope, where the value's names resolve
}

const maxFragmentDepth = 4

// FragmentReader reads a fragment file by name; the default looks for <name>.fragment.yaml beside the scenario.
type FragmentReader func(name string) (path string, src []byte, err error)

// declare adds a name to a scope and to the file's one namespace.
func (c *checker) declare(sc *scope, s *symbol) {
	s.sc, s.file = sc, sc.file // set even when refused, so later phases can name its file
	if s.name == "" {
		return
	}
	if c.typeRoot(s.name) {
		c.errf(ParseSyntax, sc.file, s.pos, "%s name %q is reserved: person, caller, core and the provider ids begin entity references", symKindName[s.kind], s.name)
		return
	}
	if prev, ok := sc.names[s.name]; ok {
		c.errf(ResolveDuplicate, sc.file, s.pos, "name %q is declared twice; the first is on line %d (variables, times, events, repeats and uses share one namespace)", s.name, prev.line)
		return
	}
	sc.names[s.name] = s.pos
	s.sc, s.file = sc, sc.file
	sc.syms[s.name] = s
}

// typeRoot reports whether a plain name is reserved because entity references begin with it.
func (c *checker) typeRoot(name string) bool {
	return name == "person" || name == "caller" || name == "core" || c.reg.hasProvider(name)
}

// declareEnt adds an entity name to its type's namespace. The same short name may exist under two types.
func (c *checker) declareEnt(sc *scope, s *symbol, typ string) {
	s.sc, s.file = sc, sc.file
	if s.name == "" || typ == "" {
		return
	}
	s.etype = typ
	key := typ + "." + s.name
	if prev, ok := sc.enames[key]; ok {
		c.errf(ResolveDuplicate, sc.file, s.pos, "entity %s is declared twice; the first is on line %d", key, prev.line)
		return
	}
	sc.enames[key] = s.pos
	s.sc, s.file = sc, sc.file
	sc.ents[key] = s
}

func newScope(parent *scope, file string) *scope {
	sc := &scope{parent: parent, syms: map[string]*symbol{}, ents: map[string]*symbol{}, file: file}
	if parent != nil && parent.file == file {
		sc.names = parent.names
		sc.enames = parent.enames
		sc.depth = parent.depth
		sc.guards = parent.guards
	} else {
		sc.names = map[string]pos{}
		sc.enames = map[string]pos{}
	}
	return sc
}

// declareFile declares the top level of a file (or a fragment) in sc.
func (c *checker) declareBody(sc *scope, vars []*VarDecl, ents []*EntityDecl, times []*TimeDecl, items []*Item) {
	for _, v := range vars {
		c.declare(sc, &symbol{kind: symVar, name: v.Name, pos: v.pos, v: v})
	}
	for _, e := range ents {
		c.declareEnt(sc, &symbol{kind: symEntity, name: e.Name, pos: e.pos, ent: e}, e.Type)
	}
	for _, t := range times {
		c.declare(sc, &symbol{kind: symTime, name: t.Name, pos: t.pos, t: t})
	}
	c.declareItems(sc, items, nil)
}

func (c *checker) declareItems(sc *scope, items []*Item, guards []*Cond) {
	for _, it := range items {
		g := slices.Clone(guards)
		if it.When != nil {
			g = append(g, it.When)
		}
		switch it.Kind {
		case itemEvent:
			s := &symbol{kind: symEvent, name: it.ID, pos: it.IDPos, it: it, guards: g}
			c.declare(sc, s)
			c.events = append(c.events, evRef{it: it, sc: sc, sym: s})
		case itemRepeat:
			s := &symbol{kind: symRepeat, name: it.Name, pos: it.pos, it: it, guards: g}
			c.declare(sc, s)
			body := newScope(sc, sc.file)
			body.rep, body.repSym, body.depth = it, s, sc.depth+1
			body.guards = g
			s.body = body
			if sc.depth+1 > 2 {
				c.errf(TypeCond, sc.file, it.pos, "repeats nest at most two deep")
			}
			if it.As != "" {
				item := &symbol{kind: symItem, name: it.As, pos: it.AsPos, rep: it}
				if it.ForEach != nil && it.ForEach.Kind == yaml.ScalarNode {
					// an item of a set is an entity, used as <set's type>.<item>
					c.declareEnt(body, item, c.typeOfRefText(it.ForEach.Value))
				} else {
					c.declare(body, item)
				}
			}
			for _, v := range it.Vars {
				c.declare(body, &symbol{kind: symVar, name: v.Name, pos: v.pos, v: v})
			}
			for _, e := range it.Entities {
				c.declareEnt(body, &symbol{kind: symEntity, name: e.Name, pos: e.pos, ent: e}, e.Type)
			}
			c.repeats = append(c.repeats, s)
			c.declareItems(body, it.Body, g)
		case itemUse:
			s := &symbol{kind: symUse, name: it.As, pos: it.AsPos, it: it, guards: g}
			if it.As == "" {
				c.errf(TypeMissing, sc.file, it.pos, "a fragment use needs as: a name for this use")
			}
			c.declare(sc, s)
			c.instantiate(sc, s, g)
		}
	}
}

// instantiate loads the fragment a use names and declares its names in a private scope.
func (c *checker) instantiate(caller *scope, s *symbol, guards []*Cond) {
	it := s.it
	depth := 1
	chain := []string{it.Use}
	for sc := caller; sc != nil; sc = sc.parent {
		if sc.use != nil {
			depth++
			chain = append(chain, sc.use.frag.Name)
			if sc.use.frag.Name == it.Use {
				c.errf(ResolveFragment, caller.file, it.pos, "fragment %q uses itself (include chain %s)", it.Use, strings.Join(reverse(chain), " -> "))
				return
			}
		}
	}
	if depth > maxFragmentDepth {
		c.errf(ResolveFragment, caller.file, it.pos, "fragments nest %d deep; at most %d are allowed", depth, maxFragmentDepth)
		return
	}
	f := c.loadFragment(it.Use, caller.file, it.pos)
	if f == nil {
		return
	}
	u := &useInst{item: it, frag: f, caller: caller, outputs: map[string]*symbol{}, entOut: map[string]*symbol{}, args: map[string]*useArg{}, depth: depth, sym: s}
	s.use = u
	sc := newScope(caller, f.Path)
	sc.use = u
	sc.guards = guards
	sc.depth = caller.depth
	u.sc = sc
	for _, w := range it.With {
		u.args[w.Key] = &useArg{key: w.Key, pos: w.pos, node: w.Val, sc: caller}
	}
	for _, in := range f.Inputs {
		a := u.args[in.Name]
		if a == nil {
			c.errf(ResolveFragment, caller.file, it.pos, "fragment %q needs input %q (type %s); give it under with:", f.Name, in.Name, in.Type)
			continue
		}
		is := &symbol{kind: symInput, name: in.Name, pos: in.pos, in: in, arg: a}
		if _, ok := c.reg.anyType(in.Type); ok {
			c.declareEnt(sc, is, in.Type)
		} else {
			c.declare(sc, is)
		}
	}
	for _, w := range it.With {
		if !slices.ContainsFunc(f.Inputs, func(in *Input) bool { return in.Name == w.Key }) {
			c.errf(TypeUnknown, caller.file, w.pos, "fragment %q has no input %q", f.Name, w.Key)
		}
	}
	c.declareBody(sc, f.Vars, f.Entities, f.Times, f.Events)
	for _, o := range f.Outputs {
		if o.Entity {
			typ, short := c.splitTyped(o.Inner)
			inner := sc.ents[typ+"."+short]
			if typ == "" || inner == nil {
				c.errf(ResolveUnknown, f.Path, o.pos, "outputs.entities: %q is not an entity of this fragment; write it in full, such as aws.sts.session.s", o.Inner)
				continue
			}
			u.entOut[typ+"."+short] = inner
			continue
		}
		inner := sc.syms[o.Inner]
		if inner == nil || (inner.kind != symTime && inner.kind != symEvent && inner.kind != symRepeat) {
			c.errf(ResolveUnknown, f.Path, o.pos, "outputs.times: %q names %q, which is not a time, an event or a repeat of the fragment", o.Name, o.Inner)
			continue
		}
		u.outputs[o.Name] = inner
	}
	c.uses = append(c.uses, u)
}

func reverse(s []string) []string {
	out := slices.Clone(s)
	slices.Reverse(out)
	return out
}

func (c *checker) loadFragment(name, from string, at pos) *File {
	src, ok := c.fragSrc[name]
	if !ok {
		if !nameRe.MatchString(name) {
			c.errf(ResolveFragment, from, at, "fragment name %q breaks the NAME rule", name)
			return nil
		}
		path, b, err := c.readFragment(name)
		if err != nil {
			c.errf(ResolveFragment, from, at, "fragment %q not found: %v", name, err)
			c.fragSrc[name] = nil
			return nil
		}
		src = &fileInfo{path: path, src: b}
		c.fragSrc[name] = src
		c.files = append(c.files, *src)
	}
	if src == nil {
		c.errf(ResolveFragment, from, at, "fragment %q not found", name)
		return nil
	}
	if len(src.src) > maxFileBytes {
		c.errf(ParseLimit, src.path, pos{1, 1}, "fragment is %d bytes; the limit is %d (256 KiB)", len(src.src), maxFileBytes)
		return nil
	}
	// Parse afresh for each use: every use gets its own nodes, so its resolved references stay its own.
	f := parseFile(src.path, src.src, c.ds)
	if f == nil {
		return nil
	}
	if !f.Fragment {
		c.errf(ResolveFragment, src.path, f.top, "%s is not a fragment: it has no fragment: key", filepath.Base(src.path))
		return nil
	}
	if f.Name != name {
		c.errf(ResolveFragment, src.path, f.NamePos, "the file declares fragment %q, but it is used as %q", f.Name, name)
	}
	return f
}

// ---- reference resolution ----

// resolveName finds a plain name, marking an unknown one S-RESOLVE-001 with a suggestion.
func (c *checker) resolveName(sc *scope, name string, at pos, what string) *symbol {
	if s := sc.lookup(name); s != nil {
		return s
	}
	msg := fmt.Sprintf("%s %q is not declared", what, name)
	if sugg := c.suggest(sc, name); sugg != "" {
		msg += fmt.Sprintf(" (did you mean %q?)", sugg)
	}
	if c.hiddenInBody(name) {
		msg += "; names inside a repeat body are local to it: use the repeat's .first, .last or .end"
	}
	c.errf(ResolveUnknown, sc.file, at, "%s", msg)
	return nil
}

func (c *checker) suggest(sc *scope, name string) string {
	var known []string
	for s := sc; s != nil; s = s.parent {
		for n := range s.syms {
			known = append(known, n)
		}
		if s.use != nil {
			break
		}
	}
	slices.Sort(known)
	return suggestName(name, known)
}

func (c *checker) hiddenInBody(name string) bool {
	for _, r := range c.repeats {
		if _, ok := r.body.syms[name]; ok {
			return true
		}
	}
	return false
}

// requireGuards checks the rule of 3.5: a reference to a conditional node carries the same condition.
func (c *checker) requireGuards(from []string, to *symbol, file string, at pos, what string) {
	if to == nil {
		return
	}
	for _, g := range to.guardKeys() {
		if !slices.Contains(from, g) {
			c.errf(ResolveUnknown, file, at, "%s refers to %s %q, which exists only when %s; guard this with the same condition", what, symKindName[to.kind], to.name, g)
			return
		}
	}
}

// timeTarget is what one ref of a time expression resolves to.
type timeTarget struct {
	kind  string // start, each, time, event, first, last, end, outer_each, expires, input
	sym   *symbol
	outer *scope // for each and outer_each: the repeat body scope whose iteration start it is
}

// resolveRef resolves one time ref in scope sc. eachScope is the repeat body whose iteration start `each` means
// (nil outside any repeat).
func (c *checker) resolveRef(sc *scope, r Ref, at pos, eachScope *scope, guards []string, what string) *timeTarget {
	if n := len(r.Parts); n >= 3 && r.Parts[n-1] == "expires" {
		ref := c.resolveEntityText(sc, strings.Join(r.Parts[:n-1], "."), at)
		if ref == nil {
			return nil
		}
		if ref.isSet || ref.member != 0 {
			c.errf(TypeValue, sc.file, at, "%s: .expires needs one session, not a set", r.String())
			return nil
		}
		return &timeTarget{kind: "expires", sym: ref.sym}
	}
	if len(r.Parts) > 3 {
		c.errf(ParseSyntax, sc.file, at, "ref %q has too many dots", r.String())
		return nil
	}
	head := r.Parts[0]
	if len(r.Parts) == 1 {
		switch head {
		case "start":
			return &timeTarget{kind: "start"}
		case "each":
			if eachScope == nil {
				c.errf(ResolveUnknown, sc.file, at, "each is used outside a repeat; it means the start of the innermost iteration")
				return nil
			}
			return &timeTarget{kind: "each", outer: eachScope}
		}
		s := c.resolveName(sc, head, at, "time")
		if s == nil {
			return nil
		}
		switch s.kind {
		case symTime:
			return &timeTarget{kind: "time", sym: s}
		case symEvent:
			c.requireGuards(guards, s, sc.file, at, what)
			return &timeTarget{kind: "event", sym: s}
		case symInput:
			if s.in.Type != "time" {
				c.errf(TypeValue, sc.file, at, "input %q is a %s, not a time", head, s.in.Type)
				return nil
			}
			return &timeTarget{kind: "input", sym: s}
		}
		c.errf(TypeValue, sc.file, at, "%q is a %s, not a time or an event; use %s.first, .last or .end for a repeat", head, symKindName[s.kind], head)
		return nil
	}
	s := c.resolveName(sc, head, at, "name")
	if s == nil {
		return nil
	}
	rest := r.Parts[1:]
	if s.kind == symUse {
		if s.use == nil {
			return nil
		}
		out := s.use.outputs[rest[0]]
		if out == nil {
			c.errf(ResolveUnknown, sc.file, at, "fragment use %q has no output %q", head, rest[0])
			return nil
		}
		c.requireGuards(guards, s, sc.file, at, what)
		if len(rest) == 1 {
			switch out.kind {
			case symTime:
				return &timeTarget{kind: "time", sym: out}
			case symEvent:
				return &timeTarget{kind: "event", sym: out}
			}
			c.errf(TypeValue, sc.file, at, "output %q of %q is a %s, not a time or an event", rest[0], head, symKindName[out.kind])
			return nil
		}
		s, rest = out, rest[1:]
	}
	if len(rest) != 1 {
		c.errf(ParseSyntax, sc.file, at, "ref %q has too many dots", r.String())
		return nil
	}
	sub := rest[0]
	switch s.kind {
	case symRepeat:
		switch sub {
		case "first", "last", "end":
			c.requireGuards(guards, s, sc.file, at, what)
			return &timeTarget{kind: sub, sym: s}
		case "each":
			for e := eachScope; e != nil; e = e.parent {
				if e.repSym == s {
					return &timeTarget{kind: "each", outer: e}
				}
			}
			c.errf(ResolveUnknown, sc.file, at, "%s.each is used outside the body of repeat %q", head, head)
			return nil
		}
		c.errf(ResolveUnknown, sc.file, at, "repeat %q has no %q; use .first, .last, .end or .each", head, sub)
		return nil
	case symEntity:
		if sub == "expires" {
			c.errf(ResolveUnknown, sc.file, at, "write the session in full: %s.%s.expires", c.symType(s), head)
			return nil
		}
	}
	c.errf(ResolveUnknown, sc.file, at, "%q has no time %q; dotted times are <repeat>.first, .last, .end, .each, <type>.<session>.expires and <use>.<output>", head, sub)
	return nil
}

// shortRe reads the part of an entity reference after its type: a name, and for a set an optional member.
var shortRe = regexp.MustCompile(`^([a-z][a-z0-9_]*)(?:\[(\d+)\]|\.(first|last))?$`)

// entRef is a resolved reference to an entity in a field.
type entRef struct {
	sym    *symbol // entity, item, var (pick 1, entity from) or input
	member int     // 1-based member of a set; -1 = last; 0 = the entity itself
	formed *symbol // the repeat of a formed set, sym is then the body entity
	isSet  bool
}

// resolveEntityText resolves an entity reference. The full form is mandatory: <type>.<name>, with a set member
// as <type>.<name>[2], .first or .last; a fragment use's entity as <use>.<type>.<output>; a repeat's formed set
// as <repeat>.<type>.<entity>. The short name appears only where the entity is declared.
func (c *checker) resolveEntityText(sc *scope, text string, at pos) *entRef {
	var via *symbol
	if head, rest, ok := strings.Cut(text, "."); ok {
		if s := sc.lookup(head); s != nil && (s.kind == symUse || s.kind == symRepeat) {
			via, text = s, rest
		}
	}
	typ, short := c.splitTyped(text)
	if typ == "" {
		msg := fmt.Sprintf("%q is not an entity reference: write the type and the name, such as aws.s3.bucket.b1 or person.alice", text)
		name, _, _ := strings.Cut(text, "[")
		name, _, _ = strings.Cut(name, ".")
		if other := c.entityNamed(sc, name); other != "" && via == nil {
			msg = fmt.Sprintf("%q is not an entity reference: write it in full, such as %s", text, other)
		}
		c.errf(ResolveUnknown, sc.file, at, "%s", msg)
		return nil
	}
	m := shortRe.FindStringSubmatch(short)
	if m == nil {
		c.errf(ResolveUnknown, sc.file, at, "%s.%s: expected a name after the type, with an optional [N], .first or .last", typ, short)
		return nil
	}
	ref := &entRef{}
	key := typ + "." + m[1]
	switch {
	case via == nil:
		ref.sym = sc.lookupEnt(key)
		if ref.sym == nil {
			msg := fmt.Sprintf("entity %s is not declared", key)
			if other := c.entityNamed(sc, m[1]); other != "" {
				msg += fmt.Sprintf(" (did you mean %s?)", other)
			}
			c.errf(ResolveUnknown, sc.file, at, "%s", msg)
			return nil
		}
	case via.kind == symUse:
		if via.use == nil {
			return nil
		}
		ref.sym = via.use.entOut[key]
		if ref.sym == nil {
			c.errf(ResolveUnknown, sc.file, at, "fragment use %q exports no entity %s", via.name, key)
			return nil
		}
	default:
		inner := via.body.ents[key]
		if inner == nil || inner.kind != symEntity {
			c.errf(ResolveUnknown, sc.file, at, "repeat %q declares no entity %s", via.name, key)
			return nil
		}
		ref.sym, ref.formed, ref.isSet = inner, via, true
		c.formedOutside[via] = true
	}
	if ref.sym == nil {
		return nil
	}
	if got := c.symType(ref.sym); got != typ {
		c.errf(TypeValue, sc.file, at, "%s.%s: %q is a %s, not a %s", typ, short, m[1], orDash(got), typ)
		return nil
	}
	switch {
	case m[2] != "":
		ref.member, _ = strconv.Atoi(m[2])
		if ref.member < 1 {
			c.errf(ResolveUnknown, sc.file, at, "set members are counted from 1")
			return nil
		}
	case m[3] == "first":
		ref.member = 1
	case m[3] == "last":
		ref.member = -1
	}
	if ref.member != 0 {
		if ref.formed == nil && !c.isSetSym(ref.sym) {
			c.errf(ResolveUnknown, sc.file, at, "%s.%s: %q is not a set, so it has no members", typ, short, m[1])
			return nil
		}
		ref.isSet = false
	} else if ref.formed == nil {
		ref.isSet = c.isSetSym(ref.sym)
	}
	return ref
}

// entityNamed finds a visible entity with a short name, for the fix in a message.
func (c *checker) entityNamed(sc *scope, name string) string {
	var hits []string
	for s := sc; s != nil; s = s.parent {
		for k, sym := range s.ents {
			if sym.name == name {
				hits = append(hits, k)
			}
		}
		if s.use != nil {
			break
		}
	}
	slices.Sort(hits)
	if len(hits) == 0 {
		return ""
	}
	return hits[0]
}

// typeOfRefText returns the type a reference text names, past an optional scope head.
func (c *checker) typeOfRefText(text string) string {
	if t, _ := c.splitTyped(text); t != "" {
		return t
	}
	if _, rest, ok := strings.Cut(text, "."); ok {
		t, _ := c.splitTyped(rest)
		return t
	}
	return ""
}

// splitTyped splits a reference such as aws.s3.bucket.b1 into its type and the rest; the longest known type wins.
func (c *checker) splitTyped(text string) (string, string) {
	best := ""
	for t := range c.reg.allTypes() {
		if len(t) > len(best) && strings.HasPrefix(text, t+".") {
			best = t
		}
	}
	if best == "" {
		return "", text
	}
	return best, text[len(best)+1:]
}

func (c *checker) isSetSym(s *symbol) bool {
	switch s.kind {
	case symEntity:
		return s.ent.Set != nil || s.ent.Pick > 1
	case symInput:
		return false
	}
	return false
}

func suggestName(name string, known []string) string {
	best, bd := "", 1<<30
	for _, k := range known {
		if d := levenshtein(name, k); d < bd {
			best, bd = k, d
		}
	}
	if bd <= max(2, len(name)/3) {
		return best
	}
	return ""
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
