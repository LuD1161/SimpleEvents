package scenario

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// program is one expansion of a file: fragments and repeats unrolled for one assignment of the sizes (counts and
// set sizes). Variants (condition outcomes) are not unrolled here; the state phase walks them.
type program struct {
	c        *checker
	label    string
	sizes    map[*symbol]int
	nodes    []tnode
	ents     []*xEnt
	evs      []*xEvent
	atoms    []*atom
	groups   []*group
	asserts  []xAssert
	reps     []*xRepeat
	top      *frame
	memo     map[uint64][2]int64
	maxSpan  int64
	minScale float64
	preconds []string
	// filled by the time phase
	order    []int
	touchers [][]int // per entity: the events that touch it
	atomOpts map[int][]int

	pendingAsserts []pendingAssert
	facts          []evFacts
	variantsSeen   []*variantFacts
	assumed        []assumedUse
	variants       int
	localPasses    int
	picks          []*xVar // every pick instance, for Compiled.Resolve
}

// tnode is one time in the simple temporal network: the latest of its anchors (start when none) plus a range.
type tnode struct {
	anchors      []int32
	lo, hi       int64
	depth        int32
	absLo, absHi int64
	done         bool
}

// group is one iteration of a repeat.
type group struct {
	id     int
	parent int // enclosing iteration group, -1 at the top
	rep    *xRepeat
	index  int
	local  bool // checked alone, under the locality rule
}

// atom is one decision a variant fixes: a variable's value, an attribute's start value, a pick membership or an
// inline draw.
type atom struct {
	id     int
	name   string
	domain []string
	group  int      // -1: a file-level variant; else the iteration group it is local to
	v      *VarDecl // the variable it draws, nil for other atoms
}

// xEnt is one entity instance.
type xEnt struct {
	id       int
	sym      *symbol
	typ      *EntityType
	name     string
	bound    bool
	declared bool
	created  bool
	member   int // 1-based member of a set, 0 if not a set
	group    int
	items    []int // iteration groups whose item this entity is
	parent   int
	account  string
	state    string            // start state; "" when only a precondition fixes it
	attrs    map[string]string // start values; "" is open
	attrAtom map[string]int
	frame    *frame
	// a session: the event that mints it, its kind and parent, and its lifetime
	mintEv  int
	kind    string
	expires int
	person  int // for a provider identity: the person its bind ties it to, -1 if none
}

// xEvent is one event instance.
type xEvent struct {
	id      int
	it      *Item
	act     *Action
	fr      *frame
	file    string
	at      int
	actor   int
	service string
	cred    int
	credKey string // the field the credential came from: credential, or a person field such as token
	ident   int    // a person actor's identity in the provider, where the person acts as it; -1 otherwise
	caller  int
	fields  []xField
	guard   []*cexpr
	local   int // the deepest local iteration group its existence depends on, -1 if none
	account string
	desc    string
	durLo   int64
	durHi   int64
}

// xField is one action field of an event: an entity, a value, or a draw among options.
type xField struct {
	key   string
	ent   int
	val   string
	atom  int
	eopts []int
	vopts []string
	n     *yaml.Node
}

type xAssert struct {
	a        *Assert
	file     string
	from, to int
}

// xRepeat is one instance of a repeat.
type xRepeat struct {
	sym    *symbol
	count  int
	starts []int // iteration start nodes
	end    int   // node: the latest event time of the body (-1 until built)
	frames []*frame
	fr     *frame // the frame it is declared in
	formed map[*symbol][]int
	whole  bool
	events []int
}

// frame is the instance of a scope: the top level, one iteration of a repeat, or one fragment use.
type frame struct {
	parent    *frame
	sc        *scope
	ents      map[*symbol][]int
	vars      map[*symbol]*xVar
	times     map[*symbol]int
	reps      map[*symbol]*xRepeat
	item      *symbol
	itemEnt   int
	itemVal   string
	useFrames []*frame
	group     int
	each      int
	index     int
	rep       *xRepeat
	desc      string
	guards    []*cexpr
	localDep  int
	building  map[*symbol]bool
	evIDs     map[*Item]int
}

// xVar is one variable instance.
type xVar struct {
	sym    *symbol
	lo, hi int64 // durations
	size   int   // a size variable's value in this expansion (-1 otherwise)
	atom   int
	pick   []int       // a pick's set members
	pickA  map[int]int // member -> membership atom
	group  int
}

// cexpr is a condition with its names resolved to atoms and entities.
type cexpr struct {
	op   byte // 'a' atom equals val, 'r' attribute read equals val, '!' not, '&' all, '|' any, 'k' constant
	atom int
	val  string
	ent  int
	attr string
	sub  []*cexpr
	k    bool
}

func (p *program) node(anchors []int32, lo, hi int64) int {
	var depth int32
	for _, a := range anchors {
		depth = max(depth, p.nodes[a].depth+1)
	}
	if len(anchors) == 0 {
		depth = 0
	}
	p.nodes = append(p.nodes, tnode{anchors: anchors, lo: lo, hi: hi, depth: depth})
	return len(p.nodes) - 1
}

// ---- size assignments ----

// sizeVars lists the int variables that set a count or a set size; each expansion fixes them.
func (c *checker) sizeVars() []*symbol {
	seen := map[*symbol]bool{}
	var out []*symbol
	add := func(sc *scope, n *yaml.Node) {
		if n == nil || n.Kind != yaml.ScalarNode {
			return
		}
		if _, err := atoiStrict(n.Value); err == nil {
			return
		}
		if s := sc.lookup(n.Value); s != nil && s.kind == symVar && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, sc := range c.allScopes() {
		for _, s := range sc.syms {
			if s.kind == symRepeat {
				add(sc, s.it.Count)
			}
		}
		for _, s := range sc.ents {
			if s.kind == symEntity {
				add(sc, s.ent.Set)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].file != out[j].file {
			return out[i].file < out[j].file
		}
		return out[i].pos.line < out[j].pos.line
	})
	return out
}

// expandAll expands the file once per assignment of its size variables. Sizes are checked at their bounds (a
// range is checked at its ends, design 3.5); a range of one value is one expansion.
func (c *checker) expandAll(f *File) []*program {
	vars := c.sizeVars()
	assigns := []map[*symbol]int{{}}
	for _, v := range vars {
		lo, hi, _ := c.varIntRange(v)
		var next []map[*symbol]int
		for _, a := range assigns {
			for _, val := range uniq(lo, hi) {
				m := map[*symbol]int{}
				for k, x := range a {
					m[k] = x
				}
				m[v] = val
				next = append(next, m)
			}
		}
		assigns = next
	}
	var progs []*program
	for _, a := range assigns {
		p := c.expand(f, a)
		if p == nil {
			return nil
		}
		progs = append(progs, p)
		c.tele.Expansions++
		c.tele.EventsCompiled = max(c.tele.EventsCompiled, len(p.evs))
	}
	return progs
}

func uniq(lo, hi int) []int {
	if lo == hi {
		return []int{lo}
	}
	return []int{lo, hi}
}

func (c *checker) expand(f *File, sizes map[*symbol]int) *program {
	p := &program{c: c, sizes: sizes, memo: map[uint64][2]int64{}}
	var parts []string
	for s, v := range sizes {
		parts = append(parts, fmt.Sprintf("%s=%d", s.name, v))
	}
	sort.Strings(parts)
	p.label = strings.Join(parts, ", ")
	p.nodes = append(p.nodes, tnode{done: true}) // node 0 is start
	top := p.newFrame(nil, c.top, -1)
	p.top = top
	p.declareFrame(top, f.Vars, f.Entities)
	p.expandItems(top, f.Events)
	for _, a := range f.Asserts {
		p.pendingAsserts = append(p.pendingAsserts, pendingAssert{a, top})
	}
	if c.ds.errors() > 0 {
		return nil
	}
	// limits on the expansion
	if len(p.evs) > maxEvents {
		c.errf(ParseLimit, f.Path, f.top, "the largest expansion has %d events; the limit is %d (%s)", len(p.evs), maxEvents, p.label)
		return nil
	}
	if len(p.ents) > maxEntities {
		c.errf(ParseLimit, f.Path, f.top, "the largest expansion has %d entities; the limit is %d (%s)", len(p.ents), maxEntities, p.label)
		return nil
	}
	p.resolveInstances()
	if c.ds.errors() > 0 {
		return nil
	}
	p.buildTimes()
	if c.ds.errors() > 0 {
		return nil
	}
	p.checkLocality()
	if c.ds.errors() > 0 {
		return nil
	}
	return p
}

func (p *program) newFrame(parent *frame, sc *scope, grp int) *frame {
	fr := &frame{parent: parent, sc: sc, ents: map[*symbol][]int{}, vars: map[*symbol]*xVar{}, times: map[*symbol]int{},
		reps: map[*symbol]*xRepeat{}, group: grp, each: -1, itemEnt: -1, building: map[*symbol]bool{}, localDep: -1, evIDs: map[*Item]int{}}
	if parent != nil {
		fr.each, fr.index, fr.desc, fr.guards, fr.localDep = parent.each, parent.index, parent.desc, parent.guards, parent.localDep
		if grp == -1 {
			fr.group = parent.group
		}
	}
	return fr
}

// find returns the frame that holds the instance of a symbol, searching up from fr and into fragment uses.
func (p *program) find(fr *frame, s *symbol) *frame {
	for f := fr; f != nil; f = f.parent {
		if f.sc == s.sc {
			return f
		}
		if hit := p.findUse(f, s); hit != nil {
			return hit
		}
	}
	return nil
}

func (p *program) findUse(f *frame, s *symbol) *frame {
	for _, u := range f.useFrames {
		if u.sc == s.sc {
			return u
		}
		if hit := p.findUse(u, s); hit != nil {
			return hit
		}
	}
	return nil
}

func (p *program) declareFrame(fr *frame, vars []*VarDecl, ents []*EntityDecl) {
	for _, v := range vars {
		s := fr.sc.syms[v.Name]
		if s == nil {
			continue
		}
		xv := &xVar{sym: s, atom: -1, size: -1, group: fr.group}
		if val, ok := p.sizes[s]; ok {
			xv.size = val
		}
		if v.Type == "duration" && v.Range != "" {
			xv.lo, xv.hi, _ = durRange(v.Range)
		}
		fr.vars[s] = xv
	}
	for _, e := range ents {
		s := fr.sc.ents[e.key()]
		if s == nil || e.Pick != 0 {
			continue
		}
		p.instEntity(fr, s)
	}
	// picks need their set's members
	for _, e := range ents {
		s := fr.sc.ents[e.key()]
		if s == nil || e.Pick == 0 {
			continue
		}
		xv := &xVar{sym: s, atom: -1, size: -1, group: fr.group}
		if ref := p.c.erefs[e.node]; ref != nil {
			xv.pick = p.setMembers(fr, ref)
		}
		fr.vars[s] = xv
		p.picks = append(p.picks, xv)
	}
}

func (p *program) instEntity(fr *frame, s *symbol) {
	e := s.ent
	t := p.c.v.types[e.Type]
	if t == nil {
		return
	}
	n := 1
	if e.Set != nil {
		if v, err := atoiStrict(e.Set.Value); err == nil {
			n = v
		} else if vs := fr.sc.lookup(e.Set.Value); vs != nil {
			n = p.sizes[vs]
		}
	}
	var ids []int
	for i := 1; i <= n; i++ {
		x := &xEnt{id: len(p.ents), sym: s, typ: t, bound: e.HasBind, declared: t.Declared, created: !e.HasBind && !t.Declared,
			group: fr.group, parent: -1, person: -1, attrs: map[string]string{}, attrAtom: map[string]int{}, mintEv: -1, expires: -1, frame: fr}
		x.name = s.full()
		if e.Set != nil {
			x.member = i
			x.name = fmt.Sprintf("%s[%d]", s.full(), i)
		}
		if fr.desc != "" {
			x.name += " (" + fr.desc + ")"
		}
		p.ents = append(p.ents, x)
		ids = append(ids, x.id)
	}
	fr.ents[s] = ids
}

// setMembers returns the member instances of a set reference in frame fr.
func (p *program) setMembers(fr *frame, ref *entRef) []int {
	if ref.formed != nil {
		h := p.find(fr, ref.formed)
		if h == nil {
			return nil
		}
		r := h.reps[ref.formed]
		if r == nil {
			return nil
		}
		return r.formed[ref.sym]
	}
	if ref.sym.kind == symEntity && ref.sym.ent.Pick > 0 {
		h := p.find(fr, ref.sym)
		if h == nil || h.vars[ref.sym] == nil {
			return nil
		}
		return h.vars[ref.sym].pick
	}
	h := p.find(fr, ref.sym)
	if h == nil {
		return nil
	}
	return h.ents[ref.sym]
}

func (p *program) expandItems(fr *frame, items []*Item) {
	for _, it := range items {
		switch it.Kind {
		case itemEvent:
			p.addEvent(fr, it)
		case itemRepeat:
			p.expandRepeat(fr, it)
		case itemUse:
			p.expandUse(fr, it)
		}
	}
}

func (p *program) addEvent(fr *frame, it *Item) {
	if it.When != nil && fr.rep != nil {
		if v, decided := evalIndex(it.When, fr.index); decided && !v {
			return // the index guard removes it from this iteration
		}
	}
	a := p.c.actions[it]
	ev := &xEvent{id: len(p.evs), it: it, act: a, fr: fr, file: fr.sc.file, at: -1, actor: -1, cred: -1, caller: -1, ident: -1, local: fr.localDep}
	ev.desc = fmt.Sprintf("event %q", it.ID)
	if fr.desc != "" {
		ev.desc += " (" + fr.desc + ")"
	}
	p.evs = append(p.evs, ev)
	fr.evIDs[it] = ev.id
	for f := fr; f != nil; f = f.parent {
		if f.rep != nil {
			f.rep.events = append(f.rep.events, ev.id)
		}
	}
}

func (p *program) expandRepeat(fr *frame, it *Item) {
	s := fr.sc.syms[it.Name]
	if s == nil {
		return
	}
	r := &xRepeat{sym: s, end: -1, fr: fr, formed: map[*symbol][]int{}}
	r.whole = p.c.prevUsers[s] || p.c.formedOutside[s]
	fr.reps[s] = r
	p.reps = append(p.reps, r)
	var members []int
	var values []string
	if it.Count != nil {
		if v, err := atoiStrict(it.Count.Value); err == nil {
			r.count = v
		} else if vs := fr.sc.lookup(it.Count.Value); vs != nil {
			r.count = p.sizes[vs]
		}
	} else if it.ForEach.Kind == yaml.SequenceNode {
		for _, x := range it.ForEach.Content {
			values = append(values, x.Value)
		}
		r.count = len(values)
	} else if ref := p.c.erefs[it.ForEach]; ref != nil {
		members = p.setMembers(fr, ref)
		if members == nil && ref.formed != nil {
			p.c.errf(ResolveUnknown, fr.sc.file, at(it.ForEach), "repeat %q walks %q, a set formed by a repeat that is expanded later; put that repeat first", it.Name, it.ForEach.Value)
			return
		}
		r.count = len(members)
	}
	if r.count > maxIterations {
		p.c.errf(ParseLimit, fr.sc.file, it.pos, "repeat %q runs %d iterations; the limit is %d", it.Name, r.count, maxIterations)
		return
	}
	// A repeat whose count is a per-iteration variable makes its events depend on that iteration.
	localDep := fr.localDep
	if it.Count != nil {
		if vs := fr.sc.lookup(it.Count.Value); vs != nil && vs.kind == symVar && vs.sc.rep != nil && fr.group >= 0 {
			localDep = fr.group
		}
	}
	var guards []*cexpr
	if it.When != nil {
		guards = append(slices.Clone(fr.guards), p.cond(fr, it.When))
	} else {
		guards = fr.guards
	}
	for i := 1; i <= r.count; i++ {
		g := &group{id: len(p.groups), parent: fr.group, rep: r, index: i, local: !r.whole}
		p.groups = append(p.groups, g)
		ifr := p.newFrame(fr, s.body, g.id)
		ifr.group, ifr.index, ifr.rep, ifr.guards, ifr.localDep = g.id, i, r, guards, localDep
		ifr.desc = fmt.Sprintf("iteration %d of %q", i, it.Name)
		if fr.desc != "" {
			ifr.desc += ", " + fr.desc
		}
		ifr.each = -1 // filled by buildTimes
		if it.As != "" {
			ifr.item = s.body.syms[it.As]
			if ifr.item == nil {
				ifr.item = s.body.ents[p.c.typeOfRefText(it.ForEach.Value)+"."+it.As]
			}
			if members != nil {
				ifr.itemEnt = members[i-1]
				p.ents[members[i-1]].items = append(p.ents[members[i-1]].items, g.id)
			} else if values != nil {
				ifr.itemVal = values[i-1]
			}
		}
		r.frames = append(r.frames, ifr)
		p.declareFrame(ifr, it.Vars, it.Entities)
		for _, e := range it.Entities {
			if es := s.body.ents[e.key()]; es != nil && e.Pick == 0 {
				r.formed[es] = append(r.formed[es], ifr.ents[es]...)
			}
		}
		p.expandItems(ifr, it.Body)
	}
}

func (p *program) expandUse(fr *frame, it *Item) {
	s := fr.sc.syms[it.As]
	if s == nil || s.use == nil || s.use.frag == nil {
		return
	}
	u := s.use
	ufr := p.newFrame(fr, u.sc, -1)
	if it.When != nil {
		ufr.guards = append(slices.Clone(fr.guards), p.cond(fr, it.When))
	}
	fr.useFrames = append(fr.useFrames, ufr)
	// inputs: an entity input stands for the caller's instance
	for _, in := range u.frag.Inputs {
		is := u.sc.ents[in.Type+"."+in.Name]
		a := u.args[in.Name]
		if is == nil || a == nil {
			continue
		}
		if _, ok := p.c.v.types[in.Type]; ok {
			if ref := p.c.erefs[a.node]; ref != nil {
				ufr.ents[is] = []int{p.entOf(fr, ref)}
			}
		}
	}
	p.declareFrame(ufr, u.frag.Vars, u.frag.Entities)
	p.expandItems(ufr, u.frag.Events)
	for _, a := range u.frag.Asserts {
		p.pendingAsserts = append(p.pendingAsserts, pendingAssert{a, ufr})
	}
}

// entOf resolves a single-entity reference in frame fr; -1 if it names a choice (see choiceOf).
func (p *program) entOf(fr *frame, ref *entRef) int {
	s := ref.sym
	switch s.kind {
	case symItem:
		h := p.find(fr, s)
		if h == nil {
			return -1
		}
		return h.itemEnt
	case symInput:
		h := p.find(fr, s)
		if h == nil {
			return -1
		}
		if ids := h.ents[s]; len(ids) > 0 {
			return ids[0]
		}
		return -1
	case symEntity:
		if s.ent.Pick > 0 {
			return -1
		}
	}
	var ids []int
	if ref.formed != nil {
		ids = p.setMembers(fr, ref)
	} else {
		h := p.find(fr, s)
		if h == nil {
			return -1
		}
		ids = h.ents[s]
	}
	if len(ids) == 0 {
		return -1
	}
	switch {
	case ref.member == -1:
		return ids[len(ids)-1]
	case ref.member > 0:
		if ref.member > len(ids) {
			return -2
		}
		return ids[ref.member-1]
	}
	return ids[0]
}

// ---- instances: binds, parents, fields and conditions ----

func (p *program) resolveInstances() {
	c := p.c
	for _, x := range p.ents {
		p.resolveEntity(x)
	}
	for _, ev := range p.evs {
		p.resolveEvent(ev)
	}
	_ = c
}

func (p *program) resolveEntity(x *xEnt) {
	c := p.c
	e := x.sym.ent
	t := x.typ
	x.account = "prod"
	for k, n := range e.Keys {
		if k == "account" {
			x.account = n.Value
		}
	}
	pinnedState := ""
	for _, b := range e.Bind {
		if b.Key == "account" && b.Val.Kind == yaml.ScalarNode {
			x.account = b.Val.Value
		}
		if b.Key == t.ParentKey {
			if ref := c.erefs[b.Val]; ref != nil {
				x.parent = p.entOf(x.frame, ref)
			}
		}
		if m := t.StateBinds[b.Key]; m != nil && b.Val.Kind == yaml.ScalarNode {
			if st, ok := m[b.Val.Value]; ok {
				pinnedState = st
			} else if st, ok := m["*"]; ok {
				pinnedState = st
			}
			if pinnedState == "*" {
				pinnedState = b.Val.Value
			}
		}
		if s := c.v.schemas[t.provider]; s != nil && s.Identity != nil && s.Identity.Type == t.name && b.Key == s.Identity.PersonKey {
			if ref := c.erefs[b.Val]; ref != nil {
				x.person = p.entOf(x.frame, ref)
			}
		}
		if _, ok := t.Attributes[b.Key]; ok && b.Val.Kind == yaml.ScalarNode {
			x.attrs[b.Key] = b.Val.Value
		}
	}
	switch {
	case x.declared:
		x.state = t.Live[0]
	case x.created:
		x.state = absentState
		for a, at := range t.Attributes {
			x.attrs[a] = at.WhenCreated
		}
	default:
		x.state = pinnedState
		if x.state == "" {
			x.state = t.BoundState
		}
		if x.state == "" {
			x.state = t.Live[0]
			p.preconds = append(p.preconds, fmt.Sprintf("%s is in state %s when the incident starts (its bind pins no state)", x.name, x.state))
		}
	}
	if x.parent >= 0 && x.parent < len(p.ents) {
		if pe := p.ents[x.parent]; pe.account != "" && !hasKey(e.Bind, "account") {
			x.account = pe.account
		}
	}
}

func hasKey(b []BindKV, k string) bool {
	for _, kv := range b {
		if kv.Key == k {
			return true
		}
	}
	return false
}

const absentState = "absent"

func (p *program) resolveEvent(ev *xEvent) {
	c := p.c
	it, fr := ev.it, ev.fr
	single := func(n *yaml.Node, what string) int {
		if n == nil {
			return -1
		}
		ref := c.erefs[n]
		if ref == nil {
			return -1
		}
		id := p.entOf(fr, ref)
		if id == -2 {
			c.errf(ResolveUnknown, ev.file, at(n), "%s %q: position %d is above the smallest possible size of the set", what, n.Value, ref.member)
			return -1
		}
		if id == -1 && ref.sym.kind == symEntity && ref.sym.ent.Pick == 1 {
			// an entity drawn from a set: a choice decided per variant
			return p.choiceAtom(fr, ref.sym)
		}
		return id
	}
	if it.Actor != nil {
		if it.Actor.Kind == yaml.MappingNode {
			if v, ok := lookup(it.Actor, "service"); ok {
				ev.service = v.Value
			}
		} else {
			ev.actor = single(it.Actor, "actor")
		}
	}
	ev.cred = single(it.Common["credential"], "credential")
	ev.credKey = "credential"
	ev.caller = single(it.Common["caller"], "caller")
	ev.account = ""
	if n := it.Common["account"]; n != nil {
		ev.account = n.Value
	}
	for _, fv := range it.Fields {
		xf := xField{key: fv.Key, ent: -1, atom: -1, n: fv.Val}
		f := fieldSpec(ev.act, fv.Key)
		if f == nil {
			if sch := c.v.schemas[ev.act.provider]; sch != nil {
				f = sch.PersonFields[fv.Key]
			}
		}
		typed := f != nil && c.entityTyped(f)
		n := fv.Val
		switch {
		case n.Kind == yaml.ScalarNode && typed:
			xf.ent = single(n, fv.Key)
			if xf.ent < -2 {
				xf.atom, xf.ent = -xf.ent-10, -1
				xf.eopts = p.atomOpts[xf.atom]
			}
		case n.Kind == yaml.ScalarNode:
			xf.val = n.Value
			if nameRe.MatchString(n.Value) {
				if s := fr.sc.lookup(n.Value); s != nil && (s.kind == symVar || s.kind == symInput) {
					xf.val = p.valueOfVar(fr, s, &xf, fv, ev.act)
				}
			}
		case n.Kind == yaml.MappingNode && len(n.Content) >= 2:
			switch n.Content[0].Value {
			case "one_of":
				opts := n.Content[1].Content
				if typed {
					for _, o := range opts {
						if ref := c.erefs[o]; ref != nil {
							xf.eopts = append(xf.eopts, p.entOf(fr, ref))
						}
					}
				} else {
					for _, o := range opts {
						xf.vopts = append(xf.vopts, o.Value)
					}
				}
				switch {
				case p.fieldRead(ev.act, fv.Key, typed):
					dom := make([]string, max(len(xf.eopts), len(xf.vopts)))
					for i := range dom {
						if typed {
							dom[i] = strconv.Itoa(i)
						} else {
							dom[i] = xf.vopts[i]
						}
					}
					xf.atom = p.newAtom(fmt.Sprintf("%s.%s of %s", it.ID, fv.Key, ev.desc), dom, p.localGroup(fr))
				case typed:
					xf.ent = xf.eopts[0]
				default:
					xf.val = xf.vopts[0]
				}
			case "by_index":
				l := n.Content[1].Content
				if fr.index >= 1 && fr.index <= len(l) {
					x := l[fr.index-1]
					if typed {
						if ref := c.erefs[x]; ref != nil {
							xf.ent = p.entOf(fr, ref)
						} else if ref := c.resolveEntityText(fr.sc, x.Value, at(x)); ref != nil {
							xf.ent = p.entOf(fr, ref)
						}
					} else {
						xf.val = x.Value
					}
				}
			case "prev":
				xf.ent = p.prevOf(ev, n)
			}
		}
		ev.fields = append(ev.fields, xf)
	}
	// A person signs with a credential given in a person field (GitHub's token): it is the event's credential,
	// checked like one, and it must belong to the person's identity in that provider.
	if ev.cred < 0 && ev.actor >= 0 && p.ents[ev.actor].typ.name == "person" {
		if s := c.v.schemas[ev.act.provider]; s != nil {
			for _, xf := range ev.fields {
				if pf := s.PersonFields[xf.key]; pf != nil && xf.ent >= 0 && p.ents[xf.ent].typ.Credential {
					ev.cred, ev.credKey = xf.ent, xf.key
				}
			}
		}
	}
	// Where a person acts as their identity (person_acts_as), that identity must be live: it signs too. With
	// none declared, a live one is a derived precondition for the binder.
	if ev.actor >= 0 && p.ents[ev.actor].typ.name == "person" {
		if s := c.v.schemas[ev.act.provider]; s != nil && s.Identity != nil && s.Identity.PersonActsAs {
			var mine []string
			for _, x := range p.ents {
				if x.typ.name == s.Identity.Type && x.person == ev.actor {
					mine = append(mine, x.name)
					if ev.ident < 0 {
						ev.ident = x.id
					}
				}
			}
			if n := it.Common["as"]; n != nil {
				// the file names the identity: it must be one of this person's
				ev.ident = single(n, "as")
				if ev.ident >= 0 && p.ents[ev.ident].person != ev.actor {
					c.errf(StateOwner, ev.file, at(n), "%s: as: %s is not an identity of %s", ev.desc, p.ents[ev.ident].name, p.ents[ev.actor].name)
				}
			} else if len(mine) > 1 {
				c.errf(TypeMissing, ev.file, it.pos, "%s: %s has %d identities in %s (%s); name the one that acts with as:, such as as: %s",
					ev.desc, p.ents[ev.actor].name, len(mine), ev.act.provider, strings.Join(mine, ", "), mine[0])
			}
			if ev.ident < 0 {
				p.preconds = append(p.preconds, fmt.Sprintf("%s has a live %s when %s happens (the person acts as it)", p.ents[ev.actor].name, s.Identity.Type, ev.desc))
			}
		}
	}
	// account for visibility: the first entity field with an account, else the explicit account, else prod
	if ev.account == "" {
		for _, xf := range ev.fields {
			if xf.ent >= 0 && p.ents[xf.ent].account != "" && p.ents[xf.ent].typ.provider == ev.act.provider {
				ev.account = p.ents[xf.ent].account
				break
			}
		}
	}
	if ev.account == "" {
		ev.account = "prod"
	}
	// guards
	ev.guard = slices.Clone(fr.guards)
	if it.When != nil {
		ev.guard = append(ev.guard, p.cond(fr, it.When))
	}
	for _, g := range ev.guard {
		for _, a := range atomsOf(g) {
			if gr := p.atoms[a].group; gr >= 0 && p.deeper(gr, ev.local) {
				ev.local = gr
			}
		}
	}
	// a minting event gives its session a kind, a parent and a lifetime
	if m := ev.act.Mints; m != nil {
		for _, xf := range ev.fields {
			if xf.key != m.Session || xf.ent < 0 {
				continue
			}
			s := p.ents[xf.ent]
			s.kind = m.Kind
			if s.mintEv >= 0 {
				continue // created twice: the state phase reports it
			}
			s.mintEv = ev.id
			if m.Parent == "actor" {
				s.parent = ev.actor
			} else {
				for _, pf := range ev.fields {
					if pf.key == m.Parent {
						s.parent = pf.ent
					}
				}
			}
			if lt := s.typ.Lifetime; lt != nil {
				var dn *yaml.Node
				for _, pf := range it.Fields {
					if pf.Key == lt.Field {
						dn = pf.Val
					}
				}
				ev.durLo, ev.durHi, _ = c.durationValue(fr.sc, dn, lt.Default)
			}
		}
	}
	// a created entity takes its parent from the field the action names
	for key, cf := range ev.act.Creates {
		if cf.Parent == "" {
			continue
		}
		var child, par = -1, -1
		for _, xf := range ev.fields {
			if xf.key == key {
				child = xf.ent
			}
			if xf.key == cf.Parent {
				par = xf.ent
			}
		}
		if child >= 0 && par >= 0 && p.ents[child].parent < 0 {
			p.ents[child].parent = par
		}
	}
}

func fieldSpec(a *Action, key string) *Field {
	if a == nil {
		return nil
	}
	if f := a.Fields[key]; f != nil {
		return f
	}
	return a.Creates[key]
}

// fieldRead reports whether a rule reads a field's value, so that a draw for it adds variants.
func (p *program) fieldRead(a *Action, key string, typed bool) bool {
	if typed {
		return true
	}
	for _, d := range a.DeniedWhen {
		if _, ok := d.Field[key]; ok {
			return true
		}
	}
	for _, t := range a.Transitions {
		if _, ok := t.When[key]; ok {
			return true
		}
	}
	for _, s := range a.Sets {
		if _, ok := s.When[key]; ok || s.Value == "$"+key {
			return true
		}
	}
	return false
}

func (p *program) valueOfVar(fr *frame, s *symbol, xf *xField, fv FieldVal, act *Action) string {
	if s.kind == symInput {
		if s.arg != nil && s.arg.node != nil {
			return s.arg.node.Value
		}
		return ""
	}
	h := p.find(fr, s)
	if h == nil {
		return ""
	}
	xv := h.vars[s]
	if xv.size >= 0 {
		return strconv.Itoa(xv.size)
	}
	dom := p.c.varDomain(s)
	if len(dom) == 0 {
		return s.v.Range
	}
	if p.fieldRead(act, fv.Key, false) {
		xf.atom = p.varAtom(h, xv)
		xf.vopts = dom
	}
	return dom[0]
}

// prevOf resolves {prev: v, back: N}: the same body entity N iterations back.
func (p *program) prevOf(ev *xEvent, n *yaml.Node) int {
	ref := p.c.erefs[n]
	fr := ev.fr
	if ref == nil || fr.rep == nil {
		return -1
	}
	back := 1
	if b, ok := lookup(n, "back"); ok {
		back, _ = atoiStrict(b.Value)
	}
	i := fr.index - back
	if i < 1 || i > len(fr.rep.frames) {
		return -1
	}
	if ids := fr.rep.frames[i-1].ents[ref.sym]; len(ids) > 0 {
		return ids[0]
	}
	return -1
}

// choiceAtom returns the field encoding (-10 - atom) of an entity drawn from a set by a pick variable.
func (p *program) choiceAtom(fr *frame, s *symbol) int {
	h := p.find(fr, s)
	if h == nil {
		return -1
	}
	xv := h.vars[s]
	if len(xv.pick) == 1 {
		return xv.pick[0]
	}
	if xv.atom < 0 {
		dom := make([]string, len(xv.pick))
		for i := range dom {
			dom[i] = strconv.Itoa(i)
		}
		xv.atom = p.newAtom(fmt.Sprintf("%s (a draw from %s)", s.full(), s.ent.From), dom, p.localGroup(h))
		if p.atomOpts == nil {
			p.atomOpts = map[int][]int{}
		}
		p.atomOpts[xv.atom] = xv.pick
	}
	return -10 - xv.atom
}

// localGroup returns the iteration group whose atoms are local in fr, or -1.
func (p *program) localGroup(fr *frame) int {
	if fr.group >= 0 && p.groups[fr.group].local {
		return fr.group
	}
	return -1
}

// deeper reports whether group a lies inside group b (or b is -1).
func (p *program) deeper(a, b int) bool {
	if b < 0 {
		return true
	}
	for g := a; g >= 0; g = p.groups[g].parent {
		if g == b {
			return a != b
		}
	}
	return false
}

func (p *program) newAtom(name string, dom []string, grp int) int {
	p.atoms = append(p.atoms, &atom{id: len(p.atoms), name: name, domain: dom, group: grp})
	return len(p.atoms) - 1
}

func (p *program) varAtom(h *frame, xv *xVar) int {
	if xv.atom < 0 {
		name := xv.sym.name
		if h.desc != "" {
			name += " (" + h.desc + ")"
		}
		xv.atom = p.newAtom(name, p.c.varDomain(xv.sym), p.localGroup(h))
		p.atoms[xv.atom].v = xv.sym.v
	}
	return xv.atom
}

// cond resolves a condition in frame fr.
func (p *program) cond(fr *frame, cd *Cond) *cexpr {
	c := p.c
	switch cd.Kind {
	case condVar, condIs:
		s := fr.sc.lookup(cd.Var)
		h := p.find(fr, s)
		if s == nil || h == nil {
			return &cexpr{op: 'k', k: false}
		}
		xv := h.vars[s]
		want := "true"
		if cd.Kind == condIs {
			want = cd.Is.Value
		}
		if xv.size >= 0 {
			return &cexpr{op: 'k', k: strconv.Itoa(xv.size) == want}
		}
		return &cexpr{op: 'a', atom: p.varAtom(h, xv), val: want}
	case condAttr:
		ref := c.crefs[cd]
		if ref == nil {
			return &cexpr{op: 'k', k: false}
		}
		id := p.entOf(fr, ref)
		if id < 0 {
			return &cexpr{op: 'k', k: false}
		}
		x := p.ents[id]
		if x.attrs[cd.Attr] == "" {
			if _, ok := x.attrAtom[cd.Attr]; !ok {
				grp := -1
				if lg := p.localGroup(fr); lg >= 0 && (x.group == lg || slices.Contains(x.items, lg) || p.deeper(x.group, lg)) {
					grp = lg
				}
				x.attrAtom[cd.Attr] = p.newAtom(fmt.Sprintf("%s.%s at the start", x.name, cd.Attr), x.typ.Attributes[cd.Attr].Values, grp)
			} else if a := p.atoms[x.attrAtom[cd.Attr]]; a.group >= 0 && a.group != p.localGroup(fr) {
				a.group = -1 // read from two iterations: a file-level variant
			}
		}
		return &cexpr{op: 'r', ent: id, attr: cd.Attr, val: cd.Is.Value}
	case condItem:
		ref, pref := c.crefs[cd], c.inRefs[cd]
		if ref == nil || pref == nil {
			return &cexpr{op: 'k', k: false}
		}
		item, pick := ref.sym, pref.sym
		ih, ph := p.find(fr, item), p.find(fr, pick)
		if ih == nil || ph == nil {
			return &cexpr{op: 'k', k: false}
		}
		xv := ph.vars[pick]
		if xv == nil {
			return &cexpr{op: 'k', k: false}
		}
		m := ih.itemEnt
		if xv.pickA == nil {
			xv.pickA = map[int]int{}
		}
		a, ok := xv.pickA[m]
		if !ok {
			name := fmt.Sprintf("%s in %s", p.ents[max(m, 0)].name, pick.full())
			a = p.newAtom(name, []string{"true", "false"}, p.localGroup(ih))
			xv.pickA[m] = a
		}
		return &cexpr{op: 'a', atom: a, val: "true"}
	case condIndex:
		v, _ := evalIndex(cd, fr.index)
		return &cexpr{op: 'k', k: v}
	case condNot:
		return &cexpr{op: '!', sub: []*cexpr{p.cond(fr, cd.Sub[0])}}
	}
	out := &cexpr{op: '&'}
	if cd.Kind == condAny {
		out.op = '|'
	}
	for _, s := range cd.Sub {
		out.sub = append(out.sub, p.cond(fr, s))
	}
	_ = c
	return out
}

func atomsOf(e *cexpr) []int {
	var out []int
	var walk func(*cexpr)
	walk = func(e *cexpr) {
		if e.op == 'a' {
			out = append(out, e.atom)
		}
		for _, s := range e.sub {
			walk(s)
		}
	}
	walk(e)
	return out
}
