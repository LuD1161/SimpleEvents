package scenario

import (
	"fmt"
	"slices"
)

// buildTimes builds the simple temporal network of one expansion: a node per named time, event time, iteration
// start, repeat end and session expiry. Every node is the latest of its anchors plus a range, so the bounds of
// any difference follow from the definitions alone (design 5.1).
func (p *program) buildTimes(f *File) {
	for _, r := range p.reps {
		p.repStarts(r)
	}
	for _, ev := range p.evs {
		p.evNode(ev)
	}
	for _, r := range p.reps {
		p.endNode(r)
	}
	for _, pa := range p.pendingAsserts {
		from := p.timeNode(pa.fr, pa.a.From)
		to := p.timeNode(pa.fr, pa.a.To)
		if from >= 0 && to >= 0 {
			p.asserts = append(p.asserts, xAssert{a: pa.a, file: pa.fr.sc.file, from: from, to: to})
		}
	}
	for _, x := range p.ents {
		if x.mintEv >= 0 && x.typ.Lifetime != nil {
			p.expiresNode(x)
		}
	}
}

type pendingAssert struct {
	a  *Assert
	fr *frame
}

func (p *program) evNode(ev *xEvent) int {
	if ev.at >= 0 {
		return ev.at
	}
	if ev.at == -2 {
		p.c.errf(ResolveDuplicate, ev.file, ev.it.pos, "%s: its time depends on itself", ev.desc)
		return 0
	}
	ev.at = -2
	n := p.timeNode(ev.fr, ev.it.At)
	if n < 0 {
		n = 0
	}
	ev.at = n
	return n
}

// repStarts builds the iteration starts of a repeat: first, then first plus the gap per iteration, or first plus
// its own spread draw for each.
func (p *program) repStarts(r *xRepeat) []int {
	if r.starts != nil || r.count == 0 {
		return r.starts
	}
	it := r.sym.it
	fr := r.fr
	var first int
	if it.First != nil {
		first = p.timeNode(fr, it.First)
	} else {
		first = max(p.eachOf(fr), 0)
	}
	if first < 0 {
		first = 0
	}
	starts := make([]int, r.count)
	for i := range starts {
		switch {
		case i == 0 && it.Spread == nil:
			starts[i] = first
		case it.Spread != nil:
			lo, hi := p.spanBounds(fr, it.Spread.Span)
			starts[i] = p.node([]int32{int32(first)}, lo, hi)
		default:
			lo, hi := p.spanBounds(fr, it.Gap.Span)
			starts[i] = p.node([]int32{int32(starts[i-1])}, lo, hi)
		}
	}
	r.starts = starts
	for i, ifr := range r.frames {
		ifr.each = starts[i]
		p.setEach(ifr, starts[i])
	}
	return starts
}

// setEach propagates an iteration start to the fragment uses inside the iteration.
func (p *program) setEach(fr *frame, n int) {
	for _, u := range fr.useFrames {
		u.each = n
		p.setEach(u, n)
	}
}

func (p *program) eachOf(fr *frame) int {
	for f := fr; f != nil; f = f.parent {
		if f.rep != nil {
			p.repStarts(f.rep)
			return f.each
		}
	}
	return -1
}

func (p *program) endNode(r *xRepeat) int {
	if r.end >= 0 {
		return r.end
	}
	starts := p.repStarts(r)
	var anchors []int32
	for _, id := range r.events {
		anchors = append(anchors, int32(p.evNode(p.evs[id])))
	}
	if len(anchors) == 0 && len(starts) > 0 {
		anchors = []int32{int32(starts[len(starts)-1])}
	}
	if len(anchors) == 1 {
		r.end = int(anchors[0])
	} else {
		r.end = p.node(anchors, 0, 0)
	}
	return r.end
}

func (p *program) expiresNode(x *xEnt) int {
	if x.expires >= 0 {
		return x.expires
	}
	ev := p.evs[x.mintEv]
	x.expires = p.node([]int32{int32(p.evNode(ev))}, ev.durLo, ev.durHi)
	return x.expires
}

func (p *program) spanBounds(fr *frame, sp Span) (int64, int64) {
	lo, _ := p.durBounds(fr, sp.Lo)
	_, hi := p.durBounds(fr, sp.Hi)
	return lo, hi
}

func (p *program) durBounds(fr *frame, d Dur) (int64, int64) {
	if d.Var == "" {
		return d.Micros, d.Micros
	}
	s := fr.sc.lookup(d.Var)
	if s == nil {
		return 0, 0
	}
	if s.kind == symInput {
		lo, hi, _ := p.c.durationValue(s.sc, s.arg.node, "0s")
		if s.in.Range != "" {
			if a, b, err := durRange(s.in.Range); err == nil {
				lo, hi = max(lo, a), min(hi, b)
			}
		}
		return lo, hi
	}
	h := p.find(fr, s)
	if h == nil || h.vars[s] == nil {
		return 0, 0
	}
	return h.vars[s].lo, h.vars[s].hi
}

// timeNode builds the node of a time expression evaluated in frame fr.
func (p *program) timeNode(fr *frame, te *TimeExpr) int {
	if te == nil {
		return -1
	}
	targets := p.c.trefs[te]
	var anchors []int32
	for _, t := range targets {
		if t == nil {
			return -1
		}
		n := p.targetNode(fr, t, te)
		if n < 0 {
			return -1
		}
		anchors = append(anchors, int32(n))
	}
	base := int(anchors[0])
	if len(anchors) > 1 {
		base = p.node(anchors, 0, 0)
	}
	var lo, hi int64
	for _, sp := range te.Spans {
		a, b := p.spanBounds(fr, sp)
		lo += a
		hi += b
	}
	if lo == 0 && hi == 0 {
		return base
	}
	return p.node([]int32{int32(base)}, lo, hi)
}

func (p *program) targetNode(fr *frame, t *timeTarget, te *TimeExpr) int {
	switch t.kind {
	case "start":
		return 0
	case "each":
		for f := fr; f != nil; f = f.parent {
			if f.sc == t.outer && f.rep != nil {
				p.repStarts(f.rep)
				return f.each
			}
		}
		return p.eachOf(fr)
	case "time":
		h := p.find(fr, t.sym)
		if h == nil {
			return -1
		}
		if n, ok := h.times[t.sym]; ok {
			return n
		}
		if h.building[t.sym] {
			p.c.errf(ResolveDuplicate, h.sc.file, t.sym.pos, "time %q depends on itself", t.sym.name)
			return -1
		}
		h.building[t.sym] = true
		n := p.timeNode(h, t.sym.t.Expr)
		h.times[t.sym] = n
		return n
	case "event":
		h := p.find(fr, t.sym)
		if h == nil {
			return -1
		}
		id, ok := h.evIDs[t.sym.it]
		if !ok {
			p.c.errf(ResolveUnknown, fr.sc.file, te.pos, "event %q does not exist in %s: its index guard removes it", t.sym.name, h.desc)
			return -1
		}
		return p.evNode(p.evs[id])
	case "first", "last", "end":
		h := p.find(fr, t.sym)
		if h == nil || h.reps[t.sym] == nil {
			return -1
		}
		r := h.reps[t.sym]
		st := p.repStarts(r)
		if len(st) == 0 {
			return -1
		}
		switch t.kind {
		case "first":
			return st[0]
		case "last":
			return st[len(st)-1]
		}
		return p.endNode(r)
	case "expires":
		h := p.find(fr, t.sym)
		if h == nil || len(h.ents[t.sym]) == 0 {
			return -1
		}
		x := p.ents[h.ents[t.sym][0]]
		if x.typ.Lifetime == nil {
			p.c.errf(TypeValue, fr.sc.file, te.pos, "%q is a %s, which does not expire", t.sym.name, x.typ.name)
			return -1
		}
		if x.mintEv < 0 {
			p.c.errf(StateCreate, fr.sc.file, te.pos, "%s.expires: no event mints %q", t.sym.name, t.sym.name)
			return -1
		}
		return p.expiresNode(x)
	case "input":
		h := p.find(fr, t.sym)
		if h == nil || h.parent == nil || t.sym.arg == nil {
			return -1
		}
		return p.timeNode(h.parent, t.sym.arg.te)
	}
	return -1
}

// absBounds returns the bounds of a node relative to start.
func (p *program) absBounds(n int) (int64, int64) {
	nd := &p.nodes[n]
	if nd.done {
		return nd.absLo, nd.absHi
	}
	var lo, hi int64
	for i, a := range nd.anchors {
		alo, ahi := p.absBounds(int(a))
		if i == 0 || alo > lo {
			lo = alo
		}
		if i == 0 || ahi > hi {
			hi = ahi
		}
	}
	nd = &p.nodes[n]
	nd.absLo, nd.absHi, nd.done = lo+nd.lo, hi+nd.hi, true
	return nd.absLo, nd.absHi
}

// diff returns safe bounds of b - a over every draw. They are exact for plain chains, and safe but possibly wide
// where a maximum (after_all, spread, .end) is involved.
func (p *program) diff(b, a int) (int64, int64) {
	if a == b {
		return 0, 0
	}
	if a == 0 {
		return p.absBounds(b)
	}
	key := uint64(b)<<32 | uint64(uint32(a))
	if v, ok := p.memo[key]; ok {
		return v[0], v[1]
	}
	nb, na := &p.nodes[b], &p.nodes[a]
	var lo, hi int64
	if nb.depth >= na.depth {
		blo, bhi := nb.lo, nb.hi
		for i, x := range nb.anchors {
			l, h := p.diff(int(x), a)
			if i == 0 || l > lo {
				lo = l
			}
			if i == 0 || h > hi {
				hi = h
			}
		}
		if len(nb.anchors) == 0 {
			l, h := p.diff(0, a)
			lo, hi = l, h
		}
		lo, hi = lo+blo, hi+bhi
	} else {
		alo, ahi := na.lo, na.hi
		for i, x := range na.anchors {
			l, h := p.diff(b, int(x))
			if i == 0 || l < lo {
				lo = l
			}
			if i == 0 || h < hi {
				hi = h
			}
		}
		lo, hi = lo-ahi, hi-alo
	}
	p.memo[key] = [2]int64{lo, hi}
	return lo, hi
}

// ---- locality ----

// changedBy lists the entities an event may change: by a transition, an attribute it sets, a creation, or the
// count of a parent with a limit.
func (p *program) changedBy(ev *xEvent) []int {
	var out []int
	add := func(id int) {
		if id >= 0 && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	a := ev.act
	fieldEnts := func(key string) []int {
		for _, xf := range ev.fields {
			if xf.key == key {
				if xf.ent >= 0 {
					return []int{xf.ent}
				}
				return xf.eopts
			}
		}
		return nil
	}
	// A parent's count of children is its own resource (id len(ents)+parent): only creations and deletions of
	// counted children touch it, so a use of the parent needs no order against a creation.
	countOf := func(id int) {
		if par := p.ents[id].parent; par >= 0 && p.ents[id].typ.Limit != nil {
			add(len(p.ents) + par)
		}
	}
	for _, t := range a.Transitions {
		for _, id := range fieldEnts(t.Entity) {
			add(id)
			countOf(id)
		}
	}
	for _, s := range a.Sets {
		for _, id := range fieldEnts(s.Entity) {
			add(id)
		}
	}
	for k := range a.Creates {
		for _, id := range fieldEnts(k) {
			add(id)
			countOf(id)
		}
	}
	slices.Sort(out)
	return out
}

// belongs reports whether an entity belongs to iteration group g: declared in it (or deeper), its item, or a
// child of one of those.
func (p *program) belongs(x *xEnt, g int) bool {
	for e := x; e != nil; {
		if e.group == g || p.deeper(e.group, g) && e.group >= 0 || slices.Contains(e.items, g) {
			return true
		}
		if e.parent < 0 {
			break
		}
		e = p.ents[e.parent]
	}
	return false
}

// checkLocality enforces the locality rule (design 3.4) and counts the variants. An event whose existence depends
// on one iteration may change only that iteration's entities; then each iteration is checked alone, with each of
// its own outcomes. An entity changed from two iterations makes those decisions file-level variants.
func (p *program) checkLocality() {
	c := p.c
	byEnt := map[int]map[int]bool{}
	for _, ev := range p.evs {
		if ev.local < 0 {
			continue
		}
		for _, id := range p.changedBy(ev) {
			if id >= len(p.ents) {
				id -= len(p.ents) // a count belongs where its parent belongs
			}
			x := p.ents[id]
			if !p.belongs(x, ev.local) {
				c.errf(TypeCond, ev.file, ev.it.pos, "%s depends on a per-iteration condition or count, so it may change only that iteration's entities; it changes %s (locality rule). Move the condition to a file-level variable, or declare the entity in the repeat body", ev.desc, x.name)
				return
			}
			if byEnt[id] == nil {
				byEnt[id] = map[int]bool{}
			}
			byEnt[id][ev.local] = true
		}
	}
	for _, gs := range byEnt {
		if len(gs) < 2 {
			continue
		}
		for _, a := range p.atoms {
			if gs[a.group] {
				a.group = -1
			}
		}
	}
	global, local := 1, 1
	perGroup := map[int]int{}
	for _, a := range p.atoms {
		if a.group < 0 {
			global *= len(a.domain)
		} else {
			if perGroup[a.group] == 0 {
				perGroup[a.group] = 1
			}
			perGroup[a.group] *= len(a.domain)
		}
		if global > maxVariants {
			break
		}
	}
	for _, n := range perGroup {
		local = max(local, n)
	}
	if global > maxVariants {
		var names []string
		for _, a := range p.atoms {
			if a.group < 0 {
				names = append(names, a.name)
			}
		}
		c.errf(ParseLimit, p.c.main.Path, p.c.main.top, "the file has more than %d variants; the decisions that multiply them: %v", maxVariants, names)
		return
	}
	if local > maxVariants {
		c.errf(ParseLimit, p.c.main.Path, p.c.main.top, "one iteration has %d outcomes; the limit is %d", local, maxVariants)
		return
	}
	p.variants, p.localPasses = global, local
	c.tele.Variants += global
	checked := global * local * len(p.evs)
	c.tele.EventsChecked += checked
	if c.tele.EventsChecked > maxEventsChecked {
		c.errf(ParseLimit, p.c.main.Path, p.c.main.top, "checking every variant and count takes %d event checks; the limit is %d", c.tele.EventsChecked, maxEventsChecked)
	}
}

func (p *program) describeAssign(assign []int, grp int) string {
	var parts []string
	for _, a := range p.atoms {
		if a.group == -1 || a.group == grp {
			parts = append(parts, fmt.Sprintf("%s = %s", a.name, a.domain[assign[a.id]]))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "variant: " + joinComma(parts)
}

func joinComma(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
