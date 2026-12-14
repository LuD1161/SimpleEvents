package scenario

import (
	"container/heap"
	"fmt"
	"slices"
)

// timeCheck runs the time phase on one expansion: assertions (S-TIME-004), the order of events that touch the
// same entity when one changes it (S-TIME-003), and the floors after a trail changes (S-TIME-001/002). It also
// fixes the order the state phase walks and derives MaxSpan.
func (c *checker) timeCheck(p *program) {
	for i := range p.nodes {
		p.absBounds(i)
	}
	for _, xa := range p.asserts {
		lo, hi := p.diff(xa.to, xa.from)
		a := xa.a
		if a.Min != nil && lo < a.Min.Micros {
			c.errf(TimeAssert, xa.file, a.MinPos, "assertion %s -> %s, min %s, is not guaranteed: the gap can be as small as %s", a.From.Src, a.To.Src, fmtDur(a.Min.Micros), fmtDur(lo))
		}
		if a.Max != nil && hi > a.Max.Micros {
			c.errf(TimeAssert, xa.file, a.MaxPos, "assertion %s -> %s, max %s, is not guaranteed: the gap can be as large as %s", a.From.Src, a.To.Src, fmtDur(a.Max.Micros), fmtDur(hi))
		}
	}
	// who touches and who changes each entity
	p.touchers = make([][]int, 2*len(p.ents))
	changes := make([][]int, len(p.evs))
	for _, ev := range p.evs {
		changes[ev.id] = p.changedBy(ev)
		for _, id := range p.touchedBy(ev) {
			p.touchers[id] = append(p.touchers[id], ev.id)
		}
	}
	edges := make([][]int, len(p.evs))
	indeg := make([]int, len(p.evs))
	addEdge := func(a, b int) {
		if !slices.Contains(edges[a], b) {
			edges[a] = append(edges[a], b)
			indeg[b]++
		}
	}
	// order: two events that touch one entity, one of them changing it, must have a guaranteed order
	reported := map[[2]int]bool{}
	for id, evs := range p.touchers {
		for i := 0; i < len(evs); i++ {
			for j := i + 1; j < len(evs); j++ {
				a, b := p.evs[evs[i]], p.evs[evs[j]]
				if a.id == b.id || (!slices.Contains(changes[a.id], id) && !slices.Contains(changes[b.id], id)) {
					continue
				}
				if p.exclusive(a, b) {
					continue
				}
				first, second, ok := p.ordered(a, b)
				if !ok {
					if !reported[[2]int{a.id, b.id}] {
						reported[[2]int{a.id, b.id}] = true
						lo, hi := p.diff(b.at, a.at)
						what := ""
						if id >= len(p.ents) {
							what = "the count of children of " + p.ents[id-len(p.ents)].name
						} else {
							what = p.ents[id].name
						}
						c.errf(TimeOrder, b.file, b.it.pos, "%s and %s both touch %s and one of them changes it, but neither order is guaranteed (%s minus %s lies in %s..%s); anchor one on the other",
							b.desc, a.desc, what, b.it.ID, a.it.ID, fmtDur(lo), fmtDur(hi))
					}
					continue
				}
				addEdge(first, second)
			}
		}
	}
	p.checkCoverage(addEdge)
	if c.ds.errors() > 0 {
		return
	}
	p.order = p.topoOrder(edges, indeg)
	for _, ev := range p.evs {
		_, hi := p.absBounds(ev.at)
		p.maxSpan = max(p.maxSpan, hi)
	}
}

// touchedBy lists the entities an event touches: its actor, credential and entity fields, the attributes its
// condition reads, and what it changes.
func (p *program) touchedBy(ev *xEvent) []int {
	var out []int
	add := func(id int) {
		if id >= 0 && (id >= len(p.ents) || !p.ents[id].declared) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	add(ev.actor)
	add(ev.ident)
	add(ev.cred)
	for _, xf := range ev.fields {
		add(xf.ent)
		for _, o := range xf.eopts {
			add(o)
		}
	}
	for _, g := range ev.guard {
		walkC(g, func(e *cexpr) {
			if e.op == 'r' {
				add(e.ent)
			}
		})
	}
	for _, id := range p.changedBy(ev) {
		add(id)
	}
	return out
}

func walkC(e *cexpr, f func(*cexpr)) {
	f(e)
	for _, s := range e.sub {
		walkC(s, f)
	}
}

// ordered reports which of two events comes first for every draw: the later one is strictly after.
func (p *program) ordered(a, b *xEvent) (int, int, bool) {
	// The bounds relative to start settle most pairs without the exact difference.
	alo, ahi := p.absBounds(a.at)
	blo, bhi := p.absBounds(b.at)
	if blo > ahi {
		return a.id, b.id, true
	}
	if alo > bhi {
		return b.id, a.id, true
	}
	if lo, _ := p.diff(b.at, a.at); lo > 0 {
		return a.id, b.id, true
	}
	if lo, _ := p.diff(a.at, b.at); lo > 0 {
		return b.id, a.id, true
	}
	return 0, 0, false
}

// exclusive reports whether two events never exist in the same variant: one requires a value the other excludes.
func (p *program) exclusive(a, b *xEvent) bool {
	type lit struct {
		atom int
		val  string
		pos  bool
	}
	lits := func(ev *xEvent) []lit {
		var out []lit
		for _, g := range ev.guard {
			switch {
			case g.op == 'a':
				out = append(out, lit{g.atom, g.val, true})
			case g.op == '!' && g.sub[0].op == 'a':
				out = append(out, lit{g.sub[0].atom, g.sub[0].val, false})
			case g.op == 'k' && !g.k:
				out = append(out, lit{-1, "", true})
			}
		}
		return out
	}
	la, lb := lits(a), lits(b)
	for _, x := range la {
		if x.atom == -1 {
			return true
		}
		for _, y := range lb {
			if y.atom == -1 {
				return true
			}
			if x.atom != y.atom {
				continue
			}
			if x.pos && y.pos && x.val != y.val || x.pos != y.pos && x.val == y.val {
				return true
			}
		}
	}
	return false
}

// checkCoverage checks the events a visibility rule covers (such as every event of an account under a trail):
// each must be ordered against every change of the covering entity, and later than the floor after it.
func (p *program) checkCoverage(addEdge func(a, b int)) {
	c := p.c
	for _, s := range c.v.schemas {
		for _, rule := range s.Visibility {
			var floor *Gap
			for _, g := range s.Gaps {
				if g.Entity == rule.Entity && g.Before == "covered" {
					floor = g
				}
			}
			for _, x := range p.ents {
				if x.typ.name != rule.Entity {
					continue
				}
				var changers []*xEvent
				for _, id := range p.touchers[x.id] {
					if slices.Contains(p.changedBy(p.evs[id]), x.id) {
						changers = append(changers, p.evs[id])
					}
				}
				if len(changers) == 0 {
					continue
				}
				for _, ev := range p.evs {
					if ev.act.provider != s.Provider || (ev.act.Logged != nil && ev.act.Logged.Never != "") || slices.Contains(p.touchers[x.id], ev.id) {
						continue
					}
					if rule.Covers == "account" && ev.account != x.account {
						continue
					}
					for _, ch := range changers {
						if p.exclusive(ev, ch) {
							continue
						}
						first, second, ok := p.ordered(ch, ev)
						if !ok {
							lo, hi := p.diff(ev.at, ch.at)
							c.errf(TimeOrder, ev.file, ev.it.pos, "whether %s is delivered depends on %s, which changes %s, but neither order is guaranteed (%s..%s apart)", ev.desc, ch.desc, x.name, fmtDur(lo), fmtDur(hi))
							continue
						}
						addEdge(first, second)
						if first != ch.id || floor == nil {
							continue
						}
						g := int64(floor.Seconds * float64(usSecond))
						lo, hi := p.diff(ev.at, ch.at)
						p.scaleReq(lo, g)
						switch {
						case hi < g:
							c.errf(TimeImpossible, ev.file, ev.it.pos, "%s comes %s..%s after %s changes %s; the schema needs at least %s before the change takes effect (%s floor), for every draw this fails",
								ev.desc, fmtDur(lo), fmtDur(hi), ch.desc, x.name, fmtDur(g), floor.Evidence)
						case lo < g:
							c.errf(TimeSome, ev.file, ev.it.pos, "%s comes %s..%s after %s changes %s; the schema needs at least %s (%s floor). Worst case: %s",
								ev.desc, fmtDur(lo), fmtDur(hi), ch.desc, x.name, fmtDur(g), floor.Evidence, fmtDur(lo))
						}
					}
				}
			}
		}
	}
}

// scaleReq records that B - A >= g must survive a squeeze: ranges scale, gaps do not, so the squeeze s needs
// s * lo >= g.
func (p *program) scaleReq(lo, g int64) {
	if g <= 0 {
		return
	}
	if lo <= 0 {
		p.minScale = max(p.minScale, 1)
		return
	}
	p.minScale = max(p.minScale, min(1, float64(g)/float64(lo)))
}

type evHeap struct {
	ids []int
	p   *program
}

func (h evHeap) Len() int { return len(h.ids) }
func (h evHeap) Less(i, j int) bool {
	a, b := h.p.nodes[h.p.evs[h.ids[i]].at], h.p.nodes[h.p.evs[h.ids[j]].at]
	if a.absLo != b.absLo {
		return a.absLo < b.absLo
	}
	if a.absHi != b.absHi {
		return a.absHi < b.absHi
	}
	return h.ids[i] < h.ids[j]
}
func (h evHeap) Swap(i, j int) { h.ids[i], h.ids[j] = h.ids[j], h.ids[i] }
func (h *evHeap) Push(x any)   { h.ids = append(h.ids, x.(int)) }
func (h *evHeap) Pop() any {
	x := h.ids[len(h.ids)-1]
	h.ids = h.ids[:len(h.ids)-1]
	return x
}

// topoOrder is a linear order of the events consistent with every guaranteed order between events that touch one
// entity, earliest bounds first otherwise.
func (p *program) topoOrder(edges [][]int, indeg []int) []int {
	h := &evHeap{p: p}
	deg := slices.Clone(indeg)
	for id := range p.evs {
		if deg[id] == 0 {
			h.ids = append(h.ids, id)
		}
	}
	heap.Init(h)
	var out []int
	for h.Len() > 0 {
		id := heap.Pop(h).(int)
		out = append(out, id)
		for _, n := range edges[id] {
			deg[n]--
			if deg[n] == 0 {
				heap.Push(h, n)
			}
		}
	}
	if len(out) != len(p.evs) {
		panic(fmt.Sprintf("scenario: guaranteed orders form a cycle (%d of %d events ordered)", len(out), len(p.evs)))
	}
	return out
}
