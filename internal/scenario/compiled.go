package scenario

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"

	yaml "go.yaml.in/yaml/v3"
)

// Compiled is a checked file in the form a renderer reads: its entities, its time network and its events, after
// expansion. It holds no seed: the renderer draws every time and choice. Only a file that passed the checker
// compiles.
//
// Compile gives one expansion as the checker saw it: every event, guarded or not, and the first option of every
// choice. Resolve gives one incident: sizes, variables, picks, inline draws and attribute starts drawn from the
// renderer's random stream, and only the events whose when holds. Times stay as ranges in both; the renderer
// draws them.
type Compiled struct {
	Name, Summary string
	Class         string
	Attack        string
	Stratus       string
	Detections    []string
	Anchors       map[string][]string // detection id: catalog ids of the actions that anchor it
	Person        []int               // labels.person: the person entities that link a file's events across sources
	MaxSpan       float64             // seconds, at full scale
	MinScale      float64
	Entities      []CEntity
	Times         []CTime
	Events        []CEvent
	res           *Result
}

// CEntity is one entity instance.
type CEntity struct {
	Type, Name string // Name is the short name; Type.Name is the full reference
	Bound      bool   // claimed from the world
	Created    bool   // made by an event of the file
	Declared   bool   // a caller: exists for the incident only
	Bind       map[string]string
	BindRefs   map[string]int // bind keys that name another entity: its index in Entities
	Keys       map[string]string
	NameT      string // the name template of a created, named entity, such as "scratch-{hex:6}"
	Shared     bool
}

// Full is the entity's full reference, such as aws.iam.user.svc.
func (e CEntity) Full() string { return e.Type + "." + e.Name }

// CTime is one node of the time network: the latest of Anchors (the incident's start when there is none) plus a
// draw from [Lo, Hi] microseconds.
type CTime struct {
	Anchors []int
	Lo, Hi  int64
}

// CEvent is one event: an action at a time node, with its actor, credential, caller and fields. An index of -1
// means none.
type CEvent struct {
	ID, Action string
	Catalog    string
	At         int
	Actor      int
	Credential int
	Caller     int
	Fields     []CField
	Detections []string
	Result     string // "" or success; otherwise the declared failure
	Error      string // the declared error code, if any
	Visible    *bool  // the file's assertion that the event is (or is not) delivered
	// Conditional is true when a when guards the event (Compile only; Resolve keeps the events that occur).
	Conditional bool
	// Assumed is true when the event's outcome rests on an outcome row no capture has confirmed (evidence
	// Assumed). It renders only when the configuration allows unverified outcomes.
	Assumed bool
	// Change is the change-timeline row the event writes when it succeeds, from its action's change effect in the
	// provider schema; nil when the action declares none.
	Change *CChange
}

// CChange is an event's change effect: Ent is the entity it changes (an index into Entities, -1 when the field
// is absent), the rest as the schema's ChangeEffect says.
type CChange struct {
	Ent              int
	Action, Path, Op string
}

// CField is one field of an event: an entity (Ent >= 0) or a value.
type CField struct {
	Key   string
	Ent   int
	Value string
	// Choice is true when the field is a draw (one_of, a pick of one); Compile shows the first option.
	Choice bool
}

// Compile returns the renderable form of a checked file, nil when the file did not pass.
func (r *Result) Compile() *Compiled {
	if r == nil || !r.OK() || r.prog == nil {
		return nil
	}
	out := r.build(r.prog, nil)
	out.res = r
	return out
}

// Resolve draws one incident of the file from rnd: a value for every size variable (a count or a set size), every
// other variable, every pick (exactly K different members of its set), every inline one_of, and every attribute
// start value a when reads that no bind pins. It then walks the events in time order, as the checker does, keeps
// those whose when holds, and gives their fields' drawn values. The same rnd state gives the same result.
//
// An attribute that the bind leaves open is drawn uniformly over its values here; the planner may later learn
// the bound subject's real value.
func (cp *Compiled) Resolve(rnd *rand.Rand) (*Compiled, error) {
	if cp == nil || cp.res == nil || cp.res.resolver == nil {
		return nil, errors.New("scenario: Resolve needs a Compiled from Result.Compile")
	}
	if rnd == nil {
		return nil, errors.New("scenario: Resolve needs a random source")
	}
	p, err := cp.res.resolver.program(rnd)
	if err != nil {
		return nil, err
	}
	assign, free := p.drawAtoms(rnd)
	ps := p.simulate(assign)
	ps.free = free
	out := cp.res.build(p, ps)
	out.res = cp.res
	return out, nil
}

// resolver re-expands a checked file at drawn sizes. The checker expands only at the bounds of each size range;
// an incident may need any size in between.
type resolver struct {
	mu    sync.Mutex
	c     *checker
	progs map[string]*program
}

const maxCachedExpansions = 64

func (rs *resolver) program(rnd *rand.Rand) (*program, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	c := rs.c
	sizes := map[*symbol]int{}
	var key []string
	for _, v := range c.sizeVars() {
		lo, hi, _ := c.varIntRange(v)
		n := lo
		if hi > lo {
			n += rnd.IntN(hi - lo + 1)
		}
		sizes[v] = n
		key = append(key, fmt.Sprintf("%s:%d:%s=%d", v.file, v.pos.line, v.name, n))
	}
	k := strings.Join(key, ",")
	if p := rs.progs[k]; p != nil {
		return p, nil
	}
	if c.ds.errors() > 0 {
		return nil, errors.New("scenario: an earlier expansion failed; the file cannot be resolved")
	}
	p := c.expand(c.main, sizes)
	if p != nil {
		c.timeCheck(p)
	}
	if p == nil || c.ds.errors() > 0 {
		var msgs []string
		for _, d := range c.ds.list {
			if d.Severity == Error {
				msgs = append(msgs, d.String())
			}
		}
		return nil, fmt.Errorf("scenario: expansion at %s failed: %s", k, strings.Join(msgs, "; "))
	}
	if len(rs.progs) >= maxCachedExpansions {
		clear(rs.progs)
	}
	rs.progs[k] = p
	return p, nil
}

// drawAtoms fixes every decision of one expansion, and draws the inline one_of fields that nothing reads (the
// checker fixes those at their first option, as they add no variant). Draws happen in a fixed order, so one rnd
// state gives one assignment.
func (p *program) drawAtoms(rnd *rand.Rand) ([]int, map[[2]int]int) {
	assign := make([]int, len(p.atoms))
	for i, a := range p.atoms {
		if len(a.domain) == 0 {
			continue
		}
		if a.v != nil && a.v.Type == "bool" {
			chance := 0.5
			if a.v.Chance != nil {
				chance = *a.v.Chance
			}
			assign[i] = max(slices.Index(a.domain, strconv.FormatBool(rnd.Float64() < chance)), 0)
			continue
		}
		assign[i] = rnd.IntN(len(a.domain))
	}
	// A pick takes exactly K different members, so its membership atoms and its choice atom are drawn together.
	for _, xv := range p.picks {
		n := len(xv.pick)
		if n == 0 {
			continue
		}
		k := 1
		if xv.sym.ent != nil && xv.sym.ent.Pick > 0 {
			k = min(xv.sym.ent.Pick, n)
		}
		perm := rnd.Perm(n)
		chosen := map[int]bool{}
		for _, j := range perm[:k] {
			chosen[xv.pick[j]] = true
		}
		if xv.atom >= 0 {
			assign[xv.atom] = perm[0]
		}
		for m, a := range xv.pickA {
			assign[a] = max(slices.Index(p.atoms[a].domain, strconv.FormatBool(chosen[m])), 0)
		}
	}
	free := map[[2]int]int{}
	for _, ev := range p.evs {
		for i, xf := range ev.fields {
			if n := max(len(xf.eopts), len(xf.vopts)); xf.atom < 0 && n > 1 {
				free[[2]int{ev.id, i}] = rnd.IntN(n)
			}
		}
	}
	return assign, free
}

// simulate walks the events in time order under one assignment, the way the checker's state pass does, and marks
// the events whose guards hold. Attributes change as the events that occur set them.
func (p *program) simulate(assign []int) *pass {
	ps := &pass{p: p, assign: assign, attrs: make([]map[string]string, len(p.ents))}
	for _, x := range p.ents {
		ps.attrs[x.id] = map[string]string{}
		for a, v := range x.attrs {
			ps.attrs[x.id][a] = v
		}
		for a, id := range x.attrAtom {
			ps.attrs[x.id][a] = p.atoms[id].domain[assign[id]]
		}
	}
	order := p.order
	if order == nil {
		for i := range p.evs {
			order = append(order, i)
		}
	}
	ps.fires = make([]bool, len(p.evs))
	for _, id := range order {
		ev := p.evs[id]
		ok := true
		for _, g := range ev.guard {
			if !ps.eval(g) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		ps.fires[id] = true
		if ev.act != nil {
			ps.applySets(ev)
		}
	}
	return ps
}

// build renders one expansion. With ps nil it shows every event and the first option of every choice; with a
// resolved pass it keeps the events that occur and their drawn field values.
func (r *Result) build(p *program, ps *pass) *Compiled {
	f := p.c.main
	out := &Compiled{Name: f.Name, Summary: f.Summary, MaxSpan: r.MaxSpan.Seconds(), MinScale: r.MinScale}
	if l := f.Labels; l != nil {
		out.Class, out.Attack, out.Stratus = l.Class, l.Attack, l.Stratus
		for _, d := range l.Detections {
			out.Detections = append(out.Detections, d.Name)
		}
		for _, a := range l.Anchors {
			if out.Anchors == nil {
				out.Anchors = map[string][]string{}
			}
			for _, act := range a.Actions {
				id := act.Name
				if x := p.c.v.actions[act.Name]; x != nil && x.Catalog != "" {
					id = x.Catalog
				}
				out.Anchors[a.Detection.Name] = append(out.Anchors[a.Detection.Name], id)
			}
		}
	}
	byFull := map[string]int{}
	for i, x := range p.ents {
		e := CEntity{Type: x.sym.etype, Name: x.sym.name, Bound: x.bound, Created: x.created, Declared: x.declared,
			Bind: map[string]string{}, BindRefs: map[string]int{}, Keys: map[string]string{}}
		if x.sym.ent != nil {
			e.NameT, e.Shared = x.sym.ent.NameT, x.sym.ent.Shared
			for k, n := range x.sym.ent.Keys {
				if n != nil && n.Kind == yaml.ScalarNode {
					e.Keys[k] = n.Value
				}
			}
		}
		if x.account != "" {
			e.Keys["account"] = x.account
		}
		out.Entities = append(out.Entities, e)
		if _, dup := byFull[e.Full()]; !dup {
			byFull[e.Full()] = i
		}
	}
	for i, x := range p.ents {
		if x.sym.ent == nil {
			continue
		}
		for _, b := range x.sym.ent.Bind {
			if b.Val == nil || b.Val.Kind != yaml.ScalarNode {
				continue
			}
			if j, ok := byFull[b.Val.Value]; ok {
				out.Entities[i].BindRefs[b.Key] = j
				continue
			}
			out.Entities[i].Bind[b.Key] = b.Val.Value
		}
	}
	if l := f.Labels; l != nil {
		for _, n := range l.Person {
			if j, ok := byFull[n.Name]; ok {
				out.Person = append(out.Person, j)
			}
		}
	}
	for _, n := range p.nodes {
		t := CTime{Lo: n.lo, Hi: n.hi}
		for _, a := range n.anchors {
			t.Anchors = append(t.Anchors, int(a))
		}
		out.Times = append(out.Times, t)
	}
	for _, ev := range p.evs {
		if ps != nil && !ps.fires[ev.id] {
			continue
		}
		e := CEvent{Assumed: r.assumedItem(ev.it), ID: ev.it.ID, Action: ev.it.Do, At: ev.at, Actor: ev.actor, Credential: ev.cred, Caller: ev.caller,
			Conditional: ps == nil && len(ev.guard) > 0}
		if ev.act != nil {
			e.Catalog = ev.act.Catalog
		}
		for _, d := range ev.it.Detections {
			e.Detections = append(e.Detections, d.Name)
		}
		if ev.it.Expect != nil {
			e.Result, e.Error = ev.it.Expect.Result, ev.it.Expect.Error
		}
		e.Visible = ev.it.Visible
		for i, xf := range ev.fields {
			cf := CField{Key: xf.key, Ent: xf.ent, Value: xf.val, Choice: len(xf.eopts) > 1 || len(xf.vopts) > 1}
			k, free := ps.freeChoice(ev.id, i)
			switch {
			case free && len(xf.eopts) > 0:
				cf.Ent, cf.Choice = xf.eopts[k], false
			case free:
				cf.Value, cf.Choice = xf.vopts[k], false
			case ps != nil:
				cf.Ent, cf.Value, cf.Choice = ps.fieldEnt(&xf), ps.fieldVal(&xf), false
			case cf.Ent < 0 && cf.Value == "" && len(xf.eopts) > 0:
				cf.Ent = xf.eopts[0]
			case cf.Ent < 0 && cf.Value == "" && len(xf.vopts) > 0:
				cf.Value = xf.vopts[0]
			}
			e.Fields = append(e.Fields, cf)
		}
		if ev.act != nil && ev.act.Change != nil {
			ch := ev.act.Change
			e.Change = &CChange{Ent: -1, Action: ch.Action, Path: ch.Path, Op: ch.Op}
			if e.Change.Op == "" {
				e.Change.Op = "set"
			}
			for _, f := range e.Fields {
				if f.Key == ch.Entity {
					e.Change.Ent = f.Ent
				}
			}
		}
		out.Events = append(out.Events, e)
	}
	return out
}

// freeChoice gives the drawn option of a field that no rule reads; ok is false outside Resolve or for other fields.
func (ps *pass) freeChoice(ev, field int) (k int, ok bool) {
	if ps == nil {
		return 0, false
	}
	k, ok = ps.free[[2]int{ev, field}]
	return k, ok
}

// assumedItem reports whether the checker found that an event of the file's item it relies on an Assumed
// outcome row (the same list the plan-time evidence check reads).
func (r *Result) assumedItem(it *Item) bool {
	if r.prog == nil {
		return false
	}
	for _, u := range r.prog.assumed {
		if u.ev.it == it {
			return true
		}
	}
	return false
}
