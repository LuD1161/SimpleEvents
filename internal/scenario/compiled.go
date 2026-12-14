package scenario

import (
	yaml "go.yaml.in/yaml/v3"
)

// Compiled is a checked file in the form a renderer reads: its entities, its time network and its events, after
// expansion. It holds no seed: the renderer draws every time and choice. Only a file that passed the checker
// compiles.
type Compiled struct {
	Name, Summary string
	Class         string
	Attack        string
	Stratus       string
	Detections    []string
	Anchors       map[string][]string // detection id: catalog ids of the actions that anchor it
	MaxSpan       float64             // seconds, at full scale
	MinScale      float64
	Entities      []CEntity
	Times         []CTime
	Events        []CEvent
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
}

// CField is one field of an event: an entity (Ent >= 0) or a value.
type CField struct {
	Key   string
	Ent   int
	Value string
}

// Compile returns the renderable form of a checked file, nil when the file did not pass.
func (r *Result) Compile() *Compiled {
	if r == nil || !r.OK() || r.prog == nil {
		return nil
	}
	p := r.prog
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
	for _, n := range p.nodes {
		t := CTime{Lo: n.lo, Hi: n.hi}
		for _, a := range n.anchors {
			t.Anchors = append(t.Anchors, int(a))
		}
		out.Times = append(out.Times, t)
	}
	for _, ev := range p.evs {
		e := CEvent{ID: ev.it.ID, Action: ev.it.Do, At: ev.at, Actor: ev.actor, Credential: ev.cred, Caller: ev.caller}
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
		for _, xf := range ev.fields {
			cf := CField{Key: xf.key, Ent: xf.ent, Value: xf.val}
			switch {
			case cf.Ent < 0 && cf.Value == "" && len(xf.eopts) > 0:
				cf.Ent = xf.eopts[0]
			case cf.Ent < 0 && cf.Value == "" && len(xf.vopts) > 0:
				cf.Value = xf.vopts[0]
			}
			e.Fields = append(e.Fields, cf)
		}
		out.Events = append(out.Events, e)
	}
	return out
}
