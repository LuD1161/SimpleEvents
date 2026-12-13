package core

import (
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Lifecycle is a run's frozen credential plan and the counters the run keeps about it. The engine builds it once
// from the seed before any event exists and sets Ctx.Lifecycle; it is nil when lifecycles are off. It is run state,
// never part of the World, which stays read-only.
type Lifecycle struct {
	View *lifecycle.View
	// principals maps a source's (scope, name) to its plan id. A run plans a handful of principals, so a slice
	// scan beats a map and allocates nothing.
	principals []lcPrincipal

	// Counters, plain integers: the run is single-threaded and the telemetry reads them once at the end.
	Pinned   int64 // pinned lifecycle records placed inside the window
	DeadUses int64 // calls signed with a key that was no longer active (rendered as no record)
}

type lcPrincipal struct {
	scope, name string
	id          lifecycle.PrincipalID
}

// NewLifecycle wraps a frozen view.
func NewLifecycle(v *lifecycle.View) *Lifecycle {
	l := &Lifecycle{View: v}
	for i := 0; i < v.NumPrincipals(); i++ {
		p := v.Principal(lifecycle.PrincipalID(i))
		l.principals = append(l.principals, lcPrincipal{p.Scope, p.Name, lifecycle.PrincipalID(i)})
	}
	return l
}

// Principal finds the plan id of the principal named name in scope. A nil plan finds none.
func (l *Lifecycle) Principal(scope, name string) (lifecycle.PrincipalID, bool) {
	if l == nil {
		return 0, false
	}
	for _, p := range l.principals {
		if p.name == name && p.scope == scope {
			return p.id, true
		}
	}
	return 0, false
}

// PrincipalSpec is one principal a source asks the plan to cover.
type PrincipalSpec struct {
	Key, Scope, Name string
}

// LifecycleSource is implemented by sources whose records follow planned credential lifecycles.
type LifecycleSource interface {
	// LifecyclePrincipals lists the principals whose credentials this source's baseline signs with, in a fixed
	// order. Each is planned from its own stream (seed, "lifecycle", Key).
	LifecyclePrincipals(w *world.World) []PrincipalSpec
	// RenderTransition returns the record of one logged transition, at exactly its time, and false when the
	// transition leaves no record in this source.
	RenderTransition(c *Ctx, l *Lifecycle, t lifecycle.Transition) (Ev, bool)
	// PreWindow returns the timeline truth of the planned state that held at start (epoch seconds): keys created,
	// and disabled, before the window. No event carries these rows.
	PreWindow(l *Lifecycle, start float64) []TimelineRow
}
