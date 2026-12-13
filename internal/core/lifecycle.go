package core

import (
	"math"
	"strings"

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
	// people maps a handle to its plan id (the engine adds people with key PersonKeyPrefix plus the handle), and
	// cursor walks the leaves as baseline picks move in time. Both are nil when nobody leaves.
	people map[string]lifecycle.PersonID
	cursor *lifecycle.PeopleCursor

	// Counters, plain integers: the run is single-threaded and the telemetry reads them once at the end.
	Pinned   int64 // pinned lifecycle records placed inside the window
	DeadUses int64 // calls signed with a key that was no longer active (rendered as no record)
}

type lcPrincipal struct {
	scope, name string
	id          lifecycle.PrincipalID
}

// PersonKeyPrefix starts the plan key of every World person: the prefix, then the handle.
const PersonKeyPrefix = "person/"

// NewLifecycle wraps a frozen view.
func NewLifecycle(v *lifecycle.View) *Lifecycle {
	l := &Lifecycle{View: v}
	for i := 0; i < v.NumPrincipals(); i++ {
		p := v.Principal(lifecycle.PrincipalID(i))
		l.principals = append(l.principals, lcPrincipal{p.Scope, p.Name, lifecycle.PrincipalID(i)})
	}
	if len(v.Leaves()) > 0 {
		l.people = make(map[string]lifecycle.PersonID, v.NumPeople())
		for i := 0; i < v.NumPeople(); i++ {
			if h, ok := strings.CutPrefix(v.Person(lifecycle.PersonID(i)).Key, PersonKeyPrefix); ok {
				l.people[h] = lifecycle.PersonID(i)
			}
		}
		start, _ := v.Window()
		l.cursor = v.ActivePeople(start)
	}
	return l
}

// PersonID finds the plan id of the person with handle. A nil plan finds none.
func (l *Lifecycle) PersonID(handle string) (lifecycle.PersonID, bool) {
	if l == nil || l.people == nil {
		return 0, false
	}
	id, ok := l.people[handle]
	return id, ok
}

// Left reports whether the person with handle has left the company at ts (epoch seconds), so routine traffic
// must not act as them. A nil plan, or a plan in which nobody leaves, says no for everyone at no cost.
func (l *Lifecycle) Left(handle string, ts float64) bool {
	if l == nil || l.cursor == nil {
		return false
	}
	id, ok := l.people[handle]
	if !ok {
		return false
	}
	l.cursor.MoveTo(int64(math.Round(ts * 1e6)))
	return !l.cursor.Active(id)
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

// PrincipalSpec is one principal a source asks the plan to cover. Owner is the email of the person who owns it
// (the owner tag), "" for a service identity: the principal's offboarding follows that person's.
type PrincipalSpec struct {
	Key, Scope, Name string
	Owner            string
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
