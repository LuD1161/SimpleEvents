package lifecycle

import (
	"errors"
	"fmt"
	"math"
	"slices"
)

// Never is the time of something that does not happen: a person who does not leave, a key never disabled.
const Never int64 = math.MaxInt64

// PersonSpec is one person of the World as the plan sees them. Offboarding is two facts: LeftAt, when the person
// left the company, and the later IdP deactivation. The cleanup of every principal the person owns counts from
// the deactivation.
type PersonSpec struct {
	// Key seeds the person's own random stream (seed, "lifecycle", Key). The engine uses "person/<handle>".
	Key string
	// Offboarded means the person left before the window. Without LeftAt, left_at is drawn inside the lookback,
	// before the window start; the deactivation, drawn from the lag, may still fall inside the window.
	Offboarded bool
	// LeftAt is a configured left_at, 0 when not configured. It wins over Offboarded, at any time.
	LeftAt int64
	// DeactivatedAt is a configured IdP deactivation, 0 when not configured (then left_at plus a lag drawn from
	// Offboarding.DeactivationLagHours). It is ignored for a person who does not leave, and never comes before
	// left_at.
	DeactivatedAt int64
}

// PersonFacts are a person's planned offboarding facts.
type PersonFacts struct {
	Key           string
	LeftAt        int64  // Never when the person does not leave
	DeactivatedAt int64  // Never when no deactivation is planned
	Incident      string // the incident that owns the leave (OwnLeave), "" for the baseline plan
}

// Leave is a leave an incident owns: the fact a scenario's core.person.leave compiles to. The incident owns the
// whole offboarding: the baseline renders no deactivation for the person, and plans no cleanup (and no missed
// cleanup) of the principals they own. Their routine key rotations stop at LeftAt.
type Leave struct {
	Person   PersonID
	LeftAt   int64
	Incident string // the owning incident's id; must not be empty
	// DeactivatedAt is the IdP deactivation the incident renders itself, recorded in the plan as an unlogged
	// transition so the truth and ActivePeople agree with it. 0 when the incident plans none.
	DeactivatedAt int64
}

// PersonLeave is one change of the active set: Person leaves at At, and is not active from At on.
type PersonLeave struct {
	At     int64
	Person PersonID
}

// Errors of OwnLeave.
var (
	ErrUnknownPerson = errors.New("lifecycle: unknown person")
	ErrClaimed       = errors.New("lifecycle: the person's leave is already owned by an incident")
)

// AddPerson plans the offboarding facts of the person identified by spec.Key and returns their id. Ids are dense,
// in the order people are added. Adding the same key again returns the existing id. A person's facts come from
// their own stream, so adding a person changes no other person's history. It panics after Freeze.
func (b *Builder) AddPerson(spec PersonSpec) PersonID {
	if b.frozen {
		panic("lifecycle: AddPerson after Freeze")
	}
	if id, ok := b.pkeys[spec.Key]; ok {
		return id
	}
	if b.pkeys == nil {
		b.pkeys = map[string]PersonID{}
	}
	id := PersonID(len(b.people))
	b.pkeys[spec.Key] = id
	r := &stream{s: stable(b.seed, "lifecycle", spec.Key) ^ personTag}
	uLeft, lag := r.Float64(), in(r, b.pol.Offboarding.DeactivationLagHours)
	f := PersonFacts{Key: spec.Key, LeftAt: Never, DeactivatedAt: Never}
	switch {
	case spec.LeftAt != 0:
		f.LeftAt = spec.LeftAt
	case spec.Offboarded:
		f.LeftAt = min(b.lo+int64(uLeft*float64(b.start-b.lo)), b.start-1)
	}
	if f.LeftAt != Never {
		f.DeactivatedAt = f.LeftAt + int64(lag*float64(usPerHour))
		if spec.DeactivatedAt != 0 {
			f.DeactivatedAt = max(spec.DeactivatedAt, f.LeftAt)
		}
	}
	b.people = append(b.people, f)
	return id
}

// LookupPerson returns the id of the person added with key.
func (b *Builder) LookupPerson(key string) (PersonID, bool) {
	id, ok := b.pkeys[key]
	return id, ok
}

// NumPeople returns how many people have been added.
func (b *Builder) NumPeople() int { return len(b.people) }

// Person returns person p's facts as planned so far (an OwnLeave replaces the baseline facts).
func (b *Builder) Person(p PersonID) PersonFacts { return b.people[p] }

// OwnLeave hands person l.Person's leave to incident l.Incident: their left_at becomes l.LeftAt (inside or
// before the window), and their offboarding is the incident's (see Leave). The principals the person owns are
// planned again at Freeze; no other principal's history changes. It fails for an unknown person, an empty
// incident, a deactivation before the leave, or a person another incident already owns. It panics after Freeze.
func (b *Builder) OwnLeave(l Leave) error {
	if b.frozen {
		panic("lifecycle: OwnLeave after Freeze")
	}
	if int(l.Person) >= len(b.people) {
		return fmt.Errorf("%w: id %d", ErrUnknownPerson, l.Person)
	}
	f := &b.people[l.Person]
	switch {
	case l.Incident == "":
		return fmt.Errorf("lifecycle: OwnLeave of %s: no incident", f.Key)
	case f.Incident != "":
		return fmt.Errorf("%w: %s by %s", ErrClaimed, f.Key, f.Incident)
	case l.DeactivatedAt != 0 && l.DeactivatedAt < l.LeftAt:
		return fmt.Errorf("lifecycle: OwnLeave of %s: deactivation before the leave", f.Key)
	}
	f.LeftAt, f.DeactivatedAt, f.Incident = l.LeftAt, Never, l.Incident
	if l.DeactivatedAt != 0 {
		f.DeactivatedAt = l.DeactivatedAt
	}
	b.owned = true
	return nil
}

// personTransitions are the people's own transitions inside the window, in person order then step order.
func (b *Builder) personTransitions() []Transition {
	var out []Transition
	inWin := func(at int64) bool { return at >= b.start && at <= b.end }
	for id := range b.people {
		f := &b.people[id]
		cause := CauseOffboarding
		if f.Incident != "" {
			cause = CauseScenario
			b.stats.OwnedLeaves++
		}
		t := Transition{Principal: NoPrincipal, Person: PersonID(id), Cred: NoCred, Actor: NoPrincipal, Cause: cause}
		if inWin(f.LeftAt) {
			t.At, t.Op, t.To = f.LeftAt, OpLeave, Disabled
			out = append(out, t)
			b.stats.Leaves++
		}
		if inWin(f.DeactivatedAt) {
			// The baseline renders a planned deactivation; an incident renders its own.
			t.At, t.Op, t.To, t.Logged = f.DeactivatedAt, OpDeactivate, Disabled, f.Incident == ""
			out = append(out, t)
			b.stats.Deactivations++
		}
	}
	return out
}

// leaveList is every planned leave, sorted by time then person: the deltas ActivePeople walks.
func (b *Builder) leaveList() []PersonLeave {
	var out []PersonLeave
	for id, f := range b.people {
		if f.LeftAt != Never {
			out = append(out, PersonLeave{At: f.LeftAt, Person: PersonID(id)})
		}
	}
	slices.SortFunc(out, func(a, b PersonLeave) int {
		switch {
		case a.At < b.At:
			return -1
		case a.At > b.At:
			return 1
		}
		return int(a.Person) - int(b.Person)
	})
	return out
}

// NumPeople returns how many people the plan holds.
func (v *View) NumPeople() int { return len(v.people) }

// Person returns person p's planned facts.
func (v *View) Person(p PersonID) PersonFacts { return v.people[p] }

// PersonActive reports whether person p has not left at time at.
func (v *View) PersonActive(p PersonID, at int64) bool { return at < v.people[p].LeftAt }

// Leaves returns every planned leave sorted by time then person. The slice is shared: callers must not modify it.
func (v *View) Leaves() []PersonLeave { return v.leaves }

// Offboarding returns when the offboarding cleanup of principal p was due (Never when its owner is not
// deactivated, or an incident owns the leave) and whether that cleanup was missed.
func (v *View) Offboarding(p PrincipalID) (due int64, missed bool) { return v.offAt[p], v.offMissed[p] }

// ActivePeople returns a cursor over the active set at time at. The plan models leaves only: everyone exists from
// the plan start (hires are not modelled yet). Creating the cursor walks the leaves up to at once; moving it
// walks only the leaves crossed, as deltas, with no list of the whole set per change.
func (v *View) ActivePeople(at int64) *PeopleCursor {
	c := &PeopleCursor{leaves: v.leaves, left: make([]uint64, (len(v.people)+63)/64), people: len(v.people), at: math.MinInt64}
	c.MoveTo(at)
	return c
}

// PeopleCursor is the set of active people at one time, moved by MoveTo. It is not safe for concurrent use; the
// View it reads stays shared.
type PeopleCursor struct {
	leaves []PersonLeave
	left   []uint64 // bit p: person p has left by at
	next   int      // leaves[:next] have happened by at
	people int
	at     int64
}

// MoveTo moves the cursor to at and returns the leaves it crossed, oldest first. Moving forward (forward true),
// they are the people who left in (old, at]; moving back, the people active again because they leave in (at,
// old]. The slice is shared with the View: callers must not modify it.
func (c *PeopleCursor) MoveTo(at int64) (crossed []PersonLeave, forward bool) {
	i := c.next
	if at >= c.at {
		for i < len(c.leaves) && c.leaves[i].At <= at {
			p := c.leaves[i].Person
			c.left[p>>6] |= 1 << (p & 63)
			i++
		}
		crossed, forward = c.leaves[c.next:i], true
	} else {
		for i > 0 && c.leaves[i-1].At > at {
			i--
			p := c.leaves[i].Person
			c.left[p>>6] &^= 1 << (p & 63)
		}
		crossed = c.leaves[i:c.next]
	}
	c.next, c.at = i, at
	return crossed, forward
}

// At returns the time the cursor stands at.
func (c *PeopleCursor) At() int64 { return c.at }

// Active reports whether person p is active at the cursor's time.
func (c *PeopleCursor) Active(p PersonID) bool { return c.left[p>>6]&(1<<(p&63)) == 0 }

// NumActive returns how many people are active at the cursor's time.
func (c *PeopleCursor) NumActive() int { return c.people - c.next }
