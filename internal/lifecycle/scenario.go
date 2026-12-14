package lifecycle

// Scenario-owned changes. After the baseline (people, then principals) is planned and before Freeze, each placed
// incident may bind a key it signs with, claim a principal for itself, revoke a key it claimed, and own a
// person's leave (OwnLeave, people.go). Incidents are identified by an owner number the engine assigns; the
// builder keeps what each one holds so two incidents never contradict each other: a bound key is never revoked
// under another incident, and a claimed principal is never bound by another incident after the claim.
//
// Keys are named by KeyRef (principal and position among its keys), not CredID: owning a leave plans the owner's
// principals again, which moves every later principal's rows, but never reorders a principal's own keys.

// KeyRef names one key of a principal: its position among the principal's keys, oldest first. It stays valid
// while the plan is built and after Freeze (View.Key).
type KeyRef struct {
	P PrincipalID
	N uint32
}

// hold is a bind: owner signs with the key until until.
type hold struct {
	key   KeyRef
	until int64
	owner int
}

// claim is an incident's ownership of a principal from at to the end of the plan.
type claim struct {
	at    int64
	owner int
}

// ScenarioStats counts what incidents did to the plan, for telemetry.
type ScenarioStats struct {
	Binds    int // keys bound by incidents
	Holds    int // binds that postponed a planned disable to the incident's last use
	Claims   int // principals claimed by incidents
	Revokes  int // keys disabled by incidents
	Deletes  int // keys deleted by incidents
	Refusals int // binds, claims, revokes and leaves refused because they would contradict the plan or another incident
}

// Key returns the credential r names.
func (v *View) Key(r KeyRef) CredID { return CredID(v.credOff[r.P] + r.N) }

func (b *Builder) cred(r KeyRef) CredID { return CredID(b.credOff[r.P] + r.N) }

func (b *Builder) creds(p PrincipalID) (lo, hi int) {
	return int(b.credOff[p]), int(b.credOff[p+1])
}

// settle plans again, now, the principals whose owner's leave an incident owns, so what incidents do next reads
// the plan as it will be frozen.
func (b *Builder) settle() {
	if b.owned {
		b.replanOwned()
		b.owned = false
	}
}

// claimOf returns p's claim and whether one exists.
func (b *Builder) claimOf(p PrincipalID) (claim, bool) {
	for i, cp := range b.claimP {
		if cp == p {
			return b.claimV[i], true
		}
	}
	return claim{}, false
}

func (b *Builder) refuse() bool { b.sstats.Refusals++; return false }

// removeTrans removes transition i, keeping each principal's range of transitions.
func (b *Builder) removeTrans(i int) {
	b.trans = append(b.trans[:i], b.trans[i+1:]...)
	for q := range b.transOff {
		if int(b.transOff[q]) > i {
			b.transOff[q]--
		}
	}
}

// addTrans appends t to its principal's range of transitions.
func (b *Builder) addTrans(t Transition) {
	at := int(b.transOff[t.Principal+1])
	b.trans = append(b.trans, Transition{})
	copy(b.trans[at+1:], b.trans[at:])
	b.trans[at] = t
	for q := int(t.Principal) + 1; q < len(b.transOff); q++ {
		b.transOff[q]++
	}
}

// Bind returns a key of principal p that is active from from to until, so owner can sign with it for its whole
// span, and holds it: a planned disable that would fall inside the span is postponed to one second after until.
// It refuses when p has no active key at from, when another incident claimed p before until, or when postponing
// the disable would reach the key's deletion (a cleanup deletes without a disable, and the next key may be created
// right after it).
func (b *Builder) Bind(p PrincipalID, from, until int64, owner int) (KeyRef, bool) {
	if b.frozen || int(p) >= len(b.principals) || until < from {
		return KeyRef{}, b.refuse()
	}
	b.settle()
	if cl, ok := b.claimOf(p); ok && cl.owner != owner && cl.at <= until {
		return KeyRef{}, b.refuse()
	}
	lo, hi := b.creds(p)
	best := -1
	for k := lo; k < hi; k++ {
		r := &b.rows[k]
		if r.created <= from && from < r.disabled && (best < 0 || r.disabled >= b.rows[best].disabled) {
			best = k
		}
	}
	if best < 0 {
		return KeyRef{}, b.refuse()
	}
	r := &b.rows[best]
	if r.disabled <= until {
		at := until + usPerSecond
		if r.disabled == r.deleted || at >= r.deleted {
			return KeyRef{}, b.refuse()
		}
		b.moveDisable(p, CredID(best), r.disabled, at)
		r.disabled = at
		b.sstats.Holds++
	}
	ref := KeyRef{P: p, N: uint32(best - lo)}
	b.holds = append(b.holds, hold{key: ref, until: until, owner: owner})
	b.sstats.Binds++
	return ref, true
}

// moveDisable moves the planned disable of cred (of principal p) from old to at, dropping it when at falls after
// the window.
func (b *Builder) moveDisable(p PrincipalID, cred CredID, old, at int64) {
	for i := int(b.transOff[p]); i < int(b.transOff[p+1]); i++ {
		t := &b.trans[i]
		if t.Cred == cred && t.Op == OpDisable && t.At == old {
			if at > b.end {
				b.removeTrans(i)
			} else {
				t.At = at
			}
			return
		}
	}
}

// Claim gives owner principal p from at to the end of the plan and returns the one key p holds at at. Every
// planned change of p after at is dropped (keys created later never exist, and the live key is never disabled or
// deleted by the baseline, offboarding cleanup included), so the incident can change p's keys without
// contradicting the plan. It refuses when p is already claimed, when another incident's bind on p runs past at,
// or when p does not hold exactly one key, active, at at (a rotation in progress, a key left active, or a user
// already cleaned up).
func (b *Builder) Claim(p PrincipalID, at int64, owner int) (KeyRef, bool) {
	if b.frozen || int(p) >= len(b.principals) {
		return KeyRef{}, b.refuse()
	}
	b.settle()
	if _, ok := b.claimOf(p); ok {
		return KeyRef{}, b.refuse()
	}
	for _, h := range b.holds {
		if h.key.P == p && h.owner != owner && h.until >= at {
			return KeyRef{}, b.refuse()
		}
	}
	lo, hi := b.creds(p)
	live := -1
	for k := lo; k < hi; k++ {
		r := &b.rows[k]
		if r.created <= at && at < r.deleted {
			if live >= 0 || at >= r.disabled {
				return KeyRef{}, b.refuse()
			}
			live = k
		}
	}
	if live < 0 || b.gone[p] <= at {
		return KeyRef{}, b.refuse()
	}
	for k := lo; k < hi; k++ {
		r := &b.rows[k]
		switch {
		case r.created > at:
			r.created, r.switchAt, r.staleUntil, r.disabled, r.deleted = never, never, never, never, never
		case k == live:
			r.disabled, r.deleted = never, never
		}
	}
	for i := int(b.transOff[p]); i < int(b.transOff[p+1]); {
		if b.trans[i].At > at {
			b.removeTrans(i)
		} else {
			i++
		}
	}
	b.gone[p] = Never
	if b.offAt[p] > at {
		b.offAt[p], b.offMissed[p] = Never, false
	}
	b.claimP = append(b.claimP, p)
	b.claimV = append(b.claimV, claim{at: at, owner: owner})
	b.sstats.Claims++
	return KeyRef{P: p, N: uint32(live - lo)}, true
}

// Revoke disables key r at at on behalf of owner, which must have claimed its principal at or before at, while
// the key is active. The transition is logged and carries CauseScenario: the incident renders its record, so the
// engine does not pin one.
func (b *Builder) Revoke(r KeyRef, at int64, owner int) bool {
	if b.frozen || int(r.P) >= len(b.principals) {
		return b.refuse()
	}
	b.settle()
	cred := b.cred(r)
	cl, ok := b.claimOf(r.P)
	row := &b.rows[cred]
	if !ok || cl.owner != owner || at < cl.at || row.state(at) != Active {
		return b.refuse()
	}
	row.disabled = at
	if at >= b.start && at <= b.end {
		b.addTrans(Transition{At: at, Principal: r.P, Person: b.principals[r.P].Owner, Cred: cred, Op: OpDisable, To: Disabled,
			Cause: CauseScenario, Actor: r.P, Logged: true})
	}
	b.sstats.Revokes++
	return true
}

// Delete deletes key r at at on behalf of owner, which must have claimed its principal at or before at, while the
// key exists (active or disabled). Like Revoke, the transition carries CauseScenario: the incident renders it.
func (b *Builder) Delete(r KeyRef, at int64, owner int) bool {
	if b.frozen || int(r.P) >= len(b.principals) {
		return b.refuse()
	}
	b.settle()
	cred := b.cred(r)
	cl, ok := b.claimOf(r.P)
	row := &b.rows[cred]
	if st := row.state(at); !ok || cl.owner != owner || at < cl.at || (st != Active && st != Disabled) {
		return b.refuse()
	}
	row.deleted, row.disabled = at, min(row.disabled, at)
	if at >= b.start && at <= b.end {
		b.addTrans(Transition{At: at, Principal: r.P, Person: b.principals[r.P].Owner, Cred: cred, Op: OpDelete, To: Deleted,
			Cause: CauseScenario, Actor: r.P, Logged: true})
	}
	b.sstats.Deletes++
	return true
}

// Holds reports whether any incident binds or claims a principal person owns. An incident cannot own the leave
// of such a person: planning the person's principals again would undo the bind or claim.
func (b *Builder) Holds(person PersonID) bool {
	for _, h := range b.holds {
		if b.principals[h.key.P].Owner == person {
			return true
		}
	}
	for _, p := range b.claimP {
		if b.principals[p].Owner == person {
			return true
		}
	}
	return false
}

// OwnLeaveNow is OwnLeave for an incident's Plan: it refuses (ErrClaimed) a person whose principals another
// incident already binds or claims, and plans the person's principals again at once, so the incident can bind
// their keys right after.
func (b *Builder) OwnLeaveNow(l Leave) error {
	if b.Holds(l.Person) {
		b.sstats.Refusals++
		return ErrClaimed
	}
	if err := b.OwnLeave(l); err != nil {
		b.sstats.Refusals++
		return err
	}
	b.settle()
	return nil
}

// OwnLeaveThen owns l as OwnLeaveNow does, then calls use, which binds or claims what the incident needs. When use
// reports false, the leave is given back: the person's facts are what they were and their principals are planned
// again from them, so a refused incident leaves no trace on the plan. It returns ErrClaimed for a refused use.
func (b *Builder) OwnLeaveThen(l Leave, use func() bool) error {
	if int(l.Person) >= len(b.people) {
		b.sstats.Refusals++
		return ErrUnknownPerson
	}
	prev := b.people[l.Person]
	if err := b.OwnLeaveNow(l); err != nil {
		return err
	}
	if use() {
		return nil
	}
	b.people[l.Person] = prev
	if b.force == nil {
		b.force = map[PrincipalID]bool{}
	}
	for i, pr := range b.principals {
		if pr.Owner == l.Person {
			delete(b.replanned, PrincipalID(i))
			b.force[PrincipalID(i)] = true
		}
	}
	b.owned = true
	b.settle()
	clear(b.force)
	b.sstats.Refusals++
	return ErrClaimed
}

// KeyState returns key r's state at at while building, as the frozen view will report it.
func (b *Builder) KeyState(r KeyRef, at int64) State {
	b.settle()
	return b.rows[b.cred(r)].state(at)
}

// Window returns the run window [start, end] the builder plans for.
func (b *Builder) Window() (start, end int64) { return b.start, b.end }
