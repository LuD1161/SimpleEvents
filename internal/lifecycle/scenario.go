package lifecycle

// Scenario-owned changes. After the baseline principals are planned and before Freeze, each placed incident may
// bind a key it signs with, claim a principal for itself, and revoke a key it claimed. Incidents are identified by
// an owner number the engine assigns; the builder keeps what each one holds so two incidents never contradict
// each other: a bound key is never revoked under another incident, and a claimed principal is never bound by
// another incident after the claim.

// hold is a bind: owner signs with the key until until.
type hold struct {
	cred  CredID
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
	Refusals int // binds, claims and revokes refused because they would contradict the plan or another incident
}

func (b *Builder) creds(p PrincipalID) (lo, hi int) {
	return int(b.credOff[p]), int(b.credOff[p+1])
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

// Bind returns a key of principal p that is active from from to until, so owner can sign with it for its whole
// span, and holds it: a planned disable that would fall inside the span is postponed to one second after until.
// It refuses (NoCred, false) when p has no active key at from, when another incident claimed p before until, or
// when postponing the disable would reach the key's deletion (a cleanup deletes without a disable, and the next
// key may be created right after it).
func (b *Builder) Bind(p PrincipalID, from, until int64, owner int) (CredID, bool) {
	if b.frozen || int(p) >= len(b.principals) || until < from {
		b.sstats.Refusals++
		return NoCred, false
	}
	if cl, ok := b.claimOf(p); ok && cl.owner != owner && cl.at <= until {
		b.sstats.Refusals++
		return NoCred, false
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
		b.sstats.Refusals++
		return NoCred, false
	}
	r := &b.rows[best]
	if r.disabled <= until {
		at := until + usPerSecond
		if r.disabled == r.deleted || at >= r.deleted {
			b.sstats.Refusals++
			return NoCred, false
		}
		b.moveDisable(CredID(best), r.disabled, at)
		r.disabled = at
		b.sstats.Holds++
	}
	b.holds = append(b.holds, hold{cred: CredID(best), until: until, owner: owner})
	b.sstats.Binds++
	return CredID(best), true
}

// moveDisable moves the planned disable of cred from old to at, dropping it when at falls after the window.
func (b *Builder) moveDisable(cred CredID, old, at int64) {
	for i := range b.trans {
		t := &b.trans[i]
		if t.Cred == cred && t.Op == OpDisable && t.At == old {
			if at > b.end {
				b.trans = append(b.trans[:i], b.trans[i+1:]...)
			} else {
				t.At = at
			}
			return
		}
	}
}

// Claim gives owner principal p from at to the end of the plan and returns the one key p holds at at. Every
// planned change of p after at is dropped (keys created later never exist, and the live key is never disabled
// or deleted by the baseline), so the incident can change p's keys without contradicting a rotation. It refuses
// when p is already claimed, when another incident's bind on p runs past at, or when p does not hold exactly one
// key, active, at at (a rotation in progress or a key left active).
func (b *Builder) Claim(p PrincipalID, at int64, owner int) (CredID, bool) {
	if b.frozen || int(p) >= len(b.principals) {
		b.sstats.Refusals++
		return NoCred, false
	}
	if _, ok := b.claimOf(p); ok {
		b.sstats.Refusals++
		return NoCred, false
	}
	lo, hi := b.creds(p)
	for _, h := range b.holds {
		if int(h.cred) >= lo && int(h.cred) < hi && h.owner != owner && h.until >= at {
			b.sstats.Refusals++
			return NoCred, false
		}
	}
	live := -1
	for k := lo; k < hi; k++ {
		r := &b.rows[k]
		if r.created <= at && at < r.deleted {
			if live >= 0 || at >= r.disabled {
				b.sstats.Refusals++
				return NoCred, false
			}
			live = k
		}
	}
	if live < 0 {
		b.sstats.Refusals++
		return NoCred, false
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
	kept := b.trans[:0]
	for _, t := range b.trans {
		if t.Principal != p || t.At <= at {
			kept = append(kept, t)
		}
	}
	b.trans = kept
	b.claimP = append(b.claimP, p)
	b.claimV = append(b.claimV, claim{at: at, owner: owner})
	b.sstats.Claims++
	return CredID(live), true
}

// Revoke disables cred at at on behalf of owner, which must have claimed its principal at or before at, while
// the key is active. The transition is logged and carries CauseScenario: the incident renders its record, so the
// engine does not pin one.
func (b *Builder) Revoke(cred CredID, at int64, owner int) bool {
	if b.frozen || int(cred) >= len(b.rows) {
		b.sstats.Refusals++
		return false
	}
	p := b.credPrin[cred]
	cl, ok := b.claimOf(p)
	r := &b.rows[cred]
	if !ok || cl.owner != owner || at < cl.at || r.state(at) != Active {
		b.sstats.Refusals++
		return false
	}
	r.disabled = at
	if at >= b.start && at <= b.end {
		if len(b.trans) == cap(b.trans) {
			b.growTrans()
		}
		b.trans = append(b.trans, Transition{At: at, Principal: p, Person: NoPerson, Cred: cred, Op: OpDisable, To: Disabled,
			Cause: CauseScenario, Actor: p, Logged: true})
	}
	b.sstats.Revokes++
	return true
}

// KeyState returns cred's state at at while building, as the frozen view will report it.
func (b *Builder) KeyState(cred CredID, at int64) State { return b.rows[cred].state(at) }

// Window returns the run window [start, end] the builder plans for.
func (b *Builder) Window() (start, end int64) { return b.start, b.end }
