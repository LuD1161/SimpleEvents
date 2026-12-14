package lifecycle

import (
	"math"
	"math/bits"
	"slices"
	"time"
	"unsafe"
)

// keyRow is one credential in the hot-path table. A principal's rows are contiguous and oldest first, so a
// lookup touches one or two cache lines.
type keyRow struct {
	created    int64
	switchAt   int64 // callers move to this key (its creation time for a principal's first key)
	staleUntil int64 // stale callers move to this key
	disabled   int64 // math.MaxInt64 when never
	deleted    int64 // math.MaxInt64 when never
	salt       uint64
}

// Builder plans each principal's credential history as it is added. It is not safe for concurrent use. Freeze
// ends building and returns the read-only View.
type Builder struct {
	seed       uint64
	start, end int64
	lo         int64 // start of the plan: start minus the lookback
	pol        Policy
	t0         time.Time
	frozen     bool

	principals []Principal
	ids        idTable // principal ids by stream seed, to find repeated keys
	pseed      []uint64
	born       []int64  // creation of each principal's first key
	credOff    []uint32 // credentials of principal p are rows [credOff[p], credOff[p+1])
	rows       []keyRow
	extV       []uint64
	credPrin   []PrincipalID
	trans      []Transition
	transOff   []uint32 // transitions of principal p are trans[transOff[p], transOff[p+1]) until Freeze sorts them
	offAt      []int64  // when each principal's offboarding cleanup is due, never when none is
	offMissed  []bool   // the cleanup never happens
	gone       []int64  // when each principal is deleted, never when it is not

	// People, planned as they are added (people.go). owned is set once an incident owns a leave.
	people []PersonFacts
	pkeys  map[string]PersonID
	owned  bool
	stats  Stats

	// Scratch for the principal being planned, reused across principals.
	sRows []keyRow
	sExt  []uint64
	sMap  []CredID

	// Scenario-owned changes (scenario.go): binds, claims and what they did.
	holds  []hold
	claimP []PrincipalID
	claimV []claim
	sstats ScenarioStats
	// replanned are the principals already planned again for an owned leave (replanOwned); force are principals
	// to plan again whatever their owner's facts (a leave given back, scenario.go).
	replanned map[PrincipalID]bool
	force     map[PrincipalID]bool
}

// NewBuilder returns a builder for a run seeded with seed whose window is [start, end] (epoch microseconds). The
// plan covers [start - policy.LookbackDays, end].
func NewBuilder(seed uint64, start, end int64, policy Policy) *Builder {
	lo := start - int64(policy.LookbackDays*float64(usPerDay))
	return &Builder{seed: seed, start: start, end: end, lo: lo, pol: policy, t0: time.Now(), credOff: []uint32{0}, transOff: []uint32{0}}
}

// Grow reserves room for n more principals and the keys and transitions the policy is expected to give them, so
// building a large plan copies less. It is only a hint: the plan is the same with or without it.
func (b *Builder) Grow(n int) {
	if n <= 0 || b.frozen {
		return
	}
	// Expected rotations per principal in the window: one per mean interval plus the overlap and the longer of
	// the stale lag and the delete delay, which a rotation waits out before the next can start.
	rot := 0.0
	if p := &b.pol; p.RotatePerMonth > 0 {
		cycle := float64(usPerMonth)/p.RotatePerMonth + float64(usPerHour)*(p.OverlapHours.Min+p.OverlapHours.Max)/2 +
			max(float64(usPerHour)*(p.StaleLagHours.Min+p.StaleLagHours.Max)/2,
				float64(usPerDay)*(p.DisableToDeleteDays.Min+p.DisableToDeleteDays.Max)/2)
		rot = float64(b.end-b.start) / cycle
	}
	keys := int(float64(n) * (rot + 2)) // about one key per rotation in the window, plus the one or two at its start
	b.principals = slices.Grow(b.principals, n)
	b.pseed = slices.Grow(b.pseed, n)
	b.born = slices.Grow(b.born, n)
	b.credOff = slices.Grow(b.credOff, n)
	b.transOff = slices.Grow(b.transOff, n)
	b.offAt = slices.Grow(b.offAt, n)
	b.offMissed = slices.Grow(b.offMissed, n)
	b.gone = slices.Grow(b.gone, n)
	b.rows = slices.Grow(b.rows, keys)
	b.extV = slices.Grow(b.extV, keys)
	b.credPrin = slices.Grow(b.credPrin, keys)
	b.trans = slices.Grow(b.trans, int(float64(n)*rot*4.2)+1024)
	b.ids.grow(b.pseed, len(b.pseed)+n)
}

// AddPrincipal plans the history of the AWS IAM user identified by key (built from account and user name) that no
// person owns, and returns its id. Adding the same key again returns the existing id. It panics after Freeze.
func (b *Builder) AddPrincipal(key string, account, name string) PrincipalID {
	return b.AddOwnedPrincipal(key, account, name, NoPerson)
}

// AddOwnedPrincipal is AddPrincipal for a principal person owner owns (the owner tag), or NoPerson. The owner must
// already be added (AddPerson): the principal's routine rotations stop at the owner's left_at, and its
// offboarding cleanup (or missed cleanup) counts from the owner's deactivation. Adding the same key again returns
// the existing id and keeps its first owner.
func (b *Builder) AddOwnedPrincipal(key string, account, name string, owner PersonID) PrincipalID {
	if b.frozen {
		panic("lifecycle: AddPrincipal after Freeze")
	}
	if owner != NoPerson && int(owner) >= len(b.people) {
		panic("lifecycle: AddOwnedPrincipal with an owner not added")
	}
	ps := stable(b.seed, "lifecycle", key)
	id := PrincipalID(len(b.principals))
	if prev, ok := b.ids.insert(ps, uint32(id), b.pseed); !ok {
		return PrincipalID(prev)
	}
	if len(b.principals) == cap(b.principals) {
		c := 2*cap(b.principals) + 1024
		b.principals = slices.Grow(b.principals, c-len(b.principals))
		b.pseed = slices.Grow(b.pseed, c-len(b.pseed))
		b.born = slices.Grow(b.born, c-len(b.born))
		b.credOff = slices.Grow(b.credOff, c+1-len(b.credOff))
		b.transOff = slices.Grow(b.transOff, c+1-len(b.transOff))
		b.offAt = slices.Grow(b.offAt, c-len(b.offAt))
		b.offMissed = slices.Grow(b.offMissed, c-len(b.offMissed))
		b.gone = slices.Grow(b.gone, c-len(b.gone))
	}
	b.principals = append(b.principals, Principal{Key: key, Scope: account, Name: name, Owner: owner, Provider: ProviderAWS})
	b.pseed = append(b.pseed, ps)
	b.ids.commit(len(b.pseed))
	b.plan(id, ps)
	b.credOff = append(b.credOff, uint32(len(b.rows)))
	b.transOff = append(b.transOff, uint32(len(b.trans)))
	return id
}

// stream is a principal's own random stream: a splitmix64 sequence, cheap enough to plan 100k principals with
// a year of history in a few milliseconds.
type stream struct{ s uint64 }

func (r *stream) Uint64() uint64 {
	r.s += 0x9e3779b97f4a7c15
	x := r.s
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// Float64 returns a uniform float in [0, 1).
func (r *stream) Float64() float64 { return float64(r.Uint64()>>11) * 0x1p-53 }

// ExpFloat64 returns an exponential draw with mean 1.
func (r *stream) ExpFloat64() float64 { return -math.Log(float64(r.Uint64()>>11+1) * 0x1p-53) }

func in(r *stream, x Range) float64 { return x.Min + r.Float64()*(x.Max-x.Min) }

// plan draws principal id's key history into scratch, then keeps the keys that matter from the window on. Every
// rotation draws the same number of values whatever the policy decides, so one setting never shifts the draws
// behind another.
func (b *Builder) plan(id PrincipalID, ps uint64) {
	r := &stream{s: ps ^ streamTag}
	p := &b.pol
	b.sRows, b.sExt = b.sRows[:0], b.sExt[:0]
	t0 := len(b.trans) // this principal's transitions, with scratch key indexes until remapped below
	off := 0           // scratch rows dropped from the front: a row's key index is off plus its position

	mean := 0.0
	if p.RotatePerMonth > 0 {
		mean = float64(usPerMonth) / p.RotatePerMonth
	}
	// The owner's offboarding: routine rotations stop at their left_at (nobody rotates a leaver's key), and the
	// cleanup counts from their deactivation unless an incident owns the leave.
	left, deact, owned := Never, Never, false
	if o := b.principals[id].Owner; o != NoPerson {
		f := &b.people[o]
		left, deact, owned = f.LeftAt, f.DeactivatedAt, f.Incident != ""
	}
	stop := b.end
	if left <= stop {
		stop = left - 1
	}
	// The initial key exists before the plan starts, with an age of up to one mean rotation interval, and always
	// strictly before the window and before the owner left.
	c0 := min(b.lo-int64(r.Float64()*mean), b.start-1)
	if left != Never {
		c0 = min(c0, left-usPerSecond)
	}
	b.sRows = append(b.sRows, keyRow{created: c0, switchAt: c0, staleUntil: c0, disabled: never, deleted: never, salt: mix(ps)})
	b.sExt = append(b.sExt, r.Uint64())
	b.born = append(b.born, c0)

	for t := c0; mean > 0; {
		next := t + int64(r.ExpFloat64()*mean) + 1
		overlap := int64(in(r, p.OverlapHours) * float64(usPerHour))
		toDelete := int64(in(r, p.DisableToDeleteDays) * float64(usPerDay))
		lag := int64(in(r, p.StaleLagHours) * float64(usPerHour))
		leftActive := r.Float64() < p.LeftActiveShare
		ext := r.Uint64()
		cleanup := int64(in(r, p.LeftoverCleanupDays) * float64(usPerDay))
		if next > stop {
			break
		}
		// An earlier rotation left its old key active, so the user already holds two keys and AWS refuses a
		// third. The leftover is deleted, without a disable, leftover_cleanup_days after the rotation falls due
		// (the cause is CauseCleanup), and the new key is created one second later.
		if b.live(next) >= 2 {
			left := b.leftover(next)
			at := next + cleanup
			b.sRows[left].disabled, b.sRows[left].deleted = at, at
			if at >= b.start {
				b.emit(Transition{At: at, Principal: id, Cred: CredID(off + left), Op: OpDelete, To: Deleted, Logged: true, Cause: CauseCleanup})
			}
			next = at + usPerSecond
			if next > stop {
				break
			}
		}
		if b.live(next) >= 2 {
			break // at most two keys per user, as AWS enforces
		}
		// A long lookback holds many keys that only led up to the starting state. Before this principal has a
		// transition in the window, drop from the front every key the keep step below would drop anyway: gone
		// before the window, with its successor's stale callers gone too. Neither value changes later, since only
		// live keys are ever changed. Key indexes stay logical (off), so hash salts and ids are unchanged.
		for len(b.trans) == t0 && len(b.sRows) > 1 && b.sRows[0].deleted < b.start && b.sRows[1].staleUntil <= b.start {
			b.sRows, b.sExt = append(b.sRows[:0], b.sRows[1:]...), append(b.sExt[:0], b.sExt[1:]...)
			off++
		}
		old, nw := len(b.sRows)-1, CredID(off+len(b.sRows))
		sw := next + overlap
		b.sRows = append(b.sRows, keyRow{created: next, switchAt: sw, staleUntil: sw + lag, disabled: never, deleted: never,
			salt: mix(ps ^ uint64(nw))})
		b.sExt = append(b.sExt, ext)
		t = sw + lag
		last := sw // the rotation's latest change
		if !leftActive {
			b.sRows[old].disabled, b.sRows[old].deleted = sw, sw+toDelete
			t, last = max(t, sw+toDelete), sw+toDelete
		}
		// Most rotations of a long lookback end before the window: they only shape the starting state, kept in
		// the key rows above, and every transition of theirs would be dropped by emit. Skip building them.
		if last < b.start {
			continue
		}
		b.emit(Transition{At: next, Principal: id, Cred: nw, Op: OpCreate, To: Active, Logged: true})
		b.emit(Transition{At: sw, Principal: id, Cred: nw, Op: OpSwitch, To: Active})
		if !leftActive {
			b.emit(Transition{At: sw, Principal: id, Cred: CredID(off + old), Op: OpDisable, To: Disabled, Logged: true})
			b.emit(Transition{At: sw + toDelete, Principal: id, Cred: CredID(off + old), Op: OpDelete, To: Deleted, Logged: true})
		}
	}

	offAt, missed, gone := Never, false, Never
	if deact != Never && !owned {
		offAt, missed, gone = b.offboard(id, ps, deact, t0, off)
	}
	b.offAt, b.offMissed, b.gone = append(b.offAt, offAt), append(b.offMissed, missed), append(b.gone, gone)

	// Keep a key if it still exists at the window start, or if stale callers may still sign with it then. Keys
	// gone earlier only shaped the starting state.
	b.sMap = b.sMap[:0]
	n := len(b.sRows)
	if len(b.rows)+n > cap(b.rows) {
		// Double, where append would grow large slices by only a quarter and copy far more often.
		c := 2*cap(b.rows) + 1024
		b.rows = slices.Grow(b.rows, c-len(b.rows))
		b.extV = slices.Grow(b.extV, c-len(b.extV))
		b.credPrin = slices.Grow(b.credPrin, c-len(b.credPrin))
	}

	for k, row := range b.sRows {
		g := NoCred
		if row.deleted >= b.start || k == n-1 || b.sRows[k+1].staleUntil > b.start {
			g = CredID(len(b.rows))
			b.rows = append(b.rows, row)
			b.extV = append(b.extV, b.sExt[k]&(1<<45-1))
			b.credPrin = append(b.credPrin, id)
		}
		b.sMap = append(b.sMap, g)
	}
	o := b.principals[id].Owner
	for i := t0; i < len(b.trans); i++ {
		if c := b.trans[i].Cred; c != NoCred {
			b.trans[i].Cred = b.sMap[int(c)-off]
		}
		b.trans[i].Person = o
	}
}

// offboard plans the cleanup of principal id, whose owner was deactivated at deact: due after the provider's
// cleanup delay, or missed with the provider's missed share. Its draws come from the principal's own offboarding
// stream, always the same two, so the rotation draws never shift them. A cleanup deletes every key live then, one
// second apart, then the principal itself (AWS refuses DeleteUser while the user has keys), and drops whatever
// the rotations had planned after it. It returns the due time, whether it was missed, and when the principal is
// deleted. t0 and off locate the principal's transitions and scratch keys, as in plan.
func (b *Builder) offboard(id PrincipalID, ps uint64, deact int64, t0, off int) (due int64, missed bool, gone int64) {
	cp := &b.pol.Offboarding.Cleanup[b.principals[id].Provider]
	r := &stream{s: ps ^ offTag}
	due = deact + int64(in(r, cp.DelayHours)*float64(usPerHour))
	missed = r.Float64() < cp.MissedShare
	if missed {
		b.emitOff(Transition{At: due, Principal: id, Cred: NoCred, Op: OpMissedCleanup, To: Active})
		return due, true, Never
	}
	// Nothing the rotations planned happens after the cleanup: a rotation still in progress is cut short.
	kept := b.trans[:t0]
	for _, t := range b.trans[t0:] {
		if t.At <= due {
			kept = append(kept, t)
		}
	}
	b.trans = kept
	at := due
	for k := range b.sRows {
		row := &b.sRows[k]
		if row.created > due || row.deleted <= due {
			continue // created after the cleanup cannot happen (rotations stop at left_at); already deleted
		}
		row.deleted, row.disabled = at, min(row.disabled, at)
		b.emitOff(Transition{At: at, Principal: id, Cred: CredID(off + k), Op: OpDelete, To: Deleted, Logged: true})
		at += usPerSecond
	}
	b.emitOff(Transition{At: at, Principal: id, Cred: NoCred, Op: OpDeletePrincipal, To: Deleted, Logged: true})
	return due, false, at
}

// emitOff records an offboarding transition: caused by the offboarding and performed by nobody in the plan (an
// administrator).
func (b *Builder) emitOff(t Transition) {
	t.Cause = CauseOffboarding
	n := len(b.trans)
	b.emit(t)
	if len(b.trans) > n {
		b.trans[n].Actor = NoPrincipal
	}
}

// leftover is the older of the two keys live at time at: the key a left-active rotation kept. Only the last two
// keys can be live (see live).
func (b *Builder) leftover(at int64) int {
	for k := max(0, len(b.sRows)-2); k < len(b.sRows); k++ {
		if b.sRows[k].created <= at && at < b.sRows[k].deleted {
			return k
		}
	}
	return len(b.sRows) - 1
}

// live counts the planned keys that exist and are not deleted at time at. A key is created only while at most one
// other is live, and at is never earlier than the newest key's creation, so every key but the last two is already
// deleted: the scan looks at those two only, keeping planning linear in a principal's history.
func (b *Builder) live(at int64) int {
	n := 0
	for k := max(0, len(b.sRows)-2); k < len(b.sRows); k++ {
		if b.sRows[k].created <= at && at < b.sRows[k].deleted {
			n++
		}
	}
	return n
}

// emit records t if it falls inside the window. Changes before the window only set the starting state.
func (b *Builder) emit(t Transition) {
	if t.At < b.start || t.At > b.end {
		return
	}
	if t.Cause == 0 {
		t.Cause = CauseRotation
	}
	t.Person, t.Actor = NoPerson, t.Principal
	if len(b.trans) == cap(b.trans) {
		b.growTrans()
	}
	b.trans = append(b.trans, t)
}

// growTrans makes room for more transitions, kept out of emit so emit stays small enough to inline.
func (b *Builder) growTrans() { b.trans = slices.Grow(b.trans, cap(b.trans)+1024) }

// replanOwned plans again every principal whose owner's leave an incident took over after the principal was
// planned, and copies every other principal's rows and transitions unchanged. Ids and order stay the same.
//
// A principal is planned again once: incidents settle the plan (scenario.go) as soon as they own a leave, so the
// binds and claims they make afterwards are not undone by a later replan.
func (b *Builder) replanOwned() {
	needs := func(i int) bool {
		pr := b.principals[i]
		return pr.Owner != NoPerson && b.people[pr.Owner].Incident != "" && !b.replanned[PrincipalID(i)] || b.force[PrincipalID(i)]
	}
	hit := false
	for i := range b.principals {
		if needs(i) {
			hit = true
			break
		}
	}
	if !hit {
		return
	}
	rows, extV, credPrin, credOff, born, trans, transOff := b.rows, b.extV, b.credPrin, b.credOff, b.born, b.trans, b.transOff
	offAt, offMissed, gone := b.offAt, b.offMissed, b.gone
	b.rows, b.extV, b.credPrin = make([]keyRow, 0, len(rows)), make([]uint64, 0, len(extV)), make([]PrincipalID, 0, len(credPrin))
	b.credOff, b.transOff = append(make([]uint32, 0, len(credOff)), 0), append(make([]uint32, 0, len(transOff)), 0)
	b.born, b.trans = make([]int64, 0, len(born)), make([]Transition, 0, len(trans))
	b.offAt, b.offMissed, b.gone = make([]int64, 0, len(offAt)), make([]bool, 0, len(offMissed)), make([]int64, 0, len(gone))
	for i := range b.principals {
		if needs(i) {
			b.plan(PrincipalID(i), b.pseed[i])
			if b.replanned == nil {
				b.replanned = map[PrincipalID]bool{}
			}
			b.replanned[PrincipalID(i)] = true
		} else {
			lo, hi := credOff[i], credOff[i+1]
			shift := int64(len(b.rows)) - int64(lo)
			b.rows, b.extV, b.credPrin = append(b.rows, rows[lo:hi]...), append(b.extV, extV[lo:hi]...), append(b.credPrin, credPrin[lo:hi]...)
			b.born, b.offAt, b.offMissed, b.gone = append(b.born, born[i]), append(b.offAt, offAt[i]), append(b.offMissed, offMissed[i]), append(b.gone, gone[i])
			for _, t := range trans[transOff[i]:transOff[i+1]] {
				if t.Cred != NoCred {
					t.Cred = CredID(int64(t.Cred) + shift)
				}
				b.trans = append(b.trans, t)
			}
		}
		b.credOff = append(b.credOff, uint32(len(b.rows)))
		b.transOff = append(b.transOff, uint32(len(b.trans)))
	}
}

// Freeze ends building and returns the frozen plan. The builder must not be used afterwards.
func (b *Builder) Freeze() *View {
	b.frozen = true
	if b.owned {
		b.replanOwned() // owned leaves change only the owners' principals
	}
	for i, due := range b.offAt {
		switch {
		case due < b.start || due > b.end:
		case b.offMissed[i]:
			b.stats.MissedCleanups++
		case b.gone[i] <= b.end:
			b.stats.Cleanups++
		}
	}
	n := len(b.rows)

	// Intern external ids. They come from each principal's own stream, so two can collide (about 2^-46 per pair).
	// A radix sort finds collisions cheaply; on one, the later row is re-hashed until unique.
	b.dedupeExt()
	ext := make([]byte, n*extLen)
	for k, v := range b.extV {
		row := ext[k*extLen : (k+1)*extLen]
		copy(row, extPrefix)
		for i := len(extPrefix); i < extLen; i++ {
			row[i] = b32[v&31]
			v >>= 5
		}
	}

	// Each principal's transitions are already in step order and principals were appended in id order, so a
	// stable sort by time gives the documented order: time, then the people's own transitions (in person order),
	// then principal, then step.
	if pt := b.personTransitions(); len(pt) > 0 {
		b.trans = append(pt, b.trans...)
	}
	b.trans = sortByAt(b.trans, b.start)

	thresh := uint64(math.MaxUint64)
	if s := b.pol.StaleCallerShare; s < 1 {
		thresh = uint64(max(s, 0) * 0x1p64)
	}
	v := &View{
		start: b.start, end: b.end, staleThresh: thresh,
		principals: b.principals, born: b.born, credOff: b.credOff, rows: b.rows, credPrin: b.credPrin,
		ext: unsafe.String(unsafe.SliceData(ext), len(ext)), trans: b.trans, scenario: b.sstats,
		offAt: b.offAt, offMissed: b.offMissed, gone: b.gone, people: b.people, leaves: b.leaveList(),
	}
	v.stats = b.stats
	v.stats.Principals, v.stats.Segments, v.stats.Transitions, v.stats.People = len(b.principals), n, len(b.trans), len(b.people)
	v.stats.TableBytes = 8*len(b.born) + 4*len(b.credOff) + n*(rowSize+4) + len(v.ext) + len(b.trans)*transSize +
		8*len(b.pseed) + 17*len(b.gone) + int(unsafe.Sizeof(PersonLeave{}))*len(v.leaves)
	v.stats.BuildNs = time.Since(b.t0).Nanoseconds()
	*b = Builder{frozen: true}
	return v
}

// sortByAt stably sorts ts by At (all at or after base) with an LSD radix sort, 15 bits per pass (three passes
// cover a window of up to 400 days in microseconds).
func sortByAt(ts []Transition, base int64) []Transition {
	if len(ts) < 2 {
		return ts
	}
	var span uint64
	for i := range ts {
		span = max(span, uint64(ts[i].At-base))
	}
	const w = 15
	tmp := make([]Transition, len(ts))
	count := make([]int, 1<<w+1)
	for shift := 0; shift < bits.Len64(span); shift += w {
		clear(count)
		for i := range ts {
			count[(uint64(ts[i].At-base)>>shift)&(1<<w-1)+1]++
		}
		for i := 1; i < len(count); i++ {
			count[i] += count[i-1]
		}
		for i := range ts {
			d := (uint64(ts[i].At-base) >> shift) & (1<<w - 1)
			tmp[count[d]] = ts[i]
			count[d]++
		}
		ts, tmp = tmp, ts
	}
	return ts
}

// dedupeExt makes every 45-bit external id value unique.
func (b *Builder) dedupeExt() {
	sorted := radix45(slices.Clone(b.extV))
	dup := false
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			dup = true
			break
		}
	}
	if !dup {
		return
	}
	seen := make(map[uint64]bool, len(b.extV))
	for k, v := range b.extV {
		for seen[v] {
			v = mix(v) & (1<<45 - 1)
		}
		seen[v], b.extV[k] = true, v
	}
}

// radix45 sorts values below 2^45 with an LSD radix sort, 15 bits per pass.
func radix45(vs []uint64) []uint64 {
	const w = 15
	tmp := make([]uint64, len(vs))
	for shift := 0; shift < 45; shift += w {
		var count [1<<w + 1]int
		for _, v := range vs {
			count[(v>>shift)&(1<<w-1)+1]++
		}
		for i := 1; i < len(count); i++ {
			count[i] += count[i-1]
		}
		for _, v := range vs {
			d := (v >> shift) & (1<<w - 1)
			tmp[count[d]] = v
			count[d]++
		}
		vs, tmp = tmp, vs
	}
	return vs
}

// idTable maps a principal's stream seed to its id: an open-addressing table of id+1 values (0 is empty) whose
// keys live in the builder's pseed column, so the table stays small enough for cache.
type idTable struct {
	slots   []uint32
	n       int
	pending uint32 // slot reserved by the last successful insert, filled by commit
}

func (t *idTable) grow(keys []uint64, want int) {
	size := 1024
	for size < 2*(max(want, len(keys))+1) {
		size <<= 1
	}
	t.slots = make([]uint32, size)
	mask := uint64(size - 1)
	for id, k := range keys {
		i := mix(k) & mask
		for t.slots[i] != 0 {
			i = (i + 1) & mask
		}
		t.slots[i] = uint32(id + 1)
	}
}

// insert looks k up. If it is there it returns its id and false. Otherwise it reserves a slot for id and returns
// true; the caller appends k to keys and calls commit.
func (t *idTable) insert(k uint64, id uint32, keys []uint64) (uint32, bool) {
	if 2*(t.n+1) > len(t.slots) {
		t.grow(keys, 2*len(keys))
	}
	mask := uint64(len(t.slots) - 1)
	for i := mix(k) & mask; ; i = (i + 1) & mask {
		s := t.slots[i]
		if s == 0 {
			t.pending = uint32(i)
			return id, true
		}
		if keys[s-1] == k {
			return s - 1, false
		}
	}
}

// commit fills the slot reserved by the last insert with the newest key's id.
func (t *idTable) commit(nkeys int) {
	t.slots[t.pending] = uint32(nkeys)
	t.n++
}
