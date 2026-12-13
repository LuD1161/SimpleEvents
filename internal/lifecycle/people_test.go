package lifecycle_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

// offPolicy is the default policy with the offboarding numbers of the design note.
func offPolicy() lifecycle.Policy {
	p := defaultPolicy()
	p.LeftoverCleanupDays = lifecycle.Range{Min: 0, Max: 7}
	p.Offboarding = lifecycle.Offboarding{
		DeactivationLagHours: lifecycle.Range{Min: 0, Max: 72},
		Cleanup: [lifecycle.NumProviders]lifecycle.Cleanup{
			lifecycle.ProviderAWS: {DelayHours: lifecycle.Range{Min: 1, Max: 96}, MissedShare: 0.2},
		},
	}
	return p
}

// world is a cast for plan tests: people, some of whom left before the window and some inside it, each owning
// two principals (one per account), plus service principals nobody owns.
type cast struct {
	people []lifecycle.PersonSpec
	owners []int // principal i is owned by people[owners[i]], or -1
	keys   []string
}

// newCast leaves people inside a 30-day window.
func newCast(seed uint64, nPeople int) cast {
	const days = 30
	r := rand.New(rand.NewPCG(seed, 7))
	var c cast
	for i := range nPeople {
		s := lifecycle.PersonSpec{Key: fmt.Sprintf("person/p%05d", i)}
		switch r.IntN(10) {
		case 0:
			s.Offboarded = true
		case 1:
			s.LeftAt = start + r.Int64N(days*day)
		case 2:
			s.LeftAt = start + r.Int64N(days*day)
			s.DeactivatedAt = s.LeftAt + r.Int64N(5*day)
		}
		c.people = append(c.people, s)
		for _, acct := range []string{"111111111111", "222222222222"} {
			c.keys = append(c.keys, fmt.Sprintf("aws/%s/p%05d-cli", acct, i))
			c.owners = append(c.owners, i)
		}
	}
	for i := range nPeople / 4 {
		c.keys = append(c.keys, fmt.Sprintf("aws/111111111111/svc-%05d", i))
		c.owners = append(c.owners, -1)
	}
	return c
}

func (c cast) build(seed uint64, days int64, pol lifecycle.Policy, leaves ...lifecycle.Leave) (*lifecycle.View, error) {
	b := lifecycle.NewBuilder(seed, start, start+days*day, pol)
	ids := make([]lifecycle.PersonID, len(c.people))
	for i, p := range c.people {
		ids[i] = b.AddPerson(p)
	}
	b.Grow(len(c.keys))
	for i, k := range c.keys {
		o := lifecycle.NoPerson
		if c.owners[i] >= 0 {
			o = ids[c.owners[i]]
		}
		b.AddOwnedPrincipal(k, "111111111111", k, o)
	}
	for _, l := range leaves {
		if err := b.OwnLeave(l); err != nil {
			return nil, err
		}
	}
	return b.Freeze(), nil
}

func mustBuild(t testing.TB, c cast, seed uint64, days int64, pol lifecycle.Policy, leaves ...lifecycle.Leave) *lifecycle.View {
	t.Helper()
	v, err := c.build(seed, days, pol, leaves...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// personFacts maps each person's key to their facts, independent of dense ids.
func personFacts(v *lifecycle.View) map[string]lifecycle.PersonFacts {
	out := map[string]lifecycle.PersonFacts{}
	for p := range v.NumPeople() {
		f := v.Person(lifecycle.PersonID(p))
		out[f.Key] = f
	}
	return out
}

// principalHistory renders every principal's keys, offboarding and transitions by key, independent of ids.
func principalHistory(v *lifecycle.View) map[string][]string {
	out := project(v)
	for p := range v.NumPrincipals() {
		pr := v.Principal(lifecycle.PrincipalID(p))
		due, missed := v.Offboarding(lifecycle.PrincipalID(p))
		out[pr.Key] = append(out[pr.Key], fmt.Sprintf("off %d %v", due, missed))
	}
	return out
}

func TestPeopleDeterminism(t *testing.T) {
	c := newCast(1, 200)
	a, b := mustBuild(t, c, 9, 30, offPolicy()), mustBuild(t, c, 9, 30, offPolicy())
	if !reflect.DeepEqual(a.Transitions(), b.Transitions()) || !reflect.DeepEqual(personFacts(a), personFacts(b)) {
		t.Fatal("same seed and cast gave different plans")
	}
	if reflect.DeepEqual(personFacts(a), personFacts(mustBuild(t, c, 10, 30, offPolicy()))) {
		t.Fatal("a different seed gave the same people")
	}
}

// Adding a person, and the principals they own, changes no other person's facts and no other principal's
// history; nor does adding them at the front, which shifts every dense id.
func TestAddingAPersonChangesNoOtherHistory(t *testing.T) {
	c := newCast(2, 150)
	base := mustBuild(t, c, 4, 30, offPolicy())
	grown := c
	grown.people = append([]lifecycle.PersonSpec{{Key: "person/new", Offboarded: true}}, c.people...)
	grown.keys = append([]string{"aws/111111111111/new-cli"}, c.keys...)
	grown.owners = []int{0}
	for _, o := range c.owners {
		if o >= 0 {
			o++
		}
		grown.owners = append(grown.owners, o)
	}
	more := mustBuild(t, grown, 4, 30, offPolicy())
	pf, mf := personFacts(base), personFacts(more)
	for k, f := range pf {
		if mf[k] != f {
			t.Fatalf("person %s changed: %+v vs %+v", k, f, mf[k])
		}
	}
	ph, mh := principalHistory(base), principalHistory(more)
	for k, h := range ph {
		if !reflect.DeepEqual(mh[k], h) {
			t.Fatalf("principal %s changed:\n%v\n%v", k, h, mh[k])
		}
	}
	if _, ok := mf["person/new"]; !ok || len(mh["aws/111111111111/new-cli"]) == 0 {
		t.Fatal("the new person or principal is missing")
	}
}

func TestOffboardedLeavesInsideTheLookback(t *testing.T) {
	pol := offPolicy()
	lo := start - int64(pol.LookbackDays*float64(day))
	c := cast{}
	for i := range 2000 {
		c.people = append(c.people, lifecycle.PersonSpec{Key: fmt.Sprintf("person/o%d", i), Offboarded: true})
	}
	v := mustBuild(t, c, 3, 7, pol)
	inWindow := 0
	for p := range v.NumPeople() {
		f := v.Person(lifecycle.PersonID(p))
		if f.LeftAt < lo || f.LeftAt >= start {
			t.Fatalf("offboarded left_at %d outside [%d, %d)", f.LeftAt, lo, start)
		}
		if f.DeactivatedAt >= start {
			inWindow++
		}
	}
	// A 72-hour lag over a 400-day lookback puts about 0.4% of deactivations inside the window.
	if inWindow == 0 || inWindow > 40 {
		t.Fatalf("%d of 2000 deactivations inside the window", inWindow)
	}
}

func TestDeactivationComesAfterLeft(t *testing.T) {
	pol := offPolicy()
	lag := pol.Offboarding.DeactivationLagHours
	for seed := range uint64(20) {
		c := newCast(seed, 100)
		v := mustBuild(t, c, seed, 30, pol)
		for p := range v.NumPeople() {
			f, spec := v.Person(lifecycle.PersonID(p)), c.people[p]
			leaves := spec.Offboarded || spec.LeftAt != 0
			switch {
			case !leaves:
				if f.LeftAt != lifecycle.Never || f.DeactivatedAt != lifecycle.Never {
					t.Fatalf("%s never leaves but has facts %+v", f.Key, f)
				}
			case spec.DeactivatedAt != 0:
				if f.DeactivatedAt != spec.DeactivatedAt || f.LeftAt != spec.LeftAt {
					t.Fatalf("%s: configured times not kept: %+v", f.Key, f)
				}
			default:
				d := float64(f.DeactivatedAt-f.LeftAt) / float64(hour)
				if d < lag.Min || d > lag.Max {
					t.Fatalf("%s: deactivation %.2f h after left_at, want within %v", f.Key, d, lag)
				}
			}
		}
		// The window's own transitions agree: each person's deactivation never precedes their leave.
		left := map[lifecycle.PersonID]int64{}
		for _, tr := range v.Transitions() {
			switch tr.Op {
			case lifecycle.OpLeave:
				left[tr.Person] = tr.At
			case lifecycle.OpDeactivate:
				if at, ok := left[tr.Person]; ok && at > tr.At {
					t.Fatalf("deactivation before the leave: %+v", tr)
				}
				if !tr.Logged || tr.Principal != lifecycle.NoPrincipal || tr.Cause != lifecycle.CauseOffboarding {
					t.Fatalf("bad deactivation %+v", tr)
				}
			}
		}
	}
	// A configured deactivation before left_at is moved up to it.
	b := lifecycle.NewBuilder(1, start, start+day, offPolicy())
	p := b.AddPerson(lifecycle.PersonSpec{Key: "person/x", LeftAt: start + hour, DeactivatedAt: start})
	if f := b.Person(p); f.DeactivatedAt != start+hour {
		t.Fatalf("deactivation %d before left_at %d", f.DeactivatedAt, f.LeftAt)
	}
}

// checkOffboarding asserts the fan-out of every principal: no rotation starts after the owner left, the cleanup
// is due within the provider's delay of the deactivation, a done cleanup deletes every key and then the principal
// with nothing planned after it, and a missed cleanup leaves the newest key active.
func checkOffboarding(t *testing.T, v *lifecycle.View, pol lifecycle.Policy) (done, missed, due int) {
	t.Helper()
	_, end := v.Window()
	delay := pol.Offboarding.Cleanup[lifecycle.ProviderAWS].DelayHours
	byPrin := map[lifecycle.PrincipalID][]lifecycle.Transition{}
	for _, tr := range v.Transitions() {
		if tr.Principal != lifecycle.NoPrincipal {
			byPrin[tr.Principal] = append(byPrin[tr.Principal], tr)
		}
	}
	for p := range v.NumPrincipals() {
		id := lifecycle.PrincipalID(p)
		pr := v.Principal(id)
		at, miss := v.Offboarding(id)
		if pr.Owner == lifecycle.NoPerson {
			if at != lifecycle.Never || miss {
				t.Fatalf("%s has no owner but an offboarding", pr.Key)
			}
			continue
		}
		f := v.Person(pr.Owner)
		first, n := v.Creds(id)
		for c := first; c < first+lifecycle.CredID(n); c++ {
			if cr, _, _ := v.Times(c); c > first && cr >= f.LeftAt {
				t.Fatalf("%s: key created at %d, after its owner left at %d", pr.Key, cr, f.LeftAt)
			}
		}
		if f.DeactivatedAt == lifecycle.Never || f.Incident != "" {
			if at != lifecycle.Never {
				t.Fatalf("%s: cleanup without a baseline deactivation", pr.Key)
			}
			continue
		}
		h := float64(at-f.DeactivatedAt) / float64(hour)
		if h < delay.Min || h > delay.Max {
			t.Fatalf("%s: cleanup %.2f h after the deactivation, want within %v", pr.Key, h, delay)
		}
		if at > end {
			continue
		}
		due++
		trs := byPrin[id]
		if miss {
			missed++
			if _, st := v.Signing(id, 0, end); st != lifecycle.Active {
				t.Fatalf("%s: missed cleanup but the key is %s at the end", pr.Key, st)
			}
			if v.PrincipalState(id, end) != lifecycle.Active {
				t.Fatalf("%s: missed cleanup but the user is gone", pr.Key)
			}
			// A rotation already under way may still finish after it: only new rotations stop at the leave.
			found := false
			for _, tr := range trs {
				if tr.Op == lifecycle.OpMissedCleanup {
					found = tr.At == at && !tr.Logged && tr.Cause == lifecycle.CauseOffboarding && tr.Cred == lifecycle.NoCred
				}
			}
			if at >= start && !found {
				t.Fatalf("%s: no missed-cleanup transition at %d: %+v", pr.Key, at, trs)
			}
			continue
		}
		done++
		for c := first; c < first+lifecycle.CredID(n); c++ {
			if _, _, del := v.Times(c); del == lifecycle.Never || del > at+int64(n)*1e6 {
				t.Fatalf("%s: key %d not deleted by the cleanup at %d", pr.Key, c, at)
			}
		}
		gone, seen := at+int64(n)*1e6, false
		for _, tr := range trs {
			if tr.Op == lifecycle.OpDeletePrincipal {
				gone, seen = tr.At, true
			}
		}
		switch {
		case seen && (v.PrincipalState(id, gone) != lifecycle.Deleted || v.PrincipalState(id, gone-1) != lifecycle.Active):
			t.Fatalf("%s: principal state wrong around its deletion at %d", pr.Key, gone)
		case !seen && v.PrincipalState(id, max(gone, start)) != lifecycle.Deleted:
			t.Fatalf("%s: principal not deleted after its cleanup at %d", pr.Key, at)
		}
		for _, tr := range trs {
			if tr.At > gone {
				t.Fatalf("%s: %s planned at %d, after the principal was deleted at %d", pr.Key, tr.Op, tr.At, gone)
			}
			if tr.At >= at && (tr.Cause != lifecycle.CauseOffboarding || tr.Actor != lifecycle.NoPrincipal || !tr.Logged) {
				t.Fatalf("%s: cleanup transition %+v", pr.Key, tr)
			}
			if tr.Person != pr.Owner {
				t.Fatalf("%s: transition person %d, owner %d", pr.Key, tr.Person, pr.Owner)
			}
		}
		if at >= start && (len(trs) == 0 || trs[len(trs)-1].Op != lifecycle.OpDeletePrincipal) {
			t.Fatalf("%s: the cleanup in the window does not end with the principal's deletion: %+v", pr.Key, trs)
		}
	}
	return done, missed, due
}

func TestCleanupFollowsDeactivation(t *testing.T) {
	pol := offPolicy()
	pol.RotatePerMonth = 6 // rotations in progress at the cleanup are cut short
	totalDone, totalMissed := 0, 0
	for seed := range uint64(15) {
		v := mustBuild(t, newCast(seed, 120), seed, 30, pol)
		checkPlan(t, v, pol)
		d, m, _ := checkOffboarding(t, v, pol)
		totalDone, totalMissed = totalDone+d, totalMissed+m
		s := v.Stats()
		if s.People != 120 || s.Leaves == 0 || s.Deactivations == 0 || s.Cleanups == 0 {
			t.Fatalf("stats %+v", s)
		}
	}
	share := float64(totalMissed) / float64(totalDone+totalMissed)
	if totalDone == 0 || share < 0.12 || share > 0.28 {
		t.Fatalf("missed share %.3f over %d cleanups, want about 0.2", share, totalDone+totalMissed)
	}
}

func TestMissedShareExtremes(t *testing.T) {
	for _, share := range []float64{0, 1} {
		pol := offPolicy()
		pol.Offboarding.Cleanup[lifecycle.ProviderAWS].MissedShare = share
		v := mustBuild(t, newCast(5, 200), 5, 30, pol)
		d, m, due := checkOffboarding(t, v, pol)
		if due == 0 || (share == 0 && m != 0) || (share == 1 && d != 0) {
			t.Fatalf("share %v: %d done, %d missed", share, d, m)
		}
	}
}

// The missed share draws from the principal's own offboarding stream: changing it moves no cleanup time.
func TestMissedShareKeepsCleanupTimes(t *testing.T) {
	a, b := offPolicy(), offPolicy()
	b.Offboarding.Cleanup[lifecycle.ProviderAWS].MissedShare = 0.7
	c := newCast(6, 100)
	va, vb := mustBuild(t, c, 6, 30, a), mustBuild(t, c, 6, 30, b)
	for p := range va.NumPrincipals() {
		da, _ := va.Offboarding(lifecycle.PrincipalID(p))
		db, _ := vb.Offboarding(lifecycle.PrincipalID(p))
		if da != db {
			t.Fatalf("principal %d: cleanup due %d vs %d", p, da, db)
		}
	}
}

func TestOwnLeave(t *testing.T) {
	c := newCast(7, 60)
	base := mustBuild(t, c, 7, 30, offPolicy())
	// Take a person who never leaves in the baseline and has principals.
	subject := -1
	for i, p := range c.people {
		if !p.Offboarded && p.LeftAt == 0 {
			subject = i
			break
		}
	}
	l := lifecycle.Leave{Person: lifecycle.PersonID(subject), LeftAt: start + 10*day, DeactivatedAt: start + 10*day + hour,
		Incident: "offboarded_user_active-1"}
	v := mustBuild(t, c, 7, 30, offPolicy(), l)
	f := v.Person(l.Person)
	if f.LeftAt != l.LeftAt || f.DeactivatedAt != l.DeactivatedAt || f.Incident != l.Incident {
		t.Fatalf("facts %+v", f)
	}
	if v.Stats().OwnedLeaves != 1 {
		t.Fatalf("stats %+v", v.Stats())
	}
	ops := map[lifecycle.Op]lifecycle.Transition{}
	for _, tr := range v.Transitions() {
		if tr.Person == l.Person {
			ops[tr.Op] = tr
		}
	}
	if tr := ops[lifecycle.OpDeactivate]; tr.Logged || tr.Cause != lifecycle.CauseScenario || tr.At != l.DeactivatedAt {
		t.Fatalf("an owned deactivation must be unlogged and caused by the scenario: %+v", tr)
	}
	if _, ok := ops[lifecycle.OpLeave]; !ok {
		t.Fatal("no leave transition")
	}
	for _, op := range []lifecycle.Op{lifecycle.OpDeletePrincipal, lifecycle.OpMissedCleanup} {
		if _, ok := ops[op]; ok {
			t.Fatalf("the baseline planned a %s for a person the scenario offboards", op)
		}
	}
	// Every other principal is unchanged; the subject's stop rotating at the leave.
	bh, vh := principalHistory(base), principalHistory(v)
	for i, k := range c.keys {
		if c.owners[i] == subject {
			pid := lifecycle.PrincipalID(i)
			if due, missed := v.Offboarding(pid); due != lifecycle.Never || missed || v.PrincipalState(pid, start+30*day) != lifecycle.Active {
				t.Fatalf("%s: offboarding planned for an owned leave", k)
			}
			continue
		}
		if !reflect.DeepEqual(bh[k], vh[k]) {
			t.Fatalf("%s changed by another person's owned leave", k)
		}
	}
	checkOffboarding(t, v, offPolicy())

	// A leave without a deactivation records none.
	l2 := lifecycle.Leave{Person: l.Person, LeftAt: start + day, Incident: "x-1"}
	if f := mustBuild(t, c, 7, 30, offPolicy(), l2).Person(l.Person); f.DeactivatedAt != lifecycle.Never {
		t.Fatalf("facts %+v", f)
	}
	for _, bad := range []struct {
		leaves []lifecycle.Leave
		is     error
	}{
		{[]lifecycle.Leave{{Person: 999999, LeftAt: start, Incident: "a"}}, lifecycle.ErrUnknownPerson},
		{[]lifecycle.Leave{l, {Person: l.Person, LeftAt: start, Incident: "b"}}, lifecycle.ErrClaimed},
		{[]lifecycle.Leave{{Person: l.Person, LeftAt: start}}, nil},
		{[]lifecycle.Leave{{Person: l.Person, LeftAt: start + day, DeactivatedAt: start, Incident: "c"}}, nil},
	} {
		_, err := c.build(7, 30, offPolicy(), bad.leaves...)
		if err == nil || (bad.is != nil && !errors.Is(err, bad.is)) {
			t.Fatalf("%+v: got %v", bad.leaves, err)
		}
	}
}

func TestPeoplePanicsAfterFreeze(t *testing.T) {
	for name, f := range map[string]func(b *lifecycle.Builder){
		"AddPerson": func(b *lifecycle.Builder) { b.AddPerson(lifecycle.PersonSpec{Key: "p"}) },
		"OwnLeave":  func(b *lifecycle.Builder) { _ = b.OwnLeave(lifecycle.Leave{}) },
		"owner":     func(b *lifecycle.Builder) { b.AddOwnedPrincipal("k", "a", "n", 5) },
	} {
		t.Run(name, func(t *testing.T) {
			b := lifecycle.NewBuilder(1, start, start+day, offPolicy())
			if name != "owner" {
				b.Freeze()
			}
			defer func() {
				if recover() == nil {
					t.Fatal("no panic")
				}
			}()
			f(b)
		})
	}
}

func TestPersonLookup(t *testing.T) {
	b := lifecycle.NewBuilder(1, start, start+day, offPolicy())
	a := b.AddPerson(lifecycle.PersonSpec{Key: "person/a"})
	if b.AddPerson(lifecycle.PersonSpec{Key: "person/a", Offboarded: true}) != a || b.NumPeople() != 1 {
		t.Fatal("same key got a new id")
	}
	if id, ok := b.LookupPerson("person/a"); !ok || id != a {
		t.Fatal("lookup failed")
	}
	if _, ok := b.LookupPerson("person/b"); ok {
		t.Fatal("found a person never added")
	}
	v := b.Freeze()
	if v.NumPeople() != 1 || !v.PersonActive(a, start+day) || len(v.Leaves()) != 0 {
		t.Fatal("a person who never leaves is not active")
	}
}

// A configured left_at before the plan starts still gives the owner's principals a key that existed before.
func TestLeftBeforeTheLookback(t *testing.T) {
	pol := offPolicy()
	b := lifecycle.NewBuilder(2, start, start+7*day, pol)
	p := b.AddPerson(lifecycle.PersonSpec{Key: "person/old", LeftAt: start - 900*day})
	id := b.AddOwnedPrincipal("aws/111111111111/old", "111111111111", "old", p)
	v := b.Freeze()
	if v.PrincipalState(id, start-900*day-1) != lifecycle.Active {
		t.Fatal("the principal did not exist before its owner left")
	}
	if due, _ := v.Offboarding(id); due == lifecycle.Never || due > start {
		t.Fatalf("cleanup due %d", due)
	}
}

// ActivePeople walks leaves as deltas: over random leaves and random forward and backward moves, the cursor
// always agrees with a direct check, and the crossed leaves are exactly the changes.
func TestActivePeopleCursor(t *testing.T) {
	for seed := range uint64(30) {
		r := rand.New(rand.NewPCG(seed, 11))
		n := 1 + r.IntN(300)
		b := lifecycle.NewBuilder(seed, start, start+30*day, offPolicy())
		for i := range n {
			s := lifecycle.PersonSpec{Key: fmt.Sprintf("person/%d", i)}
			switch r.IntN(4) {
			case 0:
				s.Offboarded = true
			case 1:
				s.LeftAt = start + r.Int64N(30*day)
				if r.IntN(5) == 0 && i > 0 {
					s.LeftAt = start + 3*day // ties
				}
			}
			b.AddPerson(s)
		}
		v := b.Freeze()
		at := start - day + r.Int64N(32*day)
		cur := v.ActivePeople(at)
		for step := range 400 {
			prev := make([]bool, n)
			for p := range n {
				prev[p] = cur.Active(lifecycle.PersonID(p))
			}
			if r.IntN(3) == 0 {
				at += r.Int64N(2*day) - day
			} else {
				at = start - 2*day + r.Int64N(34*day)
			}
			if step%50 == 0 {
				at = start + 3*day // land on the ties
			}
			crossed, fwd := cur.MoveTo(at)
			active := 0
			for p := range n {
				want := v.PersonActive(lifecycle.PersonID(p), at)
				if cur.Active(lifecycle.PersonID(p)) != want {
					t.Fatalf("seed %d step %d: person %d active %v, want %v", seed, step, p, !want, want)
				}
				if want {
					active++
				}
			}
			if cur.NumActive() != active || cur.At() != at {
				t.Fatalf("seed %d: NumActive %d, want %d", seed, cur.NumActive(), active)
			}
			changed := 0
			for p := range n {
				if prev[p] != cur.Active(lifecycle.PersonID(p)) {
					changed++
				}
			}
			if changed != len(crossed) {
				t.Fatalf("seed %d step %d: %d crossed, %d changed", seed, step, len(crossed), changed)
			}
			for _, c := range crossed {
				if cur.Active(c.Person) == fwd {
					t.Fatalf("crossed %+v points the wrong way (forward %v)", c, fwd)
				}
			}
		}
	}
}

func TestActivePeopleNoAllocs(t *testing.T) {
	v := mustBuild(t, newCast(3, 1000), 3, 30, offPolicy())
	cur := v.ActivePeople(start)
	at := start
	allocs := testing.AllocsPerRun(1000, func() {
		at = (at-start+7*hour)%(30*day) + start
		cur.MoveTo(at)
		_ = cur.Active(500)
	})
	if allocs != 0 {
		t.Fatalf("MoveTo allocates %.1f times", allocs)
	}
}

func BenchmarkBuildPeople(b *testing.B) {
	const nPeople, nPrin = 10_000, 100_000
	people := make([]lifecycle.PersonSpec, nPeople)
	for i := range people {
		people[i] = lifecycle.PersonSpec{Key: fmt.Sprintf("person/p%05d", i), Offboarded: i%10 == 0}
		if i%100 == 1 {
			people[i].LeftAt = start + int64(i)*hour/4
		}
	}
	keys := make([]string, nPrin)
	for i := range keys {
		keys[i] = key(i)
	}
	b.ReportAllocs()
	var s lifecycle.Stats
	for b.Loop() {
		bl := lifecycle.NewBuilder(1, start, start+90*day, offPolicy())
		ids := make([]lifecycle.PersonID, nPeople)
		for i, p := range people {
			ids[i] = bl.AddPerson(p)
		}
		bl.Grow(nPrin)
		for i, k := range keys {
			o := lifecycle.NoPerson
			if i%10 != 9 { // nine in ten principals belong to a person
				o = ids[i%nPeople]
			}
			bl.AddOwnedPrincipal(k, "111111111111", "svc", o)
		}
		s = bl.Freeze().Stats()
	}
	b.ReportMetric(float64(s.Segments), "segments")
	b.ReportMetric(float64(s.Transitions), "transitions")
	b.ReportMetric(float64(s.Cleanups), "cleanups")
	b.ReportMetric(float64(s.MissedCleanups), "missed")
}

func BenchmarkActivePeopleMoveTo(b *testing.B) {
	const n = 10_000
	bl := lifecycle.NewBuilder(1, start, start+90*day, offPolicy())
	for i := range n {
		s := lifecycle.PersonSpec{Key: fmt.Sprintf("person/%d", i)}
		if i%20 == 0 {
			s.LeftAt = start + int64(i)*90*day/n
		}
		bl.AddPerson(s)
	}
	cur := bl.Freeze().ActivePeople(start)
	b.ReportAllocs()
	at := start
	for i := 0; b.Loop(); i++ {
		at += 37 * 1e6 // events move forward through the window, as a backfill does
		if at > start+90*day {
			at = start
		}
		cur.MoveTo(at)
		_ = cur.Active(lifecycle.PersonID(i % n))
	}
}
