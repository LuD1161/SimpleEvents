package lifecycle_test

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

const (
	hour  = int64(3600) * 1e6
	day   = 24 * hour
	start = int64(1_767_225_600) * 1e6 // 2026-01-01T00:00:00Z
)

// defaultPolicy uses the numbers the design note proposes for config.
func defaultPolicy() lifecycle.Policy {
	return lifecycle.Policy{
		RotatePerMonth:      0.33,
		OverlapHours:        lifecycle.Range{Min: 1, Max: 72},
		DisableToDeleteDays: lifecycle.Range{Min: 1, Max: 14},
		LeftActiveShare:     0.10,
		StaleCallerShare:    0.05,
		StaleLagHours:       lifecycle.Range{Min: 1, Max: 48},
		LookbackDays:        400,
	}
}

// busyPolicy rotates often so short windows still see many rotations.
func busyPolicy() lifecycle.Policy {
	p := defaultPolicy()
	p.RotatePerMonth = 6
	p.LookbackDays = 30
	return p
}

func key(i int) string { return fmt.Sprintf("aws/111111111111/svc-%05d", i) }

func build(seed uint64, n int, days int64, pol lifecycle.Policy) *lifecycle.View {
	b := lifecycle.NewBuilder(seed, start, start+days*day, pol)
	for i := range n {
		b.AddPrincipal(key(i), "111111111111", fmt.Sprintf("svc-%05d", i))
	}
	return b.Freeze()
}

func TestStableMatchesCore(t *testing.T) {
	for _, seed := range []int64{0, 1, 42, -7} {
		c := &core.Ctx{Seed: seed}
		for _, k := range []string{"aws/111111111111/deploy", "x", ""} {
			if got, want := lifecycle.Stable(uint64(seed), "lifecycle", k), c.Stable("lifecycle", k); got != want {
				t.Fatalf("seed %d key %q: stable %x, core %x", seed, k, got, want)
			}
		}
	}
}

// project renders a principal's planned history independent of dense ids, so plans built with different
// principal sets can be compared.
func project(v *lifecycle.View) map[string][]string {
	out := map[string][]string{}
	for p := range v.NumPrincipals() {
		pr := v.Principal(lifecycle.PrincipalID(p))
		first, n := v.Creds(lifecycle.PrincipalID(p))
		for c := first; c < first+lifecycle.CredID(n); c++ {
			cr, di, de := v.Times(c)
			out[pr.Key] = append(out[pr.Key], fmt.Sprintf("%s %d %d %d", v.Ext(c), cr, di, de))
		}
	}
	for _, tr := range v.Transitions() {
		var k, ext string
		if tr.Principal == lifecycle.NoPrincipal {
			k = v.Person(tr.Person).Key
		} else {
			k = v.Principal(tr.Principal).Key
		}
		if tr.Cred != lifecycle.NoCred {
			ext = v.Ext(tr.Cred)
		}
		out[k] = append(out[k], fmt.Sprintf("%d %s %s %s %v %s", tr.At, ext, tr.Op, tr.To, tr.Logged, tr.Cause))
	}
	return out
}

func TestDeterminism(t *testing.T) {
	pol := busyPolicy()
	a, b := build(7, 300, 90, pol), build(7, 300, 90, pol)
	if !slices.Equal(a.Transitions(), b.Transitions()) {
		t.Fatal("same inputs gave different transitions")
	}
	pa, pb := project(a), project(b)
	for k, h := range pa {
		if !slices.Equal(h, pb[k]) {
			t.Fatalf("%s differs between identical builds", k)
		}
	}

	// Adding principals, in front and in between, must not change anyone else's history.
	bl := lifecycle.NewBuilder(7, start, start+90*day, pol)
	bl.AddPrincipal("aws/222222222222/newcomer", "222222222222", "newcomer")
	for i := 299; i >= 0; i-- { // reverse order too
		bl.AddPrincipal(key(i), "111111111111", fmt.Sprintf("svc-%05d", i))
		bl.AddPrincipal(fmt.Sprintf("aws/222222222222/extra-%d", i), "222222222222", "extra")
	}
	pc := project(bl.Freeze())
	for k, h := range pa {
		if !slices.Equal(h, pc[k]) {
			t.Fatalf("%s changed when other principals were added:\n%v\n%v", k, h, pc[k])
		}
	}
	if d := project(build(8, 300, 90, pol)); slices.Equal(d[key(0)], pa[key(0)]) {
		t.Fatal("a different seed gave the same history")
	}
}

func TestZeroPolicyIsOff(t *testing.T) {
	v := build(1, 50, 30, lifecycle.Policy{})
	if len(v.Transitions()) != 0 {
		t.Fatalf("zero policy planned %d transitions", len(v.Transitions()))
	}
	for p := range 50 {
		pid := lifecycle.PrincipalID(p)
		if _, n := v.Creds(pid); n != 1 {
			t.Fatalf("principal %d has %d keys", p, n)
		}
		for _, at := range []int64{start, start + 15*day, start + 30*day} {
			if c, s := v.Signing(pid, 3, at); c == lifecycle.NoCred || s != lifecycle.Active {
				t.Fatalf("principal %d at %d: %d %s", p, at, c, s)
			}
			if v.PrincipalState(pid, at) != lifecycle.Active {
				t.Fatal("principal not active")
			}
		}
	}
}

func TestExtIDs(t *testing.T) {
	v := build(3, 2000, 90, busyPolicy())
	seen := map[string]bool{}
	for c := range v.Stats().Segments {
		e := v.Ext(lifecycle.CredID(c))
		if len(e) != 20 || !strings.HasPrefix(e, "AKIAEXAMPLE") || strings.Trim(e[4:], "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			t.Fatalf("bad key id %q", e)
		}
		if seen[e] {
			t.Fatalf("duplicate key id %q", e)
		}
		seen[e] = true
		if v.Credential(lifecycle.CredID(c)).Ext != e {
			t.Fatal("Credential and Ext disagree")
		}
	}
}

// checkPlan asserts the plan's invariants for every principal.
func checkPlan(t *testing.T, v *lifecycle.View, pol lifecycle.Policy) {
	t.Helper()
	tr := v.Transitions()
	ws, we := v.Window()
	for i, x := range tr {
		if x.At < ws || x.At > we {
			t.Fatalf("transition outside the window: %+v", x)
		}
		if i > 0 && tr[i-1].At > x.At {
			t.Fatalf("transitions out of order at %d", i)
		}
		cleanup := x.Cause == lifecycle.CauseCleanup && x.Op == lifecycle.OpDelete
		switch x.Cause {
		case lifecycle.CauseOffboarding, lifecycle.CauseScenario:
			// Offboarding (checked by checkOffboarding): only a leave and a missed cleanup are unlogged, and an
			// owned deactivation, which the incident renders.
			unlogged := x.Op == lifecycle.OpLeave || x.Op == lifecycle.OpMissedCleanup || x.Cause == lifecycle.CauseScenario
			if x.Logged == unlogged || x.Op < lifecycle.OpDelete || (x.Cause == lifecycle.CauseScenario && x.Principal != lifecycle.NoPrincipal) {
				t.Fatalf("bad offboarding flags: %+v", x)
			}
			continue
		}
		if x.Logged != (x.Op != lifecycle.OpSwitch) || (x.Cause != lifecycle.CauseRotation && !cleanup) {
			t.Fatalf("bad flags: %+v", x)
		}
	}
	for p := range v.NumPrincipals() {
		pid := lifecycle.PrincipalID(p)
		first, n := v.Creds(pid)
		if c0, _, _ := v.Times(first); c0 >= ws {
			t.Fatalf("principal %d: initial key created inside the window", p)
		}
		var times []int64
		for c := first; c < first+lifecycle.CredID(n); c++ {
			cr, di, de := v.Times(c)
			if cr > di || di > de {
				t.Fatalf("principal %d key %d: created %d disabled %d deleted %d", p, c, cr, di, de)
			}
			if di == math.MaxInt64 && de != math.MaxInt64 {
				t.Fatalf("deleted without being disabled")
			}
			times = append(times, cr)
			if c+1 < first+lifecycle.CredID(n) {
				// The old key is disabled exactly when callers switch, or never (left active), or, when a rotation
				// left it active, deleted outright by the cleanup before the next rotation (disabled == deleted).
				next, _, _ := v.Times(c + 1)
				offboarded := offboardDelete(v, c, de)
				switch {
				case di != math.MaxInt64 && di == de:
					if di >= ws && di <= we && !hasCleanup(v, c, di) && !offboarded {
						t.Fatalf("principal %d key %d: deleted at %d with no cleanup transition", p, c, di)
					}
				case offboarded:
					// Disabled by its rotation, deleted early by the offboarding cleanup.
				case di != math.MaxInt64:
					sw := switchOf(v, c+1)
					if di != sw {
						t.Fatalf("old key disabled at %d, switch at %d", di, sw)
					}
					if gap := float64(de-di) / float64(day); gap < pol.DisableToDeleteDays.Min || gap > pol.DisableToDeleteDays.Max {
						t.Fatalf("disable to delete %.2f days outside policy", gap)
					}
				}
				if next <= cr {
					t.Fatal("keys not in creation order")
				}
			}
		}
		// At most two keys exist at any creation time (key counts only rise at creations).
		for _, at := range times {
			live := 0
			for c := first; c < first+lifecycle.CredID(n); c++ {
				if v.CredState(c, at) == lifecycle.Active || v.CredState(c, at) == lifecycle.Disabled {
					live++
				}
			}
			if live > 2 {
				t.Fatalf("principal %d has %d keys at %d", p, live, at)
			}
		}
	}
}

// offboardDelete reports whether key c is deleted at at by its owner's offboarding cleanup: the plan holds the
// delete (in the window), or the principal's cleanup was due at or before at (before the window).
func offboardDelete(v *lifecycle.View, c lifecycle.CredID, at int64) bool {
	for _, x := range v.Transitions() {
		if x.Cred == c && x.At == at && x.Op == lifecycle.OpDelete && x.Cause == lifecycle.CauseOffboarding {
			return true
		}
	}
	due, missed := v.Offboarding(v.Credential(c).Principal)
	ws, _ := v.Window()
	return !missed && due <= at && at < ws
}

// hasCleanup reports whether the plan holds the cleanup delete of key c at at.
func hasCleanup(v *lifecycle.View, c lifecycle.CredID, at int64) bool {
	for _, x := range v.Transitions() {
		if x.Cred == c && x.At == at && x.Op == lifecycle.OpDelete && x.Cause == lifecycle.CauseCleanup {
			return true
		}
	}
	return false
}

// switchOf finds the planned switch time of key c from the transitions, or from Signing when the switch was
// before the window.
func switchOf(v *lifecycle.View, c lifecycle.CredID) int64 {
	for _, x := range v.Transitions() {
		if x.Cred == c && x.Op == lifecycle.OpSwitch {
			return x.At
		}
	}
	_, di, _ := v.Times(c - 1)
	return di // switch before the window: disable time is the only record left
}

func TestPlanInvariants(t *testing.T) {
	for _, pol := range []lifecycle.Policy{defaultPolicy(), busyPolicy()} {
		for seed := range uint64(20) {
			v := build(seed, 200, 90, pol)
			checkPlan(t, v, pol)
		}
	}
}

func TestRotationShape(t *testing.T) {
	pol := busyPolicy()
	pol.LeftActiveShare = 0
	v := build(11, 500, 90, pol)
	byCred := map[lifecycle.CredID][]lifecycle.Transition{}
	for _, x := range v.Transitions() {
		byCred[x.Cred] = append(byCred[x.Cred], x)
	}
	creates, disables, deletes := 0, 0, 0
	for c, xs := range byCred {
		for i, x := range xs {
			switch x.Op {
			case lifecycle.OpCreate:
				creates++
				if i+1 < len(xs) && xs[i+1].Op == lifecycle.OpSwitch {
					h := float64(xs[i+1].At-x.At) / float64(hour)
					if h < pol.OverlapHours.Min || h > pol.OverlapHours.Max {
						t.Fatalf("key %d overlap %.2f h outside policy", c, h)
					}
				}
			case lifecycle.OpDisable:
				disables++
			case lifecycle.OpDelete:
				deletes++
				if i > 0 && xs[i-1].Op != lifecycle.OpDisable {
					t.Fatalf("key %d deleted without a disable before it", c)
				}
			}
		}
	}
	if creates < 5 || disables < 5 || deletes < 5 {
		t.Fatalf("too few rotations: %d creates, %d disables, %d deletes", creates, disables, deletes)
	}
}

// rotations yields, for every in-window rotation, the old key, the new key and the create and switch times.
func rotations(v *lifecycle.View) (out [][4]int64) {
	creates := map[lifecycle.CredID]int64{}
	for _, x := range v.Transitions() {
		switch x.Op {
		case lifecycle.OpCreate:
			creates[x.Cred] = x.At
		case lifecycle.OpSwitch:
			if cr, ok := creates[x.Cred]; ok {
				out = append(out, [4]int64{int64(x.Cred - 1), int64(x.Cred), cr, x.At})
			}
		}
	}
	return out
}

func TestOverlapPinsCallers(t *testing.T) {
	v := build(5, 300, 90, busyPolicy())
	sawOld, sawNew := false, false
	for _, r := range rotations(v) {
		p := v.Credential(lifecycle.CredID(r[1])).Principal
		for caller := range uint8(16) {
			var first lifecycle.CredID
			for i := range 20 {
				at := r[2] + (r[3]-r[2])*int64(i)/20
				c, s := v.Signing(p, caller, at)
				if s != lifecycle.Active {
					t.Fatalf("caller signs with a %s key during the overlap", s)
				}
				if i == 0 {
					first = c
				} else if c != first {
					t.Fatalf("caller %d alternated keys during the overlap", caller)
				}
			}
			sawOld = sawOld || int64(first) == r[0]
			sawNew = sawNew || int64(first) == r[1]
		}
	}
	if !sawOld || !sawNew {
		t.Fatalf("overlap pinning is one-sided: old %v new %v", sawOld, sawNew)
	}
}

func TestLeftActiveShare(t *testing.T) {
	for _, share := range []float64{0, 0.5, 1} {
		pol := busyPolicy()
		pol.LeftActiveShare = share
		pol.LeftoverCleanupDays = lifecycle.Range{Min: 0.5, Max: 2}
		v := build(9, 2000, 90, pol)
		checkPlan(t, v, pol)
		rot, left, cleaned := 0, 0, 0
		for _, r := range rotations(v) {
			rot++
			if _, di, _ := v.Times(lifecycle.CredID(r[0])); di != r[3] {
				left++ // the old key was not disabled at the switch: left active
			}
		}
		// Rotations go on after a left-active one: the next rotation deletes the leftover first, as a cleanup,
		// and creates its key one second later, so a user never holds three keys.
		for _, x := range v.Transitions() {
			if x.Cause != lifecycle.CauseCleanup {
				continue
			}
			cleaned++
			p := v.Credential(x.Cred).Principal
			first, n := v.Creds(p)
			for c := x.Cred + 1; c < first+lifecycle.CredID(n); c++ {
				if cr, _, _ := v.Times(c); cr > x.At {
					if cr != x.At+1e6 {
						t.Fatalf("key created %d µs after the cleanup, want one second", cr-x.At)
					}
					break
				}
			}
		}
		got := float64(left) / float64(rot)
		if math.Abs(got-share) > 0.05 {
			t.Fatalf("left-active share %.3f, want %.2f (%d rotations)", got, share, rot)
		}
		if (share > 0) != (cleaned > 0) {
			t.Fatalf("share %.1f: %d cleanups", share, cleaned)
		}
		if share == 1 && cleaned < rot/2 {
			t.Fatalf("share 1: only %d cleanups for %d rotations: rotations stalled", cleaned, rot)
		}
	}
}

func TestStaleCallers(t *testing.T) {
	for _, share := range []float64{0, 0.3, 1} {
		pol := busyPolicy()
		pol.LeftActiveShare = 0
		pol.StaleCallerShare = share
		pol.StaleLagHours = lifecycle.Range{Min: 2, Max: 2}
		v := build(13, 1000, 90, pol)
		stale, total := 0, 0
		for _, r := range rotations(v) {
			p := v.Credential(lifecycle.CredID(r[1])).Principal
			for caller := range uint8(32) {
				total++
				c, s := v.Signing(p, caller, r[3]+hour) // inside the stale lag
				if int64(c) == r[0] {
					stale++
					if s != lifecycle.Disabled {
						t.Fatalf("stale caller presents a %s old key", s)
					}
				}
				if c, s := v.Signing(p, caller, r[3]+2*hour); int64(c) != r[1] || s != lifecycle.Active {
					t.Fatalf("caller not on the new key after the lag: %d %s", c, s)
				}
			}
		}
		got := float64(stale) / float64(total)
		if math.Abs(got-share) > 0.03 {
			t.Fatalf("stale share %.3f, want %.2f", got, share)
		}
	}
}

func TestSigningNoAllocs(t *testing.T) {
	v := build(1, 100, 90, busyPolicy())
	allocs := testing.AllocsPerRun(1000, func() {
		v.Signing(lifecycle.PrincipalID(42), 7, start+45*day)
		_ = v.Ext(3)
	})
	if allocs != 0 {
		t.Fatalf("Signing allocates %.1f times", allocs)
	}
}

func TestStats(t *testing.T) {
	v := build(1, 1000, 90, defaultPolicy())
	s := v.Stats()
	if s.Principals != 1000 || s.Segments < 1000 || s.TableBytes <= 0 || s.BuildNs <= 0 || s.Transitions != len(v.Transitions()) {
		t.Fatalf("bad stats %+v", s)
	}
}

func TestAddPrincipalIdempotentAndFrozen(t *testing.T) {
	b := lifecycle.NewBuilder(1, start, start+day, defaultPolicy())
	a := b.AddPrincipal("k", "111111111111", "u")
	if b.AddPrincipal("k", "111111111111", "u") != a {
		t.Fatal("same key got a new id")
	}
	b.Freeze()
	defer func() {
		if recover() == nil {
			t.Fatal("AddPrincipal after Freeze did not panic")
		}
	}()
	b.AddPrincipal("other", "111111111111", "v")
}

func FuzzPlan(f *testing.F) {
	for _, s := range []uint64{0, 1, 2, 99, 1 << 40} {
		f.Add(s, 6.0, 0.1, 0.05)
	}
	f.Fuzz(func(t *testing.T, seed uint64, perMonth, leftShare, staleShare float64) {
		if math.IsNaN(perMonth) || perMonth < 0 || perMonth > 30 {
			t.Skip()
		}
		pol := busyPolicy()
		pol.RotatePerMonth, pol.LeftActiveShare, pol.StaleCallerShare = perMonth, leftShare, staleShare
		v := build(seed, 40, 60, pol)
		checkPlan(t, v, pol)
		for p := range v.NumPrincipals() {
			for at := start; at <= start+60*day; at += 7 * hour {
				if c, s := v.Signing(lifecycle.PrincipalID(p), uint8(at), at); c == lifecycle.NoCred || s == lifecycle.Absent {
					t.Fatalf("no key at %d", at)
				}
			}
		}
	})
}

func TestManySeeds(t *testing.T) {
	n := 300
	if testing.Short() {
		n = 50
	}
	for seed := range uint64(n) {
		pol := busyPolicy()
		pol.LeftActiveShare = float64(seed%7) / 10
		checkPlan(t, build(seed*7919, 30, 60, pol), pol)
	}
}

func BenchmarkSigning(b *testing.B) {
	const n = 100_000
	v := build(1, n, 90, defaultPolicy())
	const q = 1 << 16
	ps, ats := make([]lifecycle.PrincipalID, q), make([]int64, q)
	x := uint64(12345)
	for i := range q {
		x = x*6364136223846793005 + 1442695040888963407
		ps[i] = lifecycle.PrincipalID((x >> 33) % n)
		ats[i] = start + int64((x>>13)%uint64(90*day))
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink lifecycle.CredID
	for i := 0; b.Loop(); i++ {
		j := i & (q - 1)
		c, _ := v.Signing(ps[j], uint8(i), ats[j])
		sink += c
	}
	_ = sink
}

func BenchmarkBuild(b *testing.B) {
	const n = 100_000
	keys := make([]string, n)
	for i := range keys {
		keys[i] = key(i)
	}
	for _, bc := range []struct {
		name string
		pol  lifecycle.Policy
		grow bool
	}{{"default", defaultPolicy(), false}, {"default-grow", defaultPolicy(), true}, {"busy-grow", busyPolicy(), true}} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			var s lifecycle.Stats
			for b.Loop() {
				bl := lifecycle.NewBuilder(1, start, start+90*day, bc.pol)
				if bc.grow {
					bl.Grow(n)
				}
				for _, k := range keys {
					bl.AddPrincipal(k, "111111111111", "svc")
				}
				s = bl.Freeze().Stats()
			}
			b.ReportMetric(float64(s.Segments), "segments")
			b.ReportMetric(float64(s.Transitions), "transitions")
			b.ReportMetric(float64(s.TableBytes), "table-bytes")
		})
	}
}

// The cleanup delay is drawn on every rotation, used or not: with no left-active rotation, changing it changes
// nothing, so one setting never shifts the draws behind another.
func TestCleanupDrawKeepsStreamsAligned(t *testing.T) {
	a, b := busyPolicy(), busyPolicy()
	a.LeftActiveShare, b.LeftActiveShare = 0, 0
	a.LeftoverCleanupDays, b.LeftoverCleanupDays = lifecycle.Range{Min: 0, Max: 1}, lifecycle.Range{Min: 5, Max: 9}
	va, vb := build(21, 200, 90, a), build(21, 200, 90, b)
	ta, tb := va.Transitions(), vb.Transitions()
	if len(ta) == 0 || len(ta) != len(tb) {
		t.Fatalf("%d vs %d transitions", len(ta), len(tb))
	}
	for i := range ta {
		if ta[i] != tb[i] {
			t.Fatalf("transition %d differs: %+v vs %+v", i, ta[i], tb[i])
		}
	}
}
