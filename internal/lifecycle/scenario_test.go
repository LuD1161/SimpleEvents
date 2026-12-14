package lifecycle_test

import (
	"fmt"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

// rotating finds a principal and a rotation of it inside the window: the old key, its disable time and its delete
// time. Rotations without a disable (left active) are skipped.
func rotating(t *testing.T, n int) (lifecycle.PrincipalID, lifecycle.CredID, int64, int64, int64) {
	t.Helper()
	// Build a throwaway copy to read the plan, then look the same principal up in b (same seed, same keys).
	probe := lifecycle.NewBuilder(7, start, start+30*day, busyPolicy())
	for i := range n {
		probe.AddPrincipal(key(i), "111111111111", "u")
	}
	v := probe.Freeze()
	for _, tr := range v.Transitions() {
		if tr.Op != lifecycle.OpDisable {
			continue
		}
		_, di, de := v.Times(tr.Cred)
		first, cnt := v.Creds(tr.Principal)
		if de-di > 2*hour && tr.Cred+1 < first+lifecycle.CredID(cnt) {
			next, _, _ := v.Times(tr.Cred + 1)
			if next > start+hour && di-next > hour {
				return tr.Principal, tr.Cred - first, next, di, de
			}
		}
	}
	t.Fatal("no rotation with a disable in the window")
	return 0, 0, 0, 0, 0
}

func newBusy(n int) *lifecycle.Builder {
	b := lifecycle.NewBuilder(7, start, start+30*day, busyPolicy())
	for i := range n {
		b.AddPrincipal(key(i), "111111111111", "u")
	}
	return b
}

func TestBindHoldsTheKeyUntilItsLastUse(t *testing.T) {
	const n = 20
	p, ord, next, di, de := rotating(t, n)
	b := newBusy(n)
	// An incident starts just before the new key exists and runs an hour past the old key's disable.
	from, until := next-10*1e6, di+hour
	ref, ok := b.Bind(p, from, until, 1)
	if !ok {
		t.Fatal("bind refused")
	}
	v := b.Freeze()
	c := v.Key(ref)
	first, _ := v.Creds(p)
	if c != first+ord {
		t.Fatalf("bound key %d, want the rotating old key %d", c, first+ord)
	}
	_, gotDi, gotDe := v.Times(c)
	if gotDi != until+1e6 || gotDe != de {
		t.Fatalf("disable %d delete %d, want disable %d (one second after the last use) and delete %d", gotDi, gotDe, until+1e6, de)
	}
	for at := from; at <= until; at += 60 * 1e6 {
		if v.CredState(c, at) != lifecycle.Active {
			t.Fatalf("bound key not active at %d", at)
		}
	}
	moved := false
	for _, tr := range v.Transitions() {
		if tr.Cred == c && tr.Op == lifecycle.OpDisable {
			moved = tr.At == gotDi
		}
	}
	if !moved {
		t.Fatal("the disable transition did not move with the key")
	}
	if s := v.ScenarioStats(); s.Binds != 1 || s.Holds != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestBindRefusals(t *testing.T) {
	b := newBusy(3)
	if _, ok := b.Bind(0, start-500*day, start-500*day, 1); ok {
		t.Fatal("bound a key before the principal existed")
	}
	if _, ok := b.Bind(0, start+day, start, 1); ok {
		t.Fatal("bound a reversed span")
	}
	if _, ok := b.Bind(9, start, start, 1); ok {
		t.Fatal("bound an unknown principal")
	}
	// A claim by another incident blocks binds that reach it, not binds that end before it.
	at := start + 10*day
	if _, ok := b.Claim(1, at, 2); !ok {
		// The principal may be mid-rotation at that time: try a few later times.
		claimed := false
		for d := int64(1); d < 20 && !claimed; d++ {
			at = start + 10*day + d*hour*7
			_, claimed = b.Claim(1, at, 2)
		}
		if !claimed {
			t.Skip("no quiet moment to claim in this plan")
		}
	}
	if _, ok := b.Bind(1, at-hour, at+hour, 1); ok {
		t.Fatal("bound a key into another incident's claim")
	}
	if _, ok := b.Bind(1, at+hour, at+2*hour, 2); !ok {
		t.Fatal("the claiming incident cannot bind its own principal")
	}
	b.Freeze()
	if _, ok := b.Bind(0, start, start, 1); ok {
		t.Fatal("bound after Freeze")
	}
}

func TestClaimAndRevoke(t *testing.T) {
	b := newBusy(5)
	var p lifecycle.PrincipalID = 2
	var at int64
	var liveRef lifecycle.KeyRef
	ok := false
	for at = start + day; at < start+29*day && !ok; at += hour {
		liveRef, ok = b.Claim(p, at, 4)
	}
	if !ok {
		t.Fatal("no quiet moment to claim")
	}
	at -= hour
	if _, ok := b.Claim(p, at+day, 5); ok {
		t.Fatal("claimed a principal twice")
	}
	if b.Revoke(liveRef, at+hour, 5) {
		t.Fatal("revoked a key another incident claimed")
	}
	if b.Revoke(liveRef, at-hour, 4) {
		t.Fatal("revoked before the claim")
	}
	rev := at + 2*hour
	if !b.Revoke(liveRef, rev, 4) {
		t.Fatal("revoke refused")
	}
	if b.Revoke(liveRef, rev+hour, 4) {
		t.Fatal("revoked a key that is already disabled")
	}
	v := b.Freeze()
	live := v.Key(liveRef)
	first, n := v.Creds(p)
	for c := first; c < first+lifecycle.CredID(n); c++ {
		cr, di, de := v.Times(c)
		switch {
		case c == live:
			if di != rev || de != 1<<63-1 {
				t.Fatalf("revoked key: disable %d delete %d, want %d and never", di, de, rev)
			}
		case cr <= at && de > at:
			t.Fatalf("key %d live at the claim besides the claimed key", c)
		}
	}
	nScenario := 0
	for _, tr := range v.Transitions() {
		if tr.Principal != p {
			continue
		}
		if tr.At > at && tr.Cause != lifecycle.CauseScenario {
			t.Fatalf("a baseline change after the claim survived: %+v", tr)
		}
		if tr.Cause == lifecycle.CauseScenario {
			nScenario++
			if tr.Cred != live || tr.Op != lifecycle.OpDisable || !tr.Logged || tr.At != rev {
				t.Fatalf("scenario transition %+v", tr)
			}
		}
	}
	if nScenario != 1 {
		t.Fatalf("%d scenario transitions, want 1", nScenario)
	}
	if c, st := v.Signing(p, 0, rev+1); c != live || st != lifecycle.Disabled {
		t.Fatalf("signing after the revoke: %d %v", c, st)
	}
	if s := v.ScenarioStats(); s.Claims != 1 || s.Revokes != 1 || s.Refusals < 4 {
		t.Fatalf("stats %+v", s)
	}
}

func TestClaimRefusesAnotherIncidentsBind(t *testing.T) {
	b := newBusy(5)
	var p lifecycle.PrincipalID = 3
	at := start + 3*day
	c, ok := b.Bind(p, at, at+hour, 1)
	if !ok {
		t.Skip("principal not bindable at that time")
	}
	if _, ok := b.Claim(p, at+hour/2, 2); ok {
		t.Fatal("claimed a principal while another incident still signs with its key")
	}
	if b.KeyState(c, at) != lifecycle.Active {
		t.Fatal("KeyState disagrees with the bind")
	}
	if s, e := b.Window(); s != start || e != start+30*day {
		t.Fatal("window")
	}
}

// OwnLeaveThen gives the leave back when the incident cannot use the person: the frozen plan is the one built
// without the incident, and a successful use keeps the owned leave.
func TestOwnLeaveThenRollsBack(t *testing.T) {
	mk := func() (*lifecycle.Builder, lifecycle.PersonID) {
		b := lifecycle.NewBuilder(9, start, start+30*day, offPolicy())
		var who lifecycle.PersonID
		for i := range 6 {
			id := b.AddPerson(lifecycle.PersonSpec{Key: fmt.Sprintf("person/p%d", i), Offboarded: i%2 == 0})
			if i == 2 {
				who = id
			}
		}
		for i := range 6 {
			b.AddOwnedPrincipal(fmt.Sprintf("aws/111111111111/p%d-cli", i), "111111111111", fmt.Sprintf("p%d-cli", i), lifecycle.PersonID(i))
		}
		return b, who
	}
	plain, _ := mk()
	want := project(plain.Freeze())
	b, who := mk()
	err := b.OwnLeaveThen(lifecycle.Leave{Person: who, LeftAt: start - day, DeactivatedAt: start + day, Incident: "x-1"}, func() bool { return false })
	if err == nil {
		t.Fatal("a refused use kept the leave")
	}
	if b.Person(who).Incident != "" {
		t.Fatal("the person's facts were not given back")
	}
	if got := project(b.Freeze()); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("plan after a rolled-back leave differs:\n%v\n---\n%v", got, want)
	}
	b2, who2 := mk()
	if err := b2.OwnLeaveThen(lifecycle.Leave{Person: who2, LeftAt: start - day, DeactivatedAt: start + day, Incident: "x-1"}, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if b2.Person(who2).Incident != "x-1" {
		t.Fatal("a used leave was not kept")
	}
	if err := b2.OwnLeaveThen(lifecycle.Leave{Person: 99, Incident: "x-2"}, func() bool { return true }); err == nil {
		t.Fatal("unknown person accepted")
	}
}
