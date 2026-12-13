package core

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

func TestLifecyclePrincipalLookup(t *testing.T) {
	b := lifecycle.NewBuilder(1, 0, 86400e6, lifecycle.Policy{LookbackDays: 1})
	b.AddPrincipal("k1", "111111111111", "deploy")
	b.AddPrincipal("k2", "222222222222", "deploy")
	l := NewLifecycle(b.Freeze())
	if id, ok := l.Principal("222222222222", "deploy"); !ok || id != 1 {
		t.Fatalf("got %d %v", id, ok)
	}
	if _, ok := l.Principal("111111111111", "other"); ok {
		t.Fatal("found a principal that was never planned")
	}
	var none *Lifecycle
	if _, ok := none.Principal("111111111111", "deploy"); ok {
		t.Fatal("nil plan found a principal")
	}
}

func TestLifecycleLeft(t *testing.T) {
	b := lifecycle.NewBuilder(1, 0, 10*86400e6, lifecycle.Policy{LookbackDays: 1})
	b.AddPerson(lifecycle.PersonSpec{Key: PersonKeyPrefix + "a"})
	b.AddPerson(lifecycle.PersonSpec{Key: PersonKeyPrefix + "b", LeftAt: 5 * 86400e6})
	b.AddPerson(lifecycle.PersonSpec{Key: "other/c", LeftAt: 1})
	l := NewLifecycle(b.Freeze())
	if id, ok := l.PersonID("b"); !ok || id != 1 {
		t.Fatalf("PersonID b: %d %v", id, ok)
	}
	if _, ok := l.PersonID("c"); ok {
		t.Fatal("a key without the person prefix maps to a handle")
	}
	for _, c := range []struct {
		h    string
		ts   float64
		left bool
	}{{"b", 4 * 86400, false}, {"b", 5 * 86400, true}, {"b", 1, false}, {"a", 9 * 86400, false}, {"nobody", 9 * 86400, false}} {
		if got := l.Left(c.h, c.ts); got != c.left {
			t.Fatalf("Left(%s, %v) = %v", c.h, c.ts, got)
		}
	}
	var none *Lifecycle
	if none.Left("b", 9*86400) {
		t.Fatal("nil plan says someone left")
	}
	if _, ok := none.PersonID("b"); ok {
		t.Fatal("nil plan found a person")
	}
	// Nobody leaves: no cursor, nobody has left.
	b2 := lifecycle.NewBuilder(1, 0, 86400e6, lifecycle.Policy{LookbackDays: 1})
	b2.AddPerson(lifecycle.PersonSpec{Key: PersonKeyPrefix + "a"})
	if l2 := NewLifecycle(b2.Freeze()); l2.Left("a", 10) {
		t.Fatal("left without a leave")
	}
}
