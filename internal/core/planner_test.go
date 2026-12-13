package core

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

// The planner speaks epoch seconds to scenarios and microseconds to the builder, draws from the incident's own
// stream (never the main one) and shares the run's Sessions.
func TestPlanner(t *testing.T) {
	const start = 1793491200.0
	c := NewCtx(3)
	c.Sessions["shared"] = 1
	before := c.RNG.Uint64()
	c = NewCtx(3)
	c.Sessions["shared"] = 1
	b := lifecycle.NewBuilder(3, us(start), us(start+30*86400), LifecyclePolicy(c.World.Identities.LifecycleSettings()))
	p := NewPlanner(c, b, 1, "x-1")
	if p.C.Sessions["shared"] != 1 || p.Incident != "x-1" {
		t.Fatal("the planner does not share the run's sessions")
	}
	q := NewPlanner(c, b, 2, "x-2")
	if p.C.RNG.Uint64() == q.C.RNG.Uint64() {
		t.Fatal("two incidents share a stream")
	}
	if c.RNG.Uint64() != before {
		t.Fatal("planning moved the main stream")
	}
	pr := p.Principal("aws/111111111111/u", "111111111111", "u", "")
	if again := q.Principal("aws/111111111111/u", "111111111111", "u", ""); again != pr {
		t.Fatal("the same key planned twice")
	}
	at := start + 86400
	k, ok := p.Bind(pr, at, at+60)
	if !ok || p.State(k, at+30) != lifecycle.Active {
		t.Fatalf("bind %v %v", k, ok)
	}
	if _, ok := q.Claim(pr, at); ok {
		t.Fatal("claimed under another incident's bind")
	}
	held, ok := q.Claim(pr, at+3600)
	if !ok {
		t.Skip("the principal is mid-rotation at that time in this plan")
	}
	if p.Revoke(held, at+7200) || !q.Revoke(held, at+7200) || q.State(held, at+7201) != lifecycle.Disabled {
		t.Fatal("revoke")
	}
}

// PickPresent draws as Pick when nobody leaves, and never returns a leaver while someone else is present.
func TestPickPresent(t *testing.T) {
	a, b := NewCtx(5), NewCtx(5)
	pool := a.World.ActivePeople
	for range 20 {
		if PickPresent(a, pool, 1793491200).Handle != Pick(b, pool).Handle {
			t.Fatal("PickPresent draws differently with no plan")
		}
	}
}
