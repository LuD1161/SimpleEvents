package engine

import (
	"slices"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// lcFake is a source with one planned principal: its baseline signs with the planned key and renders a NoEvent
// when that key is dead; each logged transition renders one record.
type lcFake struct{ fake }

func (lcFake) LifecyclePrincipals(*world.World) []core.PrincipalSpec {
	return []core.PrincipalSpec{{Key: "fake/acct/bot", Scope: "acct", Name: "bot"}}
}

func (f lcFake) RenderTransition(c *core.Ctx, _ *core.Lifecycle, t lifecycle.Transition) (core.Ev, bool) {
	e := f.mk(c, float64(t.At)/usPerSecond, "", "")
	e.Changes = []core.Change{{Subject: "bot", Entity: "fake:bot", Action: "update", SourceAction: t.Op.String(), Cause: t.Cause.String()}}
	return e, true
}

func (lcFake) PreWindow(l *core.Lifecycle, start float64) []core.TimelineRow {
	return []core.TimelineRow{{Source: "a.log", SourceEventID: "pre-window:bot", PreWindow: true}}
}

func (f lcFake) Baseline(c *core.Ctx, ts float64) core.Ev {
	if l := c.Lifecycle; l != nil {
		p, ok := l.Principal("acct", "bot")
		if _, st := l.View.Signing(p, uint8(c.Intn(4)), micros(ts)); ok && st != lifecycle.Active {
			l.DeadUses++
			lab := core.NewNoEventLabel(f.kind, ts, core.NoEvent{Reason: core.ReasonAuthRejected}, core.LabelOpts{})
			return core.Ev{TS: ts, Source: f.kind, Label: lab, NoEvent: true}
		}
	}
	return f.mk(c, ts, "", "")
}

func lcWorld(stale float64) *world.World {
	w := *world.Default()
	cp := *config.DefaultLifecycle()
	lc := &cp
	perDay := 6.0
	k := &lc.Credentials.LongLivedKey
	k.Rotate = config.Rate{PerDay: &perDay}
	k.LeftActiveShare, k.StaleCallerShare = 0, stale
	k.OverlapHours, k.DisableToDeleteDays, k.StaleLagHours = config.Range{Min: 0.1, Max: 0.5}, config.Range{Min: 0.05, Max: 0.1}, config.Range{Min: 1, Max: 2}
	w.Identities.Lifecycle = lc
	return &w
}

func TestLifecyclePinsRecordsAndKeepsTheCount(t *testing.T) {
	r := &core.Registry{}
	r.Register(lcFake{fake{"a", "a.log"}})
	p := Plan{Count: 5000, Start: end - 3*86400, End: end, Mix: []core.Weighted{mix("a", 1)}}
	var truth []core.TimelineRow
	p.Timeline = &truth
	c := core.NewCtxWorld(5, lcWorld(0.2))
	seq, err := Generate(r, c, p)
	if err != nil {
		t.Fatal(err)
	}
	emitted, pinned, dead := 0, 0, 0
	last := 0.0
	for due, e := range seq {
		if due < last {
			t.Fatalf("out of order at %v", due)
		}
		last = due
		switch {
		case e.NoEvent:
			dead++
		case e.Changes != nil:
			pinned++
			emitted++
		default:
			emitted++
		}
	}
	st, ok := StatsOf(c)
	if !ok || st.Principals != 1 || st.Pinned == 0 || int(st.Pinned) != pinned || int(st.DeadUses) != dead || dead == 0 {
		t.Fatalf("stats %+v ok %v, pinned %d dead %d", st, ok, pinned, dead)
	}
	if emitted != p.Count {
		t.Fatalf("emitted %d events, want exactly %d", emitted, p.Count)
	}
	// The six offboarded people of the default world left before the window: each has a left fact row.
	var facts []core.TimelineRow
	truth = slices.DeleteFunc(truth, func(r core.TimelineRow) bool {
		if r.Fact != "" {
			facts = append(facts, r)
		}
		return r.Fact != ""
	})
	if len(truth) != pinned+1 || !truth[0].PreWindow || truth[1].Cause != "rotation" {
		t.Fatalf("truth: %d rows for %d pinned, first %+v", len(truth), pinned, truth[0])
	}
	left := 0
	for _, f := range facts {
		if f.Fact == core.FactLeft && f.PreWindow && f.Source == core.FactSource && f.Cause == "offboarding" {
			left++
		}
	}
	if left != len(world.Default().Offboarded) {
		t.Fatalf("%d pre-window left facts, want %d: %+v", left, len(world.Default().Offboarded), facts)
	}
	// The count check includes pinned records.
	p.Count, p.Timeline = pinned-1, nil
	if _, err := Generate(r, core.NewCtxWorld(5, lcWorld(0.2)), p); err == nil {
		t.Fatal("a count below the pinned records was accepted")
	}
}

// Lifecycles are always on: a world whose configuration leaves the block out plans with the built-in values.
func TestLifecycleAlwaysOn(t *testing.T) {
	r := &core.Registry{}
	r.Register(lcFake{fake{"a", "a.log"}})
	w := *world.Default()
	w.Identities.Lifecycle = nil
	c := core.NewCtxWorld(5, &w)
	if _, err := Generate(r, c, Plan{Count: 100, Start: end - 86400, End: end, Mix: []core.Weighted{mix("a", 1)}}); err != nil {
		t.Fatal(err)
	}
	if st, ok := StatsOf(c); !ok || st.Principals != 1 {
		t.Fatalf("no plan with the block left out: %+v %v", st, ok)
	}
	var none *core.Lifecycle
	if l, ok := none.Principal("acct", "bot"); ok || l != 0 {
		t.Fatal("nil plan found a principal")
	}
}

// A source whose every call is dead for a while cannot fill its slots: the redraw is bounded, the run ends, and
// those slots stay empty.
func TestLifecycleRedrawIsBounded(t *testing.T) {
	r := &core.Registry{}
	r.Register(lcFake{fake{"a", "a.log"}})
	c := core.NewCtxWorld(5, lcWorld(1))
	seq, err := Generate(r, c, Plan{Count: 5000, Start: end - 3*86400, End: end, Mix: []core.Weighted{mix("a", 1)}})
	if err != nil {
		t.Fatal(err)
	}
	emitted := 0
	for _, e := range seq {
		if !e.NoEvent {
			emitted++
		}
	}
	if st, _ := StatsOf(c); emitted >= 5000 || st.DeadUses == 0 {
		t.Fatalf("emitted %d with %d dead uses", emitted, st.DeadUses)
	}
}
