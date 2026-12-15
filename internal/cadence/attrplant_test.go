package cadence

import (
	"math/rand/v2"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Spec.InFlight: each unit gets that many occurrences that began up to InFlightLead before the window, handed
// slots from the start on and counted apart from the planned ones. One that ended before its first slot returns
// the zero event: the slot goes back to routine traffic and nothing is emitted. A run without a window has none.
func TestInFlightAtWindowStart(t *testing.T) {
	const lead = 30.0
	var began []float64
	emit := func(_ *rand.Rand, at float64, _ int) *Seq {
		began = append(began, at)
		return &Seq{Next: func(_ *core.Ctx, ts float64) (core.Ev, float64, bool) { return core.Ev{TS: ts, Source: "s"}, 0, true }}
	}
	ended := func(*rand.Rand, float64, int) *Seq {
		return &Seq{Next: func(*core.Ctx, float64) (core.Ev, float64, bool) { return core.Ev{}, 0, true }}
	}
	never := config.Rate{PerDay: f(0)}
	c := core.NewCtx(1)
	c.Start, c.End = start, start+86400
	q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
		Spec{Kind: "events.live", Rate: never, Units: 3, InFlight: 2, InFlightLead: lead, Make: emit},
		Spec{Kind: "events.ended", Rate: never, InFlight: 1, InFlightLead: lead, Make: ended})
	if got := feed(c, q, 100, 86400); got != 6 {
		t.Fatalf("%d slots carried an in-flight event, want 6 (3 units x 2)", got)
	}
	for _, at := range began {
		if at >= start || at < start-lead {
			t.Fatalf("in-flight occurrence began at %v, want within %v s before the window start %v", at, lead, start)
		}
	}
	live, gone := q.Stats(c).Kinds[0], q.Stats(c).Kinds[1]
	if live.InFlight != 6 || live.Planned != 0 || live.Started != 0 || live.Events != 6 {
		t.Fatalf("in-flight stats %+v", live)
	}
	if gone.InFlight != 0 || gone.Events != 0 || gone.Finished != 0 {
		t.Fatalf("an occurrence that ended before the window emitted or counted: %+v", gone)
	}

	began = nil
	c = core.NewCtx(1) // no window: nothing is in flight
	q = newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
		Spec{Kind: "events.live", Rate: never, Units: 3, InFlight: 2, InFlightLead: lead, Make: emit})
	if got := feed(c, q, 100, 86400); got != 0 || len(began) != 0 {
		t.Fatalf("a run without a window planned %d in-flight occurrences", len(began))
	}
}
