package engine

import (
	"errors"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// placed is a source whose one scenario is on the Gen contract: three events at At, At+10*Scale and
// At+500*Scale, a rejected call (a label only) in between, and a Plan that can be told to refuse.
type placed struct {
	fake
	minScale float64
	refuse   bool
	span     float64 // MaxSpan the scenario declares (500 is exact)
	plans    *int
}

func (f placed) Scenarios() []core.Scenario {
	return []core.Scenario{{Name: f.name + "_inc", Source: f.kind, Attack: "T1", MaxSpan: core.Span(f.span), MinScale: f.minScale,
		Plan: func(p *core.Planner, s core.Slot) (core.Handles, error) {
			*f.plans++
			if f.refuse {
				return nil, core.ErrNoSubject
			}
			return s.At, nil
		},
		Gen: func(c *core.Ctx, s core.Slot, h core.Handles) []core.Ev {
			if h.(float64) != s.At {
				panic("handles are not what Plan returned")
			}
			l := core.NewNoEventLabel(f.kind, s.At+5*s.Scale, core.NoEvent{Reason: core.ReasonAuthRejected}, core.LabelOpts{})
			return []core.Ev{f.mk(c, s.At, f.name+"_inc", s.Incident), f.mk(c, s.At+10*s.Scale, f.name+"_inc", s.Incident),
				{TS: s.At + 5*s.Scale, Source: f.kind, Label: l, NoEvent: true},
				f.mk(c, s.At+500*s.Scale, f.name+"_inc", s.Incident)}
		}}}
}

func placedRegistry(p placed) *core.Registry {
	r := &core.Registry{}
	r.Register(p)
	return r
}

func newPlaced(span float64) placed {
	n := 0
	return placed{fake: fake{"p", "p.log"}, span: span, plans: &n}
}

// Incidents on Gen are generated at their final times, inside their slot, never moved, and their rejected calls
// are labels that do not take an event slot.
func TestPlacedIncidentsAreNotMoved(t *testing.T) {
	src := newPlaced(500)
	r := placedRegistry(src)
	for _, window := range []float64{3 * 86400, 600, 1} {
		var rep Placement
		p := Plan{Count: 200, Start: end - window, End: end, Mix: []core.Weighted{mix("p", 1)}, Scenarios: []string{"p_inc"}, PerScenario: 3, Report: &rep}
		seq, err := Generate(r, core.NewCtx(4), p)
		if err != nil {
			t.Fatal(err)
		}
		byInc := map[string][]float64{}
		events, labels := 0, 0
		for _, e := range seq {
			if e.NoEvent {
				labels++
				continue
			}
			events++
			if e.Label.Incident != nil {
				byInc[*e.Label.Incident] = append(byInc[*e.Label.Incident], e.TS)
				if e.Label.Technique == nil || e.Label.Technique.Attack != "T1" {
					t.Fatalf("technique not stamped: %+v", e.Label)
				}
			}
		}
		if events != p.Count || labels != 3 || rep.Placed != 3 || len(rep.LeftOut) != 0 {
			t.Fatalf("window %v: %d events, %d labels, placement %+v", window, events, labels, rep)
		}
		scale := min(1, window*0.5/500)
		for inc, ts := range byInc {
			if len(ts) != 3 {
				t.Fatalf("%s: %d events", inc, len(ts))
			}
			at := ts[0]
			if at < p.Start || at+500*scale > p.End+1e-6 {
				t.Fatalf("window %v %s: slot [%v, %v] outside the window", window, inc, at, at+500*scale)
			}
			if d := ts[1] - at - 10*scale; d > 1e-6 || d < -1e-6 {
				t.Fatalf("window %v %s: gap moved: %v", window, inc, ts)
			}
		}
	}
}

// A MaxSpan smaller than what Gen emits is a scenario bug the engine reports instead of moving events.
func TestPlacedEventOutsideItsSlotFails(t *testing.T) {
	r := placedRegistry(newPlaced(100))
	_, err := Generate(r, core.NewCtx(4), Plan{Count: 200, Start: end - 86400, End: end, Mix: []core.Weighted{mix("p", 1)},
		Scenarios: []string{"p_inc"}, PerScenario: 1})
	if err == nil || !strings.Contains(err.Error(), "outside its slot") {
		t.Fatalf("got %v", err)
	}
}

// A window too short for MinScale, or a Plan that finds no subject, leaves the incident out. A named scenario fails
// the run for a window too short; for no free subject only with StrictSubjects.
func TestLeftOutIncidents(t *testing.T) {
	short := newPlaced(500)
	short.minScale = 1
	none := newPlaced(500)
	none.refuse = true
	for _, tc := range []struct {
		name   string
		src    placed
		window float64
		reason string
	}{{"floor", short, 600, leftFloor}, {"subject", none, 86400, leftNoSubject}} {
		r := placedRegistry(tc.src)
		var rep Placement
		p := Plan{Count: 100, Start: end - tc.window, End: end, Mix: []core.Weighted{mix("p", 1)}, Scenarios: []string{"p_inc"}, PerScenario: 2, Report: &rep}
		seq, err := Generate(r, core.NewCtx(4), p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		n := 0
		for _, e := range seq {
			if e.Label.Incident != nil {
				n++
			}
		}
		if n != 0 || rep.Placed != 0 || len(rep.LeftOut) != 2 || rep.LeftOut[0].Reason != tc.reason || rep.LeftOut[0].Text() == "" {
			t.Fatalf("%s: %d incident events, placement %+v", tc.name, n, rep)
		}
		p.Named, rep = true, Placement{}
		_, err = Generate(r, core.NewCtx(4), p)
		if tc.reason == leftNoSubject {
			// named but not strict: left out with the report, no incident events
			if err != nil || len(rep.LeftOut) != 2 {
				t.Fatalf("%s named: %v, placement %+v", tc.name, err, rep)
			}
			p.StrictSubjects = true
			_, err = Generate(r, core.NewCtx(4), p)
		}
		var lo *LeftOutError
		if !errors.As(err, &lo) || len(lo.LeftOut) != 2 || !strings.Contains(err.Error(), "cannot plant p_inc-1") {
			t.Fatalf("%s named strict: %v", tc.name, err)
		}
		// a lenient scenario (a scenario file) is left out with the report even when named
		p.Lenient, rep = map[string]bool{"p_inc": true}, Placement{}
		if _, err := Generate(r, core.NewCtx(4), p); err != nil || len(rep.LeftOut) != 2 {
			t.Fatalf("%s lenient: %v, placement %+v", tc.name, err, rep)
		}
	}
	if *none.plans == 0 || *short.plans != 0 {
		t.Fatalf("Plan runs: refusing %d, below the floor %d (a floor never runs Plan)", *none.plans, *short.plans)
	}
}

// GenerateIncident plants one incident outside a run: Plan on a plan of its own, then Gen at full scale.
func TestGenerateIncident(t *testing.T) {
	src := newPlaced(500)
	sc := src.Scenarios()[0]
	c := core.NewCtxWorld(1, world.Default())
	evs := core.GenerateIncident(c, sc, end, "p_inc-1")
	if len(evs) != 4 || evs[3].TS != end+500 || c.Lifecycle != nil {
		t.Fatalf("%d events, last at %v, lifecycle left %v", len(evs), evs[len(evs)-1].TS, c.Lifecycle)
	}
	src.refuse = true
	if evs := core.GenerateIncident(c, src.Scenarios()[0], end, "p_inc-2"); evs != nil {
		t.Fatal("a refusing Plan still generated")
	}
	sc.Plan = nil
	sc.Gen = func(c *core.Ctx, s core.Slot, _ core.Handles) []core.Ev {
		return []core.Ev{src.mk(c, s.At, "x", s.Incident)}
	}
	if evs := core.GenerateIncident(c, sc, end, "p_inc-3"); len(evs) != 1 {
		t.Fatal("a scenario without Plan")
	}
}
