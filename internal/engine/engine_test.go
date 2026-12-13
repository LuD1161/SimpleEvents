package engine

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

const end = 1_793_491_200.0 // 2026-11-01T00:00:00Z

// fake is a minimal source: baseline events carry their time in "time"; its scenario spans 0, 10 and 500 s.
type fake struct{ name, kind string }

func (f fake) Name() string { return f.name }
func (f fake) Kind() string { return f.kind }
func (f fake) mk(c *core.Ctx, ts float64, scenario, inc string) core.Ev {
	id := c.UUID()
	l := core.NewLabel(id, f.kind, core.LabelOpts{Scenario: scenario, Incident: inc})
	return core.Ev{TS: ts, Source: f.kind, Record: map[string]any{"id": id, "time": core.ISO(ts, true)}, Label: l}
}
func (f fake) Baseline(c *core.Ctx, ts float64) core.Ev { return f.mk(c, ts, "", "") }
func (f fake) Retime(e *core.Ev, ts, _ float64) {
	e.Record.(map[string]any)["time"] = core.ISO(ts, true)
}
func (f fake) Scenarios() []core.Scenario {
	return []core.Scenario{{Name: f.name + "_inc", Source: f.kind, Stratus: "x.y", Attack: "T1", GenAt: func(c *core.Ctx, ts float64, inc string) []core.Ev {
		return []core.Ev{f.mk(c, ts, f.name+"_inc", inc), f.mk(c, ts+10, f.name+"_inc", inc), f.mk(c, ts+500, f.name+"_inc", inc)}
	}}}
}

func registry() *core.Registry {
	r := &core.Registry{}
	r.Register(fake{"a", "a.log"})
	r.Register(fake{"b", "b.log"})
	return r
}

func plan(count int) Plan {
	return Plan{Count: count, Start: end - 3*86400, End: end, Mix: []core.Weighted{mix("a", 0.7), mix("b", 0.3)},
		Scenarios: []string{"a_inc", "b_inc"}, PerScenario: 2}
}

type delivered struct {
	due float64
	ev  *core.Ev
}

func collect(t *testing.T, r *core.Registry, seed int64, p Plan) []delivered {
	t.Helper()
	seq, err := Generate(r, core.NewCtx(seed), p)
	if err != nil {
		t.Fatal(err)
	}
	var out []delivered
	for due, e := range seq {
		out = append(out, delivered{due, e})
	}
	return out
}

func ids(d []delivered) string {
	var sb strings.Builder
	for _, x := range d {
		fmt.Fprintf(&sb, "%s@%.3f;", *x.ev.Label.EventID, x.due)
	}
	return sb.String()
}

func TestExactCountAndDeterminism(t *testing.T) {
	r := registry()
	p := plan(3000)
	a := collect(t, r, 5, p)
	if len(a) != 3000 {
		t.Fatalf("want exactly 3000 events without duplicates, got %d", len(a))
	}
	if ids(a) != ids(collect(t, r, 5, p)) {
		t.Fatal("same seed must give the same events")
	}
	if ids(a) == ids(collect(t, r, 6, p)) {
		t.Fatal("different seed must differ")
	}
	scen := 0
	for _, d := range a {
		if d.ev.Label.Incident != nil {
			scen++
		}
	}
	if scen != 12 {
		t.Fatalf("2 scenarios x 2 incidents x 3 events = 12, got %d", scen)
	}
}

func TestOrderLateAndDuplicates(t *testing.T) {
	p := plan(20000)
	p.DuplicateRate, p.LateRate = 0.05, 0.05
	d := collect(t, registry(), 1, p)
	var late, dup int
	seen := map[string]int{}
	for i, x := range d {
		if i > 0 && x.due < d[i-1].due {
			t.Fatalf("delivery order broken at %d", i)
		}
		l := x.ev.Label
		if l.DeliveredLate {
			late++
			if x.due <= x.ev.TS {
				t.Fatal("late event must be delivered after it happened")
			}
		}
		if l.Duplicate {
			dup++
			if x.due < x.ev.TS {
				t.Fatal("duplicate before the original")
			}
		}
		seen[*l.EventID]++
	}
	if len(d) != 20000+dup {
		t.Fatalf("count %d, dup %d", len(d), dup)
	}
	for _, rate := range []struct {
		name string
		n    int
	}{{"late", late}, {"dup", dup}} {
		if math.Abs(float64(rate.n)/20000-0.05) > 0.015 {
			t.Errorf("%s rate off: %d of 20000", rate.name, rate.n)
		}
	}
	for id, n := range seen {
		if n > 2 {
			t.Fatalf("%s delivered %d times", id, n)
		}
	}
}

func maxGap(d []delivered) float64 {
	g := 0.0
	for i := 1; i < len(d); i++ {
		g = math.Max(g, d[i].due-d[i-1].due)
	}
	return g
}

func TestOutageProfileLeavesAGapThenFloods(t *testing.T) {
	p := plan(20000)
	steady := maxGap(collect(t, registry(), 1, p))
	p.Profile, p.OutageMinutes = "outage", 60
	d := collect(t, registry(), 1, p)
	if gap := maxGap(d); gap < 2500 || gap < 2*steady {
		t.Fatalf("expected a gap near 60 minutes, got %.0fs (steady max gap %.0fs)", gap, steady)
	}
	if len(d) != 20000 {
		t.Fatalf("outage must not lose events: %d", len(d))
	}
}

func perMinutePeak(d []delivered) int {
	counts := map[int]int{}
	peak := 0
	for _, x := range d {
		m := int(x.ev.TS / 60)
		counts[m]++
		peak = max(peak, counts[m])
	}
	return peak
}

func TestSpikyProfileBurstsInBackfillAndStream(t *testing.T) {
	p := plan(20000)
	steady := perMinutePeak(collect(t, registry(), 1, p))
	p.Profile = "spiky"
	if spiky := perMinutePeak(collect(t, registry(), 1, p)); spiky < 5*steady {
		t.Fatalf("backfill spiky peak %d vs steady %d", spiky, steady)
	}
	s := Plan{Count: 5000, Start: end, Mix: []core.Weighted{mix("a", 1)}, Rate: 50, Profile: "spiky"}
	s.End = s.Start + float64(s.Count)/s.Rate
	d := collect(t, registry(), 1, s)
	if len(d) != 5000 {
		t.Fatal(len(d))
	}
	// Bursts compress the stream: it ends well before count/rate seconds.
	if last := d[len(d)-1].ev.TS; last-s.Start > float64(s.Count)/s.Rate*0.9 {
		t.Fatalf("spiky stream should end early, ended after %.0fs", last-s.Start)
	}
}

func TestStreamTimesAreEvenlySpaced(t *testing.T) {
	p := Plan{Count: 100, Start: end, Mix: []core.Weighted{mix("a", 1)}, Rate: 10}
	p.End = p.Start + 10
	d := collect(t, registry(), 1, p)
	for i, x := range d {
		if math.Abs(x.ev.TS-(end+float64(i)*0.1)) > 1e-6 {
			t.Fatalf("event %d at %.4f", i, x.ev.TS-end)
		}
	}
}

func TestIncidentsSqueezedIntoShortWindowAndRetimed(t *testing.T) {
	p := Plan{Count: 60, Start: end - 100, End: end, Mix: []core.Weighted{mix("a", 1)}, Scenarios: []string{"a_inc"}, PerScenario: 3}
	var n int
	for _, x := range collect(t, registry(), 3, p) {
		if x.ev.TS < p.Start || x.ev.TS > p.End {
			t.Fatalf("event outside window: %.1f", x.ev.TS-end)
		}
		if got := x.ev.Record.(map[string]any)["time"]; got != core.ISO(x.ev.TS, true) {
			t.Fatalf("record time %v not retimed to %s", got, core.ISO(x.ev.TS, true))
		}
		if x.ev.Label.Incident != nil {
			n++
			if x.ev.Label.Technique == nil || x.ev.Label.Technique.Stratus != "x.y" || x.ev.Label.Technique.Attack != "T1" {
				t.Fatalf("technique missing: %+v", x.ev.Label.Technique)
			}
		}
	}
	if n != 9 {
		t.Fatal(n)
	}
}

func TestSourceMixFollowsWeights(t *testing.T) {
	p := plan(10000)
	p.Scenarios = nil
	var a int
	d := collect(t, registry(), 1, p)
	for _, x := range d {
		if x.ev.Source == "a.log" {
			a++
		}
	}
	if math.Abs(float64(a)/float64(len(d))-0.7) > 0.03 {
		t.Fatalf("a share %.3f", float64(a)/float64(len(d)))
	}
	p.Mix = []core.Weighted{mix("a", 0), mix("b", 1)}
	for _, x := range collect(t, registry(), 1, p) {
		if x.ev.Source != "b.log" {
			t.Fatal("weight 0 source emitted")
		}
	}
}

// Baseline times follow the company's activity: when more people are inside their local working hours, more
// events happen. The mean activity at sampled times must clearly beat the mean over the window.
func TestBackfillFavoursWorkingHours(t *testing.T) {
	p := plan(30000)
	p.Scenarios = nil
	w := core.NewCtx(1).World
	sampled, n := 0.0, 0
	for _, x := range collect(t, registry(), 1, p) {
		sampled += w.Activity(x.ev.TS)
		n++
	}
	uniform, m := 0.0, 0
	for ts := p.Start; ts < p.End; ts += 300 {
		uniform += w.Activity(ts)
		m++
	}
	sampled, uniform = sampled/float64(n), uniform/float64(m)
	t.Logf("mean activity at event times %.3f, over the window %.3f", sampled, uniform)
	if sampled < uniform*1.05 {
		t.Fatalf("mean activity at event times %.3f, over the window %.3f", sampled, uniform)
	}
}

func TestGenerateErrors(t *testing.T) {
	r := registry()
	cases := map[string]func(p *Plan){
		"count smaller":    func(p *Plan) { p.Count = 5 },
		"unknown source":   func(p *Plan) { p.Mix = []core.Weighted{mix("zzz", 1)} },
		"unknown scenario": func(p *Plan) { p.Scenarios = []string{"nope"} },
		"zero weights":     func(p *Plan) { p.Mix = []core.Weighted{mix("a", 0)} },
		"empty mix":        func(p *Plan) { p.Mix = nil },
	}
	for name, mutate := range cases {
		p := plan(1000)
		mutate(&p)
		if _, err := Generate(r, core.NewCtx(1), p); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	p := plan(5)
	_, err := Generate(r, core.NewCtx(1), p)
	if err == nil || !strings.Contains(err.Error(), "smaller than the 12 scenario events") {
		t.Fatalf("message: %v", err)
	}
}

func TestStopEarly(t *testing.T) {
	seq, _ := Generate(registry(), core.NewCtx(1), plan(1000))
	n := 0
	for range seq {
		if n++; n == 10 {
			break
		}
	}
	if n != 10 {
		t.Fatal(n)
	}
	// Stopping while draining the tail of the heap must also be safe.
	p := plan(1000)
	p.DuplicateRate = 1
	seq, _ = Generate(registry(), core.NewCtx(1), p)
	var all []float64
	for due := range seq {
		all = append(all, due)
	}
	if !sort.Float64sAreSorted(all) {
		t.Fatal("unsorted")
	}
	k := 0
	for range seq {
		if k++; k > len(all)-3 {
			break
		}
	}
}

func mix(name string, weight float64) core.Weighted { return core.Weighted{Name: name, Weight: weight} }

// streamPlan is a --rate run with the CLI defaults: late 1%, duplicates 0.1%, every scenario on.
func streamPlan(count int, rate float64) Plan {
	start := end
	return Plan{Count: count, Start: start, End: start + float64(count)/rate, Rate: rate, Mix: []core.Weighted{mix("a", 0.7), mix("b", 0.3)},
		Scenarios: []string{"a_inc", "b_inc"}, PerScenario: 2, LateRate: 0.01, DuplicateRate: 0.001}
}

// A paced run sleeps until each delivery time, so the last delivery time is the run's length. With late,
// duplicate and scenario events on, it must stay within 1% of count/rate, and clamping must not drop or invent
// anything: every delivery has exactly one label (one per event).
func TestStreamEndsOnTimeAndDeliversEverything(t *testing.T) {
	const count, rate = 100000, 5000.0 // 20 s, long enough that late events land near the end
	p := streamPlan(count, rate)
	limit := float64(count) / rate * 1.01
	for seed := int64(1); seed <= 3; seed++ {
		d := collect(t, registry(), seed, p)
		last, late, dups := 0.0, 0, 0
		for _, x := range d {
			last = math.Max(last, x.due)
			if x.due < x.ev.TS {
				t.Fatalf("seed %d: delivered before its own time", seed)
			}
			if x.ev.Label.DeliveredLate {
				late++
			}
			if x.ev.Label.Duplicate {
				dups++
			}
		}
		if last-p.Start > limit {
			t.Fatalf("seed %d: stream ends %.3f s in, limit %.3f s", seed, last-p.Start, limit)
		}
		if late == 0 || dups == 0 {
			t.Fatalf("seed %d: no coverage (%d late, %d duplicates)", seed, late, dups)
		}
		if len(d) != count+dups {
			t.Fatalf("seed %d: %d deliveries, want %d events plus %d duplicates", seed, len(d), count, dups)
		}
	}
	sink, labels := &memSink{}, &memSink{}
	if st, err := Run(context.Background(), registry(), core.NewCtx(1), p, Options{Sink: sink, Labels: labels}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if len(sink.recs) != len(labels.recs) || len(sink.recs) < count {
		t.Fatalf("events %d labels %d", len(sink.recs), len(labels.recs))
	}
}

// Backfill is not paced and keeps its late and duplicate deliveries past the window end.
func TestBackfillKeepsDeliveriesPastEnd(t *testing.T) {
	p := plan(20000)
	p.LateRate = 0.2
	past := false
	for _, x := range collect(t, registry(), 1, p) {
		past = past || x.due > p.End
	}
	if !past {
		t.Fatal("backfill clamped deliveries to End")
	}
}

// The labels are the ground truth: in a stream run every delivered_late label has a delivery at least the minimum
// late delay (the engine's scaled minimum for short windows: 60 s, or half of 5% of the span) after the event, and
// a duplicate is never delivered before the original.
func TestStreamLateAndDuplicateLabelsMatchDelivery(t *testing.T) {
	p := streamPlan(100000, 5000)
	p.LateRate, p.DuplicateRate = 0.05, 0.05 // many, so some land near the end
	minLate := math.Min(60, math.Min(900, (p.End-p.Start)*0.05)/2)
	d := collect(t, registry(), 7, p)
	first := map[string]float64{}
	late, dups := 0, 0
	for _, x := range d {
		l := x.ev.Label
		if l.DeliveredLate {
			late++
			if x.due-x.ev.TS < minLate-1e-9 {
				t.Fatalf("late label with delay %.3f s, minimum %.3f s", x.due-x.ev.TS, minLate)
			}
		}
		id := *l.EventID
		if l.Duplicate {
			dups++
			at, ok := first[id]
			if !ok || x.due < at {
				t.Fatalf("duplicate of %s delivered before its original (%v, %.3f < %.3f)", id, ok, x.due, at)
			}
		} else {
			first[id] = x.due
		}
	}
	if late == 0 || dups == 0 {
		t.Fatalf("no coverage: %d late, %d duplicates", late, dups)
	}
}

// Plan.Timeline receives the timeline truth of planted events that carry changes, and asking for it changes
// nothing in the output.
func TestTimelineTruthLeavesOutputAlone(t *testing.T) {
	r := &core.Registry{}
	r.Register(changing{fake{"a", "a.log"}})
	r.Register(fake{"b", "b.log"})
	p := plan(400)
	p.Scenarios = []string{"a_inc"}
	want := collect(t, r, 4, p)
	var rows []core.TimelineRow
	p.Timeline = &rows
	got := collect(t, r, 4, p)
	if len(got) != len(want) {
		t.Fatalf("%d events with the truth, %d without", len(got), len(want))
	}
	for i := range got {
		if got[i].due != want[i].due || *got[i].ev.Label.EventID != *want[i].ev.Label.EventID {
			t.Fatalf("event %d differs", i)
		}
	}
	// The people's offboarding facts are rows too (lifecycles are always on); the story rows follow them.
	rows = slices.DeleteFunc(rows, func(r core.TimelineRow) bool { return r.Fact != "" })
	if len(rows) != 2*3 || rows[0].Incarnation != rows[0].OccurredAt || rows[0].Action != "create" {
		t.Fatalf("rows %+v", rows)
	}
}

// changing is fake whose scenario events carry a change each: a create, then two updates of one lifetime.
type changing struct{ fake }

func (f changing) Scenarios() []core.Scenario {
	sc := f.fake.Scenarios()
	gen := sc[0].GenAt
	sc[0].GenAt = func(c *core.Ctx, ts float64, inc string) []core.Ev {
		evs := gen(c, ts, inc)
		for i := range evs {
			action := "update"
			if i == 0 {
				action = "create"
			}
			evs[i].Changes = []core.Change{{Subject: "thing-" + inc, Entity: "x:thing-" + inc, Action: action, Lifetime: "L1"}}
		}
		return evs
	}
	return sc
}
