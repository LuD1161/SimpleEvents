package engine

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

const end = 1_793_491_200.0 // 2026-11-01T00:00:00Z

// fake is a minimal source: baseline events carry their time in "time"; its scenario spans 0, 10 and 500 s.
type fake struct{ name, kind string }

func (f fake) Name() string           { return f.name }
func (f fake) Kind() string           { return f.kind }
func (f fake) DefaultWeight() float64 { return 1 }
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
	return []core.Scenario{{Name: f.name + "_inc", Source: f.kind, Stratus: "x.y", Attack: "T1", Gen: func(c *core.Ctx, ts float64, inc string) []core.Ev {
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

func TestBackfillFavoursWeekdayWorkingHours(t *testing.T) {
	p := plan(30000)
	p.Scenarios = nil
	var busy, quiet int
	for _, x := range collect(t, registry(), 1, p) {
		if h := int(x.ev.TS/3600) % 24; h >= 13 && h <= 23 {
			busy++
		} else {
			quiet++
		}
	}
	if busy < 2*quiet { // 11 busy hours at weight 1 against 13 quiet hours at 0.3
		t.Fatalf("busy %d quiet %d", busy, quiet)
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
