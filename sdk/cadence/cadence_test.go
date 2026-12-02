package cadence_test

import (
	"math"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

const start = 1793577600.0 // 2026-11-02T00:00:00Z, a Monday

func f(x float64) *float64 { return &x }

// twoStep plans a sequence of two events a minute apart, tagging each event with its step.
func twoStep(_ *rand.Rand, _ float64, _ int) *cadence.Seq {
	step := func(name string) func(c *sdk.Ctx, ts float64) sdk.Ev {
		return func(c *sdk.Ctx, ts float64) sdk.Ev { return sdk.Ev{TS: ts, Source: name} }
	}
	return &cadence.Seq{Next: cadence.Steps(60, 61, step("first"), step("second"))}
}

func queue(c *sdk.Ctx, stream string, s cfg.Schedule, specs ...cadence.Spec) *cadence.Queue {
	return cadence.For(c, stream, func() *cadence.Queue {
		return cadence.NewQueue(stream, s, c.World, func(*sdk.World) []cadence.Spec { return specs })
	})
}

// feed offers the queue n evenly spaced slots over [start, start+span) and returns the planned events it emitted.
func feed(c *sdk.Ctx, q *cadence.Queue, n int, span float64) []sdk.Ev {
	var out []sdk.Ev
	for i := 0; i < n; i++ {
		if e, ok := q.Next(c, start+span*float64(i)/float64(n)); ok {
			out = append(out, e)
		}
	}
	return out
}

// Through the public API a queue emits exactly the configured count with room to spare, each sequence's steps
// in order, and its stats (read back with Collect) agree with what was emitted.
func TestPlanCountsThroughPublicAPI(t *testing.T) {
	c := sdktest.Ctx(1)
	c.Start, c.End = start, start+3*86400
	q := queue(c, "toy", cfg.Schedule{MaxShare: 1, MaxWaitMinutes: 240, Counts: "exact"},
		cadence.Spec{Kind: "events.pair", Rate: cfg.Rate{PerDay: f(40)}, Make: twoStep})
	if again := queue(c, "toy", cfg.Schedule{}); again != q {
		t.Fatal("For did not return the stored queue")
	}
	evs := feed(c, q, 30000, 3*86400)
	if len(evs) != 240 {
		t.Fatalf("emitted %d planned events, want 120 sequences x 2 steps", len(evs))
	}
	firsts := 0
	for _, e := range evs {
		if e.Source == "first" {
			firsts++
		}
	}
	if firsts != 120 {
		t.Fatalf("%d first steps", firsts)
	}
	stats := cadence.Collect(c)
	if len(stats) != 1 || stats[0].Source != "toy" {
		t.Fatalf("Collect = %+v", stats)
	}
	k := stats[0].Kinds[0]
	if k.Kind != "events.pair" || k.Planned != 120 || k.Started != 120 || k.Finished != 120 || k.Events != 240 || k.Dropped != 0 {
		t.Fatalf("stats %+v", k)
	}
	if stats[0].Used != 240 || stats[0].Slots != 30000 {
		t.Fatalf("slots %+v", stats[0])
	}
	if w := cadence.Warnings(stats, 30000); len(w) != 0 {
		t.Fatalf("warnings with room to spare: %v", w)
	}
}

// The same seed plans the same sequences whatever else runs on the context; too few slots drop sequences and
// Warnings says so.
func TestDeterministicAndWarns(t *testing.T) {
	run := func(n int) ([]float64, []cadence.Stats) {
		c := sdktest.Ctx(4)
		c.Start, c.End = start, start+86400
		q := queue(c, "toy", cfg.Schedule{MaxShare: 0.05, MaxWaitMinutes: 30, Counts: "poisson"},
			cadence.Spec{Kind: "events.pair", Rate: cfg.Rate{PerDay: f(300)}, Make: twoStep})
		var ts []float64
		for _, e := range feed(c, q, n, 86400) {
			ts = append(ts, e.TS)
		}
		return ts, cadence.Collect(c)
	}
	a, sa := run(2000)
	b, _ := run(2000)
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("runs differ: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatal("same seed, different times")
		}
	}
	k := sa[0].Kinds[0]
	if k.Dropped == 0 || k.Started+k.Dropped+k.Unreached != k.Planned {
		t.Fatalf("stats %+v", k)
	}
	if float64(sa[0].Used) > 0.05*2000+2 {
		t.Fatalf("max_share exceeded: used %d of 2000", sa[0].Used)
	}
	w := cadence.Warnings(sa, 2000)
	if len(w) != 1 || !strings.Contains(w[0], "toy:") || !strings.Contains(w[0], "raise -n") {
		t.Fatalf("warnings %v", w)
	}
}

func TestDraws(t *testing.T) {
	c := sdktest.Ctx(2)
	r := rand.New(rand.NewPCG(5, 6))
	for i := 0; i < 1000; i++ {
		if g := cadence.Gap(c, cfg.Range{Min: 10, Max: 20}); g < 10 || g >= 20 {
			t.Fatalf("Gap %v", g)
		}
		if n := cadence.IntIn(r, cfg.IntRange{Min: 2, Max: 4}); n < 2 || n > 4 {
			t.Fatalf("IntIn %d", n)
		}
	}
	sum := 0
	for i := 0; i < 4000; i++ {
		sum += cadence.Poisson(r, 2.5)
	}
	if m := float64(sum) / 4000; math.Abs(m-2.5) > 0.1 {
		t.Fatalf("Poisson mean %.3f", m)
	}
	// Times follow the company's activity: a week's planned work lands mostly on working days, and every time
	// lies in the period.
	w := sdktest.World()
	times := cadence.Times(r, w, start, cadence.Week, 2000)
	weekend := 0
	for _, ts := range times {
		if ts < start || ts >= start+cadence.Week {
			t.Fatalf("time %v outside the week", ts)
		}
		if sdk.FromEpoch(ts).Weekday()%6 == 0 {
			weekend++
		}
	}
	if len(times) != 2000 || float64(weekend)/2000 > 2.0/7 {
		t.Fatalf("%d times, %d on the weekend", len(times), weekend)
	}
	if cadence.WeeksPerMonth*12 != 52 {
		t.Fatal("WeeksPerMonth")
	}
}

func TestLookalikeMarksEveryEvent(t *testing.T) {
	step := 0
	next := cadence.Lookalike("helpdesk_mfa_reset", func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		step++
		return sdk.Ev{TS: ts, Label: sdk.NewLabel("e", "x", sdk.LabelOpts{})}, 5, step == 2
	})
	for i := range 2 {
		e, gap, done := next(nil, float64(i))
		if e.Label.Lookalike != "helpdesk_mfa_reset" || gap != 5 || done != (i == 1) || e.TS != float64(i) {
			t.Fatalf("step %d: %+v %v %v", i, e.Label, gap, done)
		}
	}
}
