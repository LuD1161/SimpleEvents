package cadence

import (
	"container/heap"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

func TestForCreatesOnceAndCollectSorts(t *testing.T) {
	t.Parallel()
	c := core.NewCtx(1)
	c.Sessions["not a queue"] = 42
	made := 0
	mk := func(name string) func() *Queue {
		return func() *Queue {
			made++
			return NewQueue(name, config.Schedule{MaxShare: 1, MaxWaitMinutes: 60, Counts: "exact"}, c.World,
				func(w *world.World) []Spec {
					return []Spec{{Kind: name + ".k", Rate: config.Rate{PerDay: f(1)}, Make: one}}
				})
		}
	}
	b := For(c, "q.b", mk("bbb"))
	if For(c, "q.b", mk("bbb")) != b || made != 1 {
		t.Fatalf("For should return the stored queue, made %d", made)
	}
	a := For(c, "q.a", mk("aaa"))
	if a == b || made != 2 {
		t.Fatal("a second key should get its own queue")
	}
	c.Sessions["clobbered"] = "string"
	if q := For(c, "clobbered", mk("ccc")); q == nil || made != 3 || c.Sessions["clobbered"] != q {
		t.Fatal("a key holding something else should be replaced by a new queue")
	}
	st := Collect(c)
	if len(st) != 3 || st[0].Source != "aaa" || st[1].Source != "bbb" || st[2].Source != "ccc" {
		t.Fatalf("Collect = %+v, want three queues in source order, ignoring other session values", st)
	}
	if st[0].Kinds[0].Kind != "aaa.k" {
		t.Fatalf("kinds %+v", st[0].Kinds)
	}
}

func TestStepsRunsInOrderWithGaps(t *testing.T) {
	t.Parallel()
	c := core.NewCtx(3)
	var order []int
	mk := func(i int) func(*core.Ctx, float64) core.Ev {
		return func(_ *core.Ctx, ts float64) core.Ev { order = append(order, i); return core.Ev{TS: ts, Source: "s"} }
	}
	next := Steps(30, 90, mk(0), mk(1), mk(2))
	for i := 0; i < 3; i++ {
		e, gap, done := next(c, 100+float64(i))
		if e.TS != 100+float64(i) || gap < 30 || gap >= 90 || done != (i == 2) {
			t.Fatalf("step %d: ts %v gap %v done %v", i, e.TS, gap, done)
		}
	}
	if len(order) != 3 || order[0] != 0 || order[1] != 1 || order[2] != 2 {
		t.Fatalf("steps ran in order %v", order)
	}
}

func TestGapIntInPoisson(t *testing.T) {
	t.Parallel()
	c := core.NewCtx(5)
	r := rand.New(rand.NewPCG(1, 2))
	seen := map[int]bool{}
	for i := 0; i < 2000; i++ {
		if g := Gap(c, config.Range{Min: 10, Max: 20}); g < 10 || g >= 20 {
			t.Fatalf("Gap out of range: %v", g)
		}
		n := IntIn(r, config.IntRange{Min: 2, Max: 4})
		if n < 2 || n > 4 {
			t.Fatalf("IntIn out of range: %d", n)
		}
		seen[n] = true
	}
	if len(seen) != 3 {
		t.Fatalf("IntIn should reach both ends, saw %v", seen)
	}
	if g := Gap(c, config.Range{Min: 7, Max: 7}); g != 7 {
		t.Fatalf("a fixed range gives its value, got %v", g)
	}
	sum := 0
	for i := 0; i < 5000; i++ {
		sum += Poisson(r, 3)
	}
	if mean := float64(sum) / 5000; math.Abs(mean-3) > 0.15 {
		t.Fatalf("Poisson mean %v, want about 3", mean)
	}
	if Poisson(r, 0) != 0 {
		t.Fatal("Poisson(0) should be 0")
	}
}

func TestSeqHeapTiesGoToActivationOrder(t *testing.T) {
	t.Parallel()
	h := &seqHeap{}
	for i, due := range []float64{5, 1, 5, 1} {
		heap.Push(h, &Seq{due: due, order: i})
	}
	var got []int
	for h.Len() > 0 {
		got = append(got, heap.Pop(h).(*Seq).order)
	}
	want := []int{1, 3, 0, 2}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pop order %v, want %v", got, want)
		}
	}
}

func TestRoundUp(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		x    float64
		want int64
	}{{0, 0}, {1.2, 2}, {100, 100}, {101, 110}, {1234, 1300}, {99999, 100000}, {120000, 120000}} {
		if got := roundUp(c.x); got != c.want {
			t.Errorf("roundUp(%v) = %d, want %d", c.x, got, c.want)
		}
	}
}

// Each rate unit plans the expected number per week: per_week as given, per_month over 52/12 weeks, per_workday
// times the working days; Scale and Units multiply; a zero rate and a nil Make plan nothing.
func TestRateUnitsScaleAndUnits(t *testing.T) {
	t.Parallel()
	c := core.NewCtx(7)
	c.Start, c.End = start, start+4*Week
	nilMake := func(*rand.Rand, float64, int) *Seq { return nil }
	units := map[int]int{}
	byUnit := func(_ *rand.Rand, _ float64, u int) *Seq { units[u]++; return one(nil, 0, 0) }
	q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 600, Counts: "exact"},
		Spec{Kind: "week", Rate: config.Rate{PerWeek: f(3)}, Make: one},
		Spec{Kind: "month", Rate: config.Rate{PerMonth: f(13)}, Make: one},
		Spec{Kind: "workday", Rate: config.Rate{PerWorkday: f(2)}, Make: one},
		Spec{Kind: "scaled", Rate: config.Rate{PerWeek: f(1)}, Scale: 4, Make: one},
		Spec{Kind: "units", Rate: config.Rate{PerWeek: f(2)}, Units: 3, Make: byUnit},
		Spec{Kind: "zero", Rate: config.Rate{PerDay: f(0)}, Make: one},
		Spec{Kind: "unset", Make: one},
		Spec{Kind: "nil make", Rate: config.Rate{PerDay: f(5)}, Make: nilMake},
	)
	feed(c, q, 1, 1)
	got := map[string]int64{}
	for _, k := range q.Stats(c).Kinds {
		got[k.Kind] = k.Planned
	}
	// Four weeks; exact counts are floor or ceil of the expected number.
	near := func(kind string, want float64) {
		if g := float64(got[kind]); math.Abs(g-want) > 1 {
			t.Errorf("%s: planned %v in four weeks, want about %v", kind, g, want)
		}
	}
	near("week", 12)
	near("month", 12) // 13 a month is 3 a week
	near("workday", 40)
	near("scaled", 16)
	near("units", 24)
	if got["zero"] != 0 || got["unset"] != 0 || got["nil make"] != 0 {
		t.Errorf("zero rate, no rate and nil Make should plan nothing: %v", got)
	}
	if len(units) != 3 || units[0] == 0 || units[2] == 0 {
		t.Errorf("Make should be called for units 0..2, got %v", units)
	}
}

// poisson counts vary around the rate instead of carrying fractions exactly.
func TestPoissonCounts(t *testing.T) {
	t.Parallel()
	total, distinct := int64(0), map[int64]bool{}
	for seed := int64(0); seed < 20; seed++ {
		c := core.NewCtx(seed)
		c.Start, c.End = start, start+86400
		q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 600, Counts: "poisson"},
			Spec{Kind: "p", Rate: config.Rate{PerDay: f(10)}, Make: one})
		feed(c, q, 1, 1)
		n := q.Stats(c).Kinds[0].Planned
		total += n
		distinct[n] = true
	}
	if mean := float64(total) / 20; mean < 7 || mean > 13 {
		t.Fatalf("poisson mean %v per day, want about 10", mean)
	}
	if len(distinct) < 3 {
		t.Fatalf("poisson counts should vary across seeds, got %v", distinct)
	}
}

// Multi-step sequences wait for their gap; a run without a window plans from the first slot's week and the
// first slot is never dense.
func TestMultiStepSequenceWithoutWindow(t *testing.T) {
	t.Parallel()
	c := core.NewCtx(1) // no window: Start == End == 0
	three := func(*rand.Rand, float64, int) *Seq {
		n := 0
		return &Seq{Next: func(c *core.Ctx, ts float64) (core.Ev, float64, bool) {
			n++
			return core.Ev{TS: ts}, 600, n == 3
		}}
	}
	q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
		Spec{Kind: "three", Rate: config.Rate{PerDay: f(4)}, Make: three})
	var times []float64
	for m := 0; m < 2*24*60; m++ { // a slot a minute for two days
		ts := start + float64(m)*60
		if e, ok := q.Next(c, ts); ok {
			times = append(times, e.TS)
		}
	}
	k := q.Stats(c).Kinds[0]
	if k.Started == 0 || k.Finished == 0 || k.Events != int64(len(times)) {
		t.Fatalf("stats %+v, %d events", k, len(times))
	}
	if k.Events < 3*k.Finished {
		t.Fatalf("each finished sequence emits three events: %+v", k)
	}
	// Steps of one sequence are at least the gap apart; with one sequence at a time most consecutive events are.
	tooClose := 0
	for i := 1; i < len(times); i++ {
		if times[i]-times[i-1] < 600 {
			tooClose++
		}
	}
	if tooClose > len(times)/2 {
		t.Fatalf("%d of %d events closer than the 600 s gap", tooClose, len(times))
	}
	if !q.dense(c, q.last) {
		t.Fatal("a slot a minute is dense for a 120-minute wait")
	}
	fresh := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"})
	fresh.Next(c, start)
	if fresh.dense(c, start) {
		t.Fatal("without a window, a queue with one slot is not dense")
	}
}

// Sequences planned before the window's start belong to an earlier run and are not emitted or counted.
func TestBeforeWindowNotPlanned(t *testing.T) {
	t.Parallel()
	c := core.NewCtx(1)
	c.Start, c.End = start+3*86400+12*3600, start+4*86400 // Thursday noon to Friday 00:00
	q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 600, Counts: "exact"},
		Spec{Kind: "d", Rate: config.Rate{PerDay: f(48)}, Make: one})
	for m := 0; m < 12*60; m++ {
		if e, ok := q.Next(c, c.Start+float64(m)*60); ok && e.TS < c.Start {
			t.Fatalf("emitted an event at %v before the window", e.TS)
		}
	}
	k := q.Stats(c).Kinds[0]
	if k.Planned >= 48 || k.Planned == 0 {
		t.Fatalf("only the window's half day should be planned, got %+v", k)
	}
}
