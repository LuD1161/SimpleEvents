package cadence

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

const start = 1793577600.0 // 2026-11-02T00:00:00Z, a Monday

func f(x float64) *float64 { return &x }

// one is a single-event sequence.
func one(*rand.Rand, float64, int) *Seq {
	return &Seq{Next: func(c *core.Ctx, ts float64) (core.Ev, float64, bool) { return core.Ev{TS: ts}, 0, true }}
}

// feed gives the queue slots evenly over [start, start+span) and returns how many carried a planned event.
func feed(c *core.Ctx, q *Queue, slots int, span float64) int {
	got := 0
	for i := 0; i < slots; i++ {
		if _, ok := q.Next(c, start+span*float64(i)/float64(slots)); ok {
			got++
		}
	}
	return got
}

func newQueue(s config.Schedule, specs ...Spec) *Queue {
	return NewQueue("test", s, world.Default(), func(*world.World) []Spec { return specs })
}

// With room, every planned occurrence is emitted, exactly as many as configured per day.
func TestExactCountsAndStats(t *testing.T) {
	c := core.NewCtx(1)
	c.Start, c.End = start, start+2*86400
	q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
		Spec{Kind: "events.x", Rate: config.Rate{PerDay: f(500)}, Make: one})
	got := feed(c, q, 20000, 2*86400)
	st := q.Stats(c)
	k := st.Kinds[0]
	if got != 1000 || k.Planned != 1000 || k.Started != 1000 || k.Finished != 1000 || k.Dropped != 0 || k.Events != 1000 {
		t.Fatalf("emitted %d, stats %+v", got, k)
	}
	if st.Slots != 20000 || st.Used != 1000 || len(Warnings([]Stats{st}, 20000)) != 0 {
		t.Fatalf("slots %+v", st)
	}
}

// Too few slots: the cap (max_share) and the wait (max_wait_minutes) drop sequences, the counters say how many,
// and Warnings names the source, the object and a larger -n.
func TestDropsAreCountedAndWarned(t *testing.T) {
	c := core.NewCtx(1)
	c.Start, c.End = start, start+86400
	q := newQueue(config.Schedule{MaxShare: 0.1, MaxWaitMinutes: 60, Counts: "exact"},
		Spec{Kind: "events.y", Rate: config.Rate{PerDay: f(200)}, Make: one})
	got := feed(c, q, 500, 86400)
	st := q.Stats(c)
	k := st.Kinds[0]
	if k.Planned != 200 || int64(got) != k.Started || k.Dropped+k.Unreached != 200-k.Started || k.Dropped == 0 {
		t.Fatalf("emitted %d, stats %+v", got, k)
	}
	w := Warnings([]Stats{st}, 500)
	if len(w) != 1 || !strings.Contains(w[0], "test:") || !strings.Contains(w[0], "events.y") ||
		!strings.Contains(w[0], "raise -n to about") || !strings.Contains(w[0], "test.schedule.max_share 0.1") {
		t.Fatalf("warning %q", w)
	}
}

// exact carries fractions: a rate of 1.5 a day gives 3 in two days, whatever day the window starts on, and
// weekly rates follow the activity (weekends see fewer).
func TestExactCarriesFractions(t *testing.T) {
	for d := 0; d < 7; d++ {
		c := core.NewCtx(int64(d))
		c.Start, c.End = start+float64(d)*86400, start+float64(d+2)*86400
		q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 600, Counts: "exact"},
			Spec{Kind: "z", Rate: config.Rate{PerDay: f(1.5)}, Make: one})
		feed(c, q, 1, 1) // plan
		if k := q.Stats(c).Kinds[0]; k.Planned != 3 {
			t.Errorf("day %d: %d planned in two days at 1.5 a day", d, k.Planned)
		}
	}
	sh := dayShares(world.Default(), 4*86400) // the epoch week starting Monday 1970-01-05
	if sat, mon := sh[6]-sh[5], sh[1]-sh[0]; !(sat < mon) {
		t.Fatalf("Saturday share %v not below Monday %v", sat, mon)
	}
}

// Times never cuts the count, even when the company is never active.
func TestTimesKeepsTheCount(t *testing.T) {
	src := strings.Replace(string(config.DefaultYAML()), "outside_hours_weight: 0.3", "outside_hours_weight: 0", 1)
	src = strings.Replace(src, "weekend_weight: 0.35", "weekend_weight: 0", 1)
	cfg, err := config.Parse("t.yaml", []byte(src), config.Options{})
	if err != nil {
		t.Fatal(err)
	}
	w, err := world.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sunday := start - 86400
	if got := Times(rand.New(rand.NewPCG(1, 2)), w, sunday, 86400, 1000); len(got) != 1000 {
		t.Fatalf("%d times on a day with no activity, want 1000", len(got))
	}
}

// A sequence planned where the source has no slot for longer than max_wait_minutes (a quiet night) is not
// dropped when slots are ample: it starts at the next slot and counts as delayed. Only a wait that slots
// passed by (other work or the max_share cap took them) drops a sequence.
func TestQuietHoursDelayNotDrop(t *testing.T) {
	c := core.NewCtx(1)
	c.Start, c.End = start+9*3600, start+7*86400 // from Monday 09:00, the first slot
	q := newQueue(config.Schedule{MaxShare: 0.5, MaxWaitMinutes: 60, Counts: "exact"},
		Spec{Kind: "events.night", Rate: config.Rate{PerDay: f(20)}, Make: one})
	// Slots only from 09:00 to 17:00 UTC, one a minute: nothing at night (16 hours, far over max_wait_minutes), and
	// far more slots than the planned events need.
	slots := 0
	for d := 0; d < 7; d++ {
		for m := 9 * 60; m < 17*60; m++ {
			q.Next(c, start+float64(d)*86400+float64(m)*60)
			slots++
		}
	}
	st := q.Stats(c)
	k := st.Kinds[0]
	// Unreached: planned after the last slot (the final evening), which no run could carry.
	if k.Planned < 130 || k.Started+k.Unreached != k.Planned || k.Dropped != 0 || k.Delayed == 0 {
		t.Fatalf("stats %+v", k)
	}
	if w := Warnings([]Stats{st}, slots); len(w) != 0 {
		t.Fatalf("warned with ample slots: %q", w)
	}
}

// many is a sequence of n one-slot events, as a long job is.
func many(n int) func(*rand.Rand, float64, int) *Seq {
	return func(*rand.Rand, float64, int) *Seq {
		left := n
		return &Seq{Next: func(c *core.Ctx, ts float64) (core.Ev, float64, bool) {
			left--
			return core.Ev{TS: ts}, 0, left == 0
		}}
	}
}

// A background sequence never delays another and is not planned against max_share: with too few slots for the
// routine sequences, they start, emit and drop exactly as if the background one were not planned, and the
// background one takes the slots they leave, whole.
func TestBackgroundNeverDelays(t *testing.T) {
	sched := config.Schedule{MaxShare: 0.1, MaxWaitMinutes: 60, Counts: "exact"}
	routine := Spec{Kind: "events.x", Rate: config.Rate{PerDay: f(200)}, Make: one}
	job := Spec{Kind: "events.bg", Rate: config.Rate{PerDay: f(20)}, Make: many(5), Background: true}

	c1 := core.NewCtx(1)
	c1.Start, c1.End = start, start+86400
	alone := newQueue(sched, routine)
	feed(c1, alone, 500, 86400)

	c2 := core.NewCtx(1)
	c2.Start, c2.End = start, start+86400
	both := newQueue(sched, routine, job)
	got := feed(c2, both, 500, 86400)
	a, b := alone.Stats(c1), both.Stats(c2)
	if !reflect.DeepEqual(a.Kinds[0], b.Kinds[0]) {
		t.Fatalf("the routine kind changed with a background sequence planned:\n%+v\n%+v", a.Kinds[0], b.Kinds[0])
	}
	bg := b.Kinds[1]
	// Nineteen of the twenty end inside the day; the twentieth was planned in its last hours.
	if b.Used != a.Used || b.Background != int64(got)-a.Used || bg.Planned != 20 || bg.Started != 20 || bg.Finished != 19 ||
		bg.Events != 96 || bg.Dropped != 0 || bg.Events != b.Background {
		t.Fatalf("alone %+v, both %+v, background kind %+v", a, b, bg)
	}
}

// spaced is a background job of n events, gap seconds apart.
func spaced(n int, gap float64) func(*rand.Rand, float64, int) *Seq {
	return func(*rand.Rand, float64, int) *Seq {
		left := n
		return &Seq{Next: func(c *core.Ctx, ts float64) (core.Ev, float64, bool) {
			left--
			return core.Ev{TS: ts, Source: "job"}, gap, left == 0
		}}
	}
}

// A background job whose records are an hour apart takes only the slots the routine sequences leave, at its own
// times: under a cap the routine sequences reach, a slot where the job is not due carries nothing, and two of
// its records are never closer than the job's gap.
func TestBackgroundWaitsForItsTime(t *testing.T) {
	sched := config.Schedule{MaxShare: 0.05, MaxWaitMinutes: 60, Counts: "exact"}
	routine := Spec{Kind: "events.x", Rate: config.Rate{PerDay: f(2000)}, Make: one}
	job := Spec{Kind: "events.bg", Rate: config.Rate{PerDay: f(4)}, Make: spaced(5, 3600), Background: true}
	c1 := core.NewCtx(1)
	c1.Start, c1.End = start, start+86400
	alone := newQueue(sched, routine)
	feed(c1, alone, 1440, 86400)

	c2 := core.NewCtx(1)
	c2.Start, c2.End = start, start+86400
	both := newQueue(sched, routine, job)
	var jobAt []float64
	for i := 0; i < 1440; i++ {
		if e, ok := both.Next(c2, start+60*float64(i)); ok && e.Source == "job" {
			jobAt = append(jobAt, e.TS)
		}
	}
	a, b := alone.Stats(c1), both.Stats(c2)
	if a.Kinds[0].Dropped == 0 || !reflect.DeepEqual(a.Kinds[0], b.Kinds[0]) || b.Background != int64(len(jobAt)) || b.Kinds[1].Events != int64(len(jobAt)) ||
		len(jobAt) < 8 || jobAt[1]-jobAt[0] < 3600 {
		t.Fatalf("alone %+v, both %+v, job records %v", a, b, jobAt)
	}
}

func TestTimesByHourUsesRelativeWeights(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	times := TimesByHour(r, start, 27_000, []config.HourMultiplier{{Hour: 0, Multiplier: 4}})
	var midnight, nextHour int
	for _, ts := range times {
		hour := int((ts - start) / 3600)
		if hour == 0 {
			midnight++
		}
		if hour == 1 {
			nextHour++
		}
	}
	if midnight < 3700 || midnight > 4300 || nextHour < 850 || nextHour > 1150 {
		t.Fatalf("hour counts: 00Z=%d, 01Z=%d; want about four times as much at 00Z", midnight, nextHour)
	}
}
