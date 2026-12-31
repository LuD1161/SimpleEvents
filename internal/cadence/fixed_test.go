package cadence

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
)

// steps is a sequence of n events, each followed by a gap of gap seconds.
func steps(n int, gap float64) func(*rand.Rand, float64, int) *Seq {
	return func(*rand.Rand, float64, int) *Seq {
		left := n
		return &Seq{Next: func(_ *core.Ctx, ts float64) (core.Ev, float64, bool) {
			left--
			return core.Ev{TS: ts}, gap, left == 0
		}}
	}
}

// A spec with fixed times plans one occurrence per time inside the window, unit i for time i, across weeks and
// whatever its rate: the times outside the window are left out, the others are emitted at or after their time,
// in time order, and counted as planned.
func TestFixedTimesArePlannedOnce(t *testing.T) {
	c := core.NewCtx(1)
	c.Start, c.End = start, start+10*86400 // two planning weeks
	times := []float64{start - 60, start, start + 3*86400, start + 9*86400, start + 11*86400}
	var units []int
	q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
		Spec{Kind: "events.fixed", Rate: config.Rate{PerDay: f(1000)}, Background: true,
			Fixed: func(s, e float64) []float64 {
				if s != c.Start || e != c.End {
					t.Errorf("fixed times asked for [%v, %v], want the window", s, e)
				}
				return times
			},
			Make: func(r *rand.Rand, at float64, unit int) *Seq {
				units = append(units, unit)
				return one(r, at, unit)
			}})
	var got []float64
	for i := 0; i < 20000; i++ {
		ts := start + 10*86400*float64(i)/20000
		if e, ok := q.Next(c, ts); ok {
			got = append(got, e.TS)
		}
	}
	k := q.Stats(c).Kinds[0]
	if len(got) != 3 || k.Planned != 3 || k.Finished != 3 || k.Events != 3 {
		t.Fatalf("emitted %v, stats %+v", got, k)
	}
	for i, want := range []float64{start, start + 3*86400, start + 9*86400} {
		if got[i] < want || got[i] > want+60 {
			t.Errorf("occurrence %d at %v, want at or just after %v", i, got[i], want)
		}
	}
	if len(units) != 3 || units[0] != 1 || units[1] != 2 || units[2] != 3 {
		t.Errorf("units %v, want the indexes of the times inside the window", units)
	}
	// A run without a window plans none.
	c2 := core.NewCtx(1)
	q2 := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
		Spec{Kind: "events.fixed", Fixed: func(float64, float64) []float64 { return []float64{start} }, Make: one})
	if _, ok := q2.Next(c2, start+1); ok {
		t.Error("a run without a window emitted a fixed occurrence")
	}
}

// Warnings names a must-finish object whose planned sequences did not all finish: here the window ends while the
// second is still running. An object that may be cut off says nothing.
func TestMustFinishIsWarned(t *testing.T) {
	for _, must := range []bool{true, false} {
		c := core.NewCtx(1)
		c.Start, c.End = start, start+3600
		q := newQueue(config.Schedule{MaxShare: 1, MaxWaitMinutes: 120, Counts: "exact"},
			Spec{Kind: "events.long", Background: true, MustFinish: must,
				Fixed: func(s, _ float64) []float64 { return []float64{s, s + 3000} }, Make: steps(100, 0)})
		feed(c, q, 360, 3600)
		st := q.Stats(c)
		k := st.Kinds[0]
		if k.Planned != 2 || k.Started != 2 || k.Finished != 1 {
			t.Fatalf("stats %+v", k)
		}
		w := Warnings([]Stats{st}, 360)
		if !must {
			if len(w) != 0 {
				t.Errorf("warned %q for an object that may be cut off", w)
			}
			continue
		}
		if len(w) != 1 || !strings.Contains(w[0], "events.long planned 2 sequences") || !strings.Contains(w[0], "1 of them did not finish") ||
			!strings.Contains(w[0], "raise -n to about") {
			t.Errorf("warning %q", w)
		}
	}
}
