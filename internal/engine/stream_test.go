package engine

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// paceSink records each write together with the elapsed bubble time, so pacing assertions run against the
// synthesized clock instead of the wall clock.
type paceSink struct {
	t0  time.Time
	evs []*core.Ev
	ats []float64
	n   int64
}

func (s *paceSink) Write(e *core.Ev, _ any) error {
	s.evs, s.ats = append(s.evs, e), append(s.ats, time.Since(s.t0).Seconds())
	s.n++
	return nil
}
func (s *paceSink) WriteLine([]byte) error { return nil }
func (s *paceSink) Close() error           { return nil }
func (s *paceSink) Bytes() int64           { return s.n }

// pacedRun runs plan through Run with pacing on, inside a synctest bubble: the sleeps land on the bubble's fake
// clock, so a 2 s stream finishes in microseconds and every timing assertion is exact. The plan's Start is reset
// to the bubble's clock, like the CLI does with the wall clock.
func pacedRun(t *testing.T, seed int64, p Plan) (string, *paceSink, *paceSink) {
	t.Helper()
	var status string
	var sink, labels *paceSink
	synctest.Test(t, func(t *testing.T) {
		p.Start = float64(time.Now().UnixNano()) / 1e9
		p.End = p.Start + float64(p.Count)/p.Rate
		sink, labels = &paceSink{t0: time.Now()}, &paceSink{t0: time.Now()}
		st, err := Run(context.Background(), registry(), core.NewCtx(seed), p, Options{Sink: sink, Labels: labels, Pace: true})
		if err != nil {
			t.Fatal(err)
		}
		status = st
	})
	return status, sink, labels
}

// Paced by the rate, a stream of count events spans count/rate seconds: delivery spacing is 1/rate for the
// baseline grid, nothing is delivered after End even when late and duplicate events would push past it, every
// event is delivered (duplicates included, at most twice), and the labels sink gets exactly one label per
// delivery. This is the same ground truth as TestStreamEndsOnTimeAndDeliversEverything, but through the sleep
// path instead of the raw delivery times.
func TestStreamPacingFollowsRateInVirtualTime(t *testing.T) {
	const count, rate = 20000, 10000.0
	p := streamPlan(count, rate) // 2 s nominal
	status, sink, labels := pacedRun(t, 1, p)
	if status != StatusOK {
		t.Fatal(status)
	}
	span := count / rate
	if last := sink.ats[len(sink.ats)-1]; last < span-1/rate || last > span*1.01 {
		t.Fatalf("stream finished at %.4f s, want count/rate = %.0f s", last, span)
	}
	step := 1 / rate
	onGrid := 0
	for i := 1; i < len(sink.ats); i++ {
		if sink.ats[i]-sink.ats[i-1] > span+2*step {
			t.Fatalf("delivery gap %.4f s at %d", sink.ats[i]-sink.ats[i-1], i)
		}
		if sink.ats[i] > span+1e-6 {
			t.Fatalf("delivery %d at %.4f s, after End = %.0f s", i, sink.ats[i], span)
		}
		if g := sink.ats[i] - sink.ats[i-1]; g > step-1e-6 && g < step+1e-6 {
			onGrid++
		}
	}
	// The baseline grid is 1/rate apart. Off-grid deliveries are expected from the late events (1% here, each
	// breaking the gap before and after it), the duplicates and the scenario events: at least 95% must stay
	// exactly on the grid.
	if share := float64(onGrid) / float64(len(sink.ats)-1); share < 0.95 {
		t.Fatalf("only %.1f%% of deliveries on the 1/rate grid", share*100)
	}
	var dups int
	seen := map[string]int{}
	for _, e := range sink.evs {
		if e.Label.Duplicate {
			dups++
		}
		seen[*e.Label.EventID]++
		if seen[*e.Label.EventID] > 2 {
			t.Fatalf("%s delivered %d times", *e.Label.EventID, seen[*e.Label.EventID])
		}
	}
	if len(sink.evs) != count+dups {
		t.Fatalf("%d deliveries, want %d events plus %d duplicates", len(sink.evs), count, dups)
	}
	if len(labels.evs) != len(sink.evs) {
		t.Fatalf("%d labels for %d events", len(labels.evs), len(sink.evs))
	}
	for i := range sink.evs {
		if labels.evs[i] != sink.evs[i] {
			t.Fatalf("label %d misaligned", i)
		}
	}
}

// The same paced run with label-only NoEvent changes: they are paced on the same virtual clock, the labels sink
// sees one extra record per NoEvent, and none of it pushes the run past End.
func TestStreamPacesNoEventLabelsInVirtualTime(t *testing.T) {
	p := streamPlan(20000, 10000)
	p.NoEventRate = 0.1 // about 2000 label-only changes
	status, sink, labels := pacedRun(t, 2, p)
	if status != StatusOK {
		t.Fatal(status)
	}
	span := float64(p.Count) / p.Rate
	noEvents := 0
	for _, e := range labels.evs {
		if e.Label.NoEvent != nil {
			noEvents++
			if e.Label.DeliveredLate || e.Label.Duplicate {
				t.Fatal("a NoEvent label must never be late or duplicated")
			}
		}
	}
	if noEvents == 0 || len(labels.evs) != len(sink.evs)+noEvents {
		t.Fatalf("%d NoEvent labels, %d label records for %d events", noEvents, len(labels.evs), len(sink.evs))
	}
	if last := labels.ats[len(labels.ats)-1]; last > span+1e-6 {
		t.Fatalf("last label at %.4f s, after End = %.0f s", last, span)
	}
}

// Cancelling the context while the run is sleeping on a delivery timer stops promptly with StatusInterrupted:
// only the deliveries before the cancellation point happen, and the virtual clock stops there instead of running
// the full 1000 s the stream would have needed.
func TestStreamCancelInterruptsWhileSleeping(t *testing.T) {
	var status string
	var sink *paceSink
	var elapsed float64
	synctest.Test(t, func(t *testing.T) {
		start := float64(time.Now().UnixNano()) / 1e9
		p := Plan{Count: 1000, Start: start, End: start + 1000, Mix: []core.Weighted{mix("a", 1)}, Rate: 1}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		sink = &paceSink{t0: time.Now()}
		status, _ = Run(ctx, registry(), core.NewCtx(1), p, Options{Sink: sink, Pace: true})
		elapsed = time.Since(sink.t0).Seconds()
	})
	if status != StatusInterrupted {
		t.Fatal(status)
	}
	if len(sink.evs) != 1 || elapsed < 0.49 || elapsed > 0.51 {
		t.Fatalf("%d deliveries before the cancellation, at %.3f s", len(sink.evs), elapsed)
	}
}

// The outage profile holds deliveries for the outage window and floods the backlog right after it, compressed
// into about 20% of the outage: one long silent gap, then a burst several times the steady rate, nothing lost,
// and the stream still finishes on time.
func TestStreamOutageCatchUpInVirtualTime(t *testing.T) {
	const count, rate = 20000, 5000.0
	p := streamPlan(count, rate) // 4 s nominal
	p.Profile, p.OutageMinutes = "outage", 0.01
	p.LateRate, p.DuplicateRate = 0, 0
	status, sink, _ := pacedRun(t, 3, p)
	if status != StatusOK {
		t.Fatal(status)
	}
	if len(sink.evs) != count {
		t.Fatalf("%d deliveries, want %d", len(sink.evs), count)
	}
	span := count / rate
	gap, at := 0.0, 0
	for i := 1; i < len(sink.ats); i++ {
		if g := sink.ats[i] - sink.ats[i-1]; g > gap {
			gap, at = g, i
		}
	}
	// The outage is 0.6 s inside a 4 s window (scaled down to at most End - 1 s): the delivery gap is the outage
	// window, against a 1/rate grid otherwise.
	if gap < 0.15 || gap > 0.65 {
		t.Fatalf("largest delivery gap %.3f s, want the outage window", gap)
	}
	// The backlog floods out after the gap, compressed to 20% of it: the stream-mode share (rate*gap events)
	// arrives within a quarter of the gap.
	window := 0.25 * gap
	flood := 0
	for _, ts := range sink.ats[at:] {
		if ts > sink.ats[at]+window {
			break
		}
		flood++
	}
	if float64(flood) < 0.6*rate*gap {
		t.Fatalf("catch-up flood: %d deliveries within %.3f s of the gap", flood, window)
	}
	if last := sink.ats[len(sink.ats)-1]; last > span*1.01 {
		t.Fatalf("stream ended at %.3f s, after count/rate = %.0f s", last, span)
	}
}
