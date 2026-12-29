package engine

import (
	"context"
	"encoding/json"
	"math"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

// partsOf splits p's window into m equal delivery-time slices, as --parts does.
func partsOf(p Plan, m int, stop bool) []*Part {
	out := make([]*Part, m)
	for k := range m {
		pt := &Part{Lo: math.Inf(-1), Hi: math.Inf(1), StopAtHi: stop}
		if k > 0 {
			pt.Lo = p.Start + (p.End-p.Start)*float64(k)/float64(m)
		}
		if k < m-1 {
			pt.Hi = p.Start + (p.End-p.Start)*float64(k+1)/float64(m)
		}
		out[k] = pt
	}
	return out
}

// The parts of a split run, concatenated in part order, are the unsplit run record for record: events, poison,
// duplicates, late deliveries and label-only NoEvent lines alike. Each part still generates and renders every
// event, so stopping early or not makes no difference to what it writes.
func TestRunPartsConcatenateToTheWholeRun(t *testing.T) {
	for _, profile := range Profiles {
		t.Run(profile, func(t *testing.T) { checkPartsAddUp(t, profile) })
	}
}

// checkPartsAddUp splits one run with the given delivery profile into 1, 2, 3 and 7 parts. The outage profile
// moves a stretch of deliveries to a catch-up burst after the outage; with 7 parts of a 3-day window some
// boundaries fall inside the outage or the burst.
func checkPartsAddUp(t *testing.T, profile string) {
	p := small(600)
	p.DuplicateRate, p.LateRate, p.NoEventRate = 0.05, 0.05, 0.02
	p.Profile, p.OutageMinutes = profile, 600
	opts := func(s, l *memSink, cnt *telemetry.Counters, part *Part) Options {
		return Options{Sink: s, Labels: l, Format: "eventbridge", Inject: inj{}, Counters: cnt, Part: part}
	}
	whole, wholeL := &memSink{}, &memSink{}
	if st, err := Run(context.Background(), registryRendered(), core.NewCtx(3), p, opts(whole, wholeL, telemetry.NewCounters(true), nil)); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	for _, stop := range []bool{false, true} {
		for _, m := range []int{1, 2, 3, 7} {
			var recs, labels []any
			var written, skipped int64
			for i, part := range partsOf(p, m, stop) {
				s, l, cnt := &memSink{}, &memSink{}, telemetry.NewCounters(true)
				if st, err := Run(context.Background(), registryRendered(), core.NewCtx(3), p, opts(s, l, cnt, part)); st != StatusOK || err != nil {
					t.Fatal(st, err)
				}
				recs, labels = append(recs, s.recs...), append(labels, l.recs...)
				written += cnt.Events.Load()
				skipped += cnt.PartSkipped
				if stop && i < m-1 && !cnt.PartStoppedEarly {
					t.Fatalf("m=%d part %d did not stop at the end of its slice", m, i+1)
				}
				if !stop && cnt.PartStoppedEarly {
					t.Fatalf("m=%d part %d stopped early without StopAtHi", m, i+1)
				}
			}
			if jsonOf(t, recs) != jsonOf(t, whole.recs) || jsonOf(t, labels) != jsonOf(t, wholeL.recs) {
				t.Fatalf("stop=%v m=%d: the parts do not add up to the whole run (%d vs %d records)", stop, m, len(recs), len(whole.recs))
			}
			if written != int64(len(whole.recs)) {
				t.Fatalf("stop=%v m=%d: parts counted %d events, the whole run wrote %d", stop, m, written, len(whole.recs))
			}
			// Without stopping, every part generates the whole run: what one part writes, the others skip.
			if !stop && skipped != int64(m-1)*int64(len(wholeL.recs)) {
				t.Fatalf("m=%d: skipped %d records, want %d", m, skipped, int64(m-1)*int64(len(wholeL.recs)))
			}
		}
	}
}

// A slice with nothing delivered in it writes nothing and fails nothing.
func TestRunEmptyPart(t *testing.T) {
	p := small(50)
	s := &memSink{}
	cnt := telemetry.NewCounters(false)
	part := &Part{Lo: p.End + 1e6, Hi: math.Inf(1)}
	if st, err := Run(context.Background(), registry(), core.NewCtx(1), p, Options{Sink: s, Counters: cnt, Part: part}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if len(s.recs) != 0 || cnt.Events.Load() != 0 || cnt.PartSkipped != 50 {
		t.Fatalf("wrote %d, counted %d, skipped %d", len(s.recs), cnt.Events.Load(), cnt.PartSkipped)
	}
	if !(*Part)(nil).keep(0) || part.keep(p.End) {
		t.Fatal("keep")
	}
}

// registryRendered is registry with a renderer on source a, so the parts render as well as generate.
func registryRendered() *core.Registry {
	r := &core.Registry{}
	r.Register(renderer{fake{"a", "a.log"}})
	r.Register(fake{"b", "b.log"})
	return r
}

// jsonOf serializes records as the sinks would, so labels (pointers) compare by value.
func jsonOf(t *testing.T, v []any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
