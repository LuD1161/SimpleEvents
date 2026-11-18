package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

type memSink struct {
	recs    []any
	evs     []*core.Ev
	failAt  int
	failErr error
	n       int64
}

func (m *memSink) Write(e *core.Ev, r any) error {
	if m.failAt > 0 && len(m.recs) >= m.failAt-1 {
		return m.failErr
	}
	m.recs, m.evs = append(m.recs, r), append(m.evs, e)
	m.n++
	return nil
}
func (m *memSink) WriteLine([]byte) error { return nil }
func (m *memSink) Close() error           { return nil }
func (m *memSink) Bytes() int64           { return m.n }

// renderer wraps fake with a Renderer so --format is exercised.
type renderer struct{ fake }

func (renderer) Render(_ *core.Ctx, e *core.Ev, format string) any {
	return map[string]any{"format": format, "id": e.Record.(map[string]any)["id"]}
}

type inj struct{}

func (inj) Inject(c *core.Ctx, e *core.Ev, rendered any) []Out {
	l := core.Label{Scenario: "poison", Poison: "test", EventID: nil, Source: e.Source, Detections: []string{}}
	return []Out{{Ev: &core.Ev{TS: e.TS, Source: e.Source, Label: l}, Rendered: "{broken"}}
}

func small(n int) Plan {
	p := plan(n)
	p.Scenarios = []string{"a_inc"}
	p.PerScenario = 1
	return p
}

func TestRunWritesEventsLabelsAndCounts(t *testing.T) {
	sink, labels := &memSink{}, &memSink{}
	cnt := telemetry.NewCounters(true)
	st, err := Run(context.Background(), registry(), core.NewCtx(1), small(300), Options{Sink: sink, Labels: labels, Counters: cnt})
	if st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if len(sink.recs) != 300 || len(labels.recs) != 300 || cnt.Events.Load() != 300 || cnt.Iterations.Load() != 300 {
		t.Fatalf("events %d labels %d counted %d iterations %d", len(sink.recs), len(labels.recs), cnt.Events.Load(), cnt.Iterations.Load())
	}
	if cnt.ByScenario["a_inc"] != 3 || cnt.BySource["a.log"]+cnt.BySource["b.log"] != 300 {
		t.Fatalf("counts: %v %v", cnt.ByScenario, cnt.BySource)
	}
	if cnt.Samples == 0 || cnt.GenSamples == 0 {
		t.Fatal("detailed run must sample phases")
	}
	// Labels line up 1:1 with the events, in order.
	for i := range sink.evs {
		if l, ok := labels.recs[i].(*core.Label); !ok || *l.EventID != *sink.evs[i].Label.EventID {
			t.Fatalf("label %d misaligned", i)
		}
	}
	light := telemetry.NewCounters(false)
	if _, err := Run(context.Background(), registry(), core.NewCtx(1), small(300), Options{Sink: &memSink{}, Counters: light}); err != nil || light.Samples != 0 {
		t.Fatal("light counters must not sample", err)
	}
	if st, err := Run(context.Background(), registry(), core.NewCtx(1), small(50), Options{Sink: &memSink{}}); st != StatusOK || err != nil {
		t.Fatal("nil counters allowed", st, err)
	}
}

func TestRunFormatInjectAndErrors(t *testing.T) {
	r := &core.Registry{}
	r.Register(renderer{fake{"a", "a.log"}})
	p := Plan{Count: 20, Start: end - 3600, End: end, Mix: []core.Weighted{mix("a", 1)}}
	sink := &memSink{}
	cnt := telemetry.NewCounters(true)
	if st, err := Run(context.Background(), r, core.NewCtx(1), p, Options{Sink: sink, Format: "eventbridge", Inject: inj{}, Counters: cnt}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if len(sink.recs) != 40 || cnt.ByPoison["test"] != 20 {
		t.Fatalf("poison extras: %d records, %v", len(sink.recs), cnt.ByPoison)
	}
	if m, ok := sink.recs[0].(map[string]any); !ok || m["format"] != "eventbridge" {
		t.Fatalf("renderer not applied: %v", sink.recs[0])
	}
	if sink.recs[1] != "{broken" {
		t.Fatal("poison record order")
	}
	raw := &memSink{}
	_, _ = Run(context.Background(), r, core.NewCtx(1), p, Options{Sink: raw, Format: "raw"})
	if _, ok := raw.recs[0].(map[string]any)["format"]; ok {
		t.Fatal("raw must not render")
	}

	wrapped := fmt.Errorf("write: %w", syscall.EPIPE)
	for name, c := range map[string]struct {
		o      Options
		status string
		err    bool
	}{
		"broken pipe":        {Options{Sink: &memSink{failAt: 5, failErr: wrapped}}, StatusBrokenPipe, false},
		"sink error":         {Options{Sink: &memSink{failAt: 5, failErr: errors.New("disk full")}}, StatusError, true},
		"label error":        {Options{Sink: &memSink{}, Labels: &memSink{failAt: 3, failErr: errors.New("x")}}, StatusError, true},
		"extra record error": {Options{Sink: &memSink{failAt: 2, failErr: errors.New("x")}, Inject: inj{}}, StatusError, true},
	} {
		st, err := Run(context.Background(), r, core.NewCtx(1), p, c.o)
		if st != c.status || (err != nil) != c.err {
			t.Errorf("%s: status %s err %v", name, st, err)
		}
	}
	bad := p
	bad.Count = -1
	if st, err := Run(context.Background(), r, core.NewCtx(1), Plan{Count: 1, Start: 0, End: 1, Mix: []core.Weighted{mix("zzz", 1)}}, Options{Sink: &memSink{}}); st != StatusError || err == nil {
		t.Fatal("plan errors surface", st, err)
	}
}

func TestRunInterruptedAndPaced(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sink := &memSink{}
	if st, err := Run(ctx, registry(), core.NewCtx(1), small(100), Options{Sink: sink}); st != StatusInterrupted || err != nil || len(sink.recs) != 0 {
		t.Fatal(st, err, len(sink.recs))
	}

	// Pacing: 30 events at 300/s take about 0.1 s of wall time.
	p := Plan{Count: 30, Start: float64(time.Now().UnixNano()) / 1e9, Mix: []core.Weighted{mix("a", 1)}, Rate: 300}
	p.End = p.Start + 0.1
	t0 := time.Now()
	if st, err := Run(context.Background(), registry(), core.NewCtx(1), p, Options{Sink: &memSink{}, Pace: true}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if d := time.Since(t0); d < 60*time.Millisecond || d > 2*time.Second {
		t.Fatalf("paced run took %v", d)
	}

	// Cancelling while waiting for a slow stream stops promptly.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	slow := Plan{Count: 10, Start: float64(time.Now().UnixNano())/1e9 + 3600, Mix: []core.Weighted{mix("a", 1)}, Rate: 1}
	slow.End = slow.Start + 10
	t0 = time.Now()
	if st, _ := Run(ctx2, registry(), core.NewCtx(1), slow, Options{Sink: &memSink{}, Pace: true}); st != StatusInterrupted || time.Since(t0) > 2*time.Second {
		t.Fatalf("status %s after %v", st, time.Since(t0))
	}
	_ = strings.Contains
}

// NoEvent changes are label-only: the emitted events are the same whatever the rate, the output sink never sees
// a NoEvent, and the labels stream holds them in time order among the other labels.
func TestRunNoEventsAreLabelOnlyAndLeaveTheEventsAlone(t *testing.T) {
	off, offLabels := &memSink{}, &memSink{}
	if st, err := Run(context.Background(), registry(), core.NewCtx(2), small(400), Options{Sink: off, Labels: offLabels}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	p := small(400)
	p.NoEventRate = 0.05
	on, onLabels := &memSink{}, &memSink{}
	cnt := telemetry.NewCounters(false)
	if st, err := Run(context.Background(), registry(), core.NewCtx(2), p, Options{Sink: on, Labels: onLabels, Counters: cnt}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if fmt.Sprint(on.recs) != fmt.Sprint(off.recs) {
		t.Fatal("--no-events changed the emitted events")
	}
	if cnt.Events.Load() != 400 || cnt.Iterations.Load() != 400 || cnt.NoEvents.Load() != 20 {
		t.Fatalf("events %d iterations %d no-events %d", cnt.Events.Load(), cnt.Iterations.Load(), cnt.NoEvents.Load())
	}
	byReason := int64(0)
	for _, n := range cnt.ByNoEvent {
		byReason += n
	}
	if byReason != 20 || len(onLabels.recs) != len(offLabels.recs)+20 {
		t.Fatalf("by reason %v, labels %d vs %d", cnt.ByNoEvent, len(onLabels.recs), len(offLabels.recs))
	}
	var withoutNo []string
	var noTS []string
	for _, r := range onLabels.recs {
		l := r.(*core.Label)
		if l.NoEvent == nil {
			withoutNo = append(withoutNo, *l.EventID)
			continue
		}
		if l.DeliveredLate || l.Duplicate {
			t.Fatal("a NoEvent label must never be late or duplicated")
		}
		noTS = append(noTS, l.TS)
	}
	for i, r := range offLabels.recs {
		if *r.(*core.Label).EventID != withoutNo[i] {
			t.Fatal("the other labels changed or moved")
		}
	}
	if len(noTS) != 20 || !sortedStrings(noTS) {
		t.Fatalf("NoEvent labels must be in time order: %v", noTS)
	}
	// Without a labels sink they are generated, counted and dropped.
	c2 := telemetry.NewCounters(false)
	if _, err := Run(context.Background(), registry(), core.NewCtx(2), p, Options{Sink: &memSink{}, Counters: c2}); err != nil || c2.NoEvents.Load() != 20 {
		t.Fatal(err, c2.NoEvents.Load())
	}
	// A failing labels sink surfaces on a NoEvent label too.
	if st, err := Run(context.Background(), registry(), core.NewCtx(2), Plan{Count: 1, Start: end - 3600, End: end, Mix: []core.Weighted{mix("a", 1)}, NoEventRate: 50},
		Options{Sink: &memSink{}, Labels: &memSink{failAt: 3, failErr: errors.New("x")}}); st != StatusError || err == nil {
		t.Fatal(st, err)
	}
}

func sortedStrings(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] < s[i-1] {
			return false
		}
	}
	return true
}

func TestRunPacesAndInterruptsNoEventLabels(t *testing.T) {
	start := float64(time.Now().UnixNano()) / 1e9
	p := Plan{Count: 20, Start: start, End: start + 0.1, Mix: []core.Weighted{mix("a", 1)}, Rate: 200, NoEventRate: 1}
	labels := &memSink{}
	t0 := time.Now()
	if st, err := Run(context.Background(), registry(), core.NewCtx(1), p, Options{Sink: &memSink{}, Labels: labels, Pace: true}); st != StatusOK || err != nil {
		t.Fatal(st, err)
	}
	if len(labels.recs) != 40 || time.Since(t0) < 60*time.Millisecond {
		t.Fatalf("%d labels in %v", len(labels.recs), time.Since(t0))
	}
	// Cancelled while waiting for a NoEvent label that is due far in the future.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	far := float64(time.Now().UnixNano())/1e9 + 3600
	slow := Plan{Count: 1, Start: far, End: far + 10, Mix: []core.Weighted{mix("a", 1)}, Rate: 0.5, NoEventRate: 50}
	t0 = time.Now()
	if st, _ := Run(ctx, registry(), core.NewCtx(1), slow, Options{Sink: &memSink{}, Labels: &memSink{}, Pace: true}); st != StatusInterrupted || time.Since(t0) > 2*time.Second {
		t.Fatalf("status %s after %v", st, time.Since(t0))
	}
}
