package engine_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"

	_ "github.com/LuD1161/SimpleEvents/internal/sources/example"
)

const benchEnd = 1_793_491_200.0

func benchPlan(n int) engine.Plan {
	return engine.Plan{Count: n, Start: benchEnd - 7*86400, End: benchEnd, Mix: []core.Weighted{{Name: "example", Weight: 1}},
		Scenarios: core.Default.Selectable(map[string]bool{"example": true}), PerScenario: 3, DuplicateRate: 0.001, LateRate: 0.01}
}

// generate runs the real loop (encoding included) into out and a labels sink, as `generate --labels` does.
func generate(tb testing.TB, n int, detailed bool, out, labels io.Writer) *telemetry.Counters {
	tb.Helper()
	sink, err := sinks.NewJSONL("-", out)
	if err != nil {
		tb.Fatal(err)
	}
	lsink, err := sinks.NewJSONL("-", labels)
	if err != nil {
		tb.Fatal(err)
	}
	cnt := telemetry.NewCounters(detailed)
	st, err := engine.Run(context.Background(), core.Default, core.NewCtx(1), benchPlan(n),
		engine.Options{Sink: sink, Labels: lsink, Counters: cnt})
	if err != nil || st != engine.StatusOK {
		tb.Fatal(st, err)
	}
	if err := sink.Close(); err != nil {
		tb.Fatal(err)
	}
	if err := lsink.Close(); err != nil {
		tb.Fatal(err)
	}
	return cnt
}

// Telemetry must never change what it measures: the bytes are identical with it on or off.
func TestTelemetryDoesNotChangeOutput(t *testing.T) {
	var offE, offL, onE, onL bytes.Buffer
	generate(t, 5000, false, &offE, &offL)
	cnt := generate(t, 5000, true, &onE, &onL)
	if !bytes.Equal(offE.Bytes(), onE.Bytes()) || !bytes.Equal(offL.Bytes(), onL.Bytes()) {
		t.Fatal("output differs with telemetry on")
	}
	if cnt.Events.Load() < 5000 || cnt.Samples == 0 {
		t.Fatal("telemetry did not record")
	}
}

func BenchmarkGenerate(b *testing.B) {
	for _, mode := range []struct {
		name     string
		detailed bool
	}{{"telemetry=off", false}, {"telemetry=on", true}} {
		b.Run(mode.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				generate(b, 20000, mode.detailed, io.Discard, io.Discard)
			}
			b.ReportMetric(float64(20000*b.N)/b.Elapsed().Seconds(), "events/s")
		})
	}
}

func median(x []float64) float64 {
	s := slices.Clone(x)
	slices.Sort(s)
	return s[len(s)/2]
}

// TestTelemetryOverhead is the gate from AGENTS.md ("never taint the measurement"): the same seed and
// arguments, telemetry off and on, interleaved so drift hits both alike, runs each after a warm-up pair. It fails
// if the median "on" is slower than the median "off" by more than max(3%, noise), where noise is the relative
// spread (max - min) / median of the "off" runs.
//
//	SIMPLE_EVENTS_BENCH=1 go test ./internal/engine -run TestTelemetryOverhead -v
func TestTelemetryOverhead(t *testing.T) {
	if os.Getenv("SIMPLE_EVENTS_BENCH") != "1" {
		t.Skip("set SIMPLE_EVENTS_BENCH=1 to run")
	}
	const events, runs, floor = 100_000, 11, 0.03
	timeit := func(detailed bool) float64 {
		runtime.GC() // start every run from a clean heap so one run's garbage is not billed to the next
		t0 := time.Now()
		generate(t, events, detailed, io.Discard, io.Discard)
		return time.Since(t0).Seconds()
	}
	timeit(false)
	timeit(true)
	var off, on []float64
	for i := 0; i < runs; i++ {
		off = append(off, timeit(false))
		on = append(on, timeit(true))
	}
	mOff, mOn := median(off), median(on)
	noise := (slices.Max(off) - slices.Min(off)) / mOff
	overhead := mOn/mOff - 1
	limit := max(floor, noise)
	t.Logf("%d events, %d interleaved runs each", events, runs)
	t.Logf("off runs: %s", fmt.Sprint(off))
	t.Logf("on runs:  %s", fmt.Sprint(on))
	t.Logf("best-of-%d: off %.4fs, on %.4fs (%+.2f%%)", runs, slices.Min(off), slices.Min(on), (slices.Min(on)/slices.Min(off)-1)*100)
	t.Logf("median off %.4fs, median on %.4fs, overhead %+.2f%%, noise %.2f%%, limit %.2f%%", mOff, mOn, overhead*100, noise*100, limit*100)
	if overhead > limit {
		t.Fatalf("telemetry overhead %.2f%% exceeds max(3%%, noise) = %.2f%%", overhead*100, limit*100)
	}
}
