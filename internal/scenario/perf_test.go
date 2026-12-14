//go:build !race

// The speed gate measures the checker itself. Under the race detector the CI
// runner is several times slower, so this file builds only without -race.
// CI does not run the gate: it runs in the full test suite locally, like the
// lifecycle speed gates. The race detector still covers the checker through
// its other tests.

package scenario

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var bigFile = filepath.Join("testdata", "perf", "big1024.scenario.yaml")

// TestSpeedGate1024: a file that expands to 1,024 events, the limit, checks in under 1 s (the S0 gate; 10 ms is the
// design's target for a typical file). It logs the time per phase from the checker's own telemetry.
func TestSpeedGate1024(t *testing.T) {
	src, err := os.ReadFile(bigFile)
	if err != nil {
		t.Fatal(err)
	}
	reg := testRegistry(t)
	Check(reg, bigFile, src, Options{}) // warm up
	var worst time.Duration
	var last *Result
	for i := 0; i < 5; i++ {
		r := Check(reg, bigFile, src, Options{})
		if !r.OK() {
			t.Fatalf("want no errors:\n%s", render(r))
		}
		worst = max(worst, r.Telemetry.Phases.Total)
		last = r
	}
	if last.Telemetry.EventsCompiled != 1024 {
		t.Fatalf("expansion has %d events, want 1024", last.Telemetry.EventsCompiled)
	}
	if worst > time.Second {
		t.Fatalf("checking took %v, over the 1 s gate", worst)
	}
	p := last.Telemetry.Phases
	t.Logf("1024 events, %d variants, %d state passes, %d events checked: worst total %v; last run parse %v resolve %v type %v expand %v meta %v time %v state %v",
		last.Telemetry.Variants, last.Telemetry.StatePasses, last.Telemetry.EventsChecked, worst, p.Parse, p.Resolve, p.Type, p.Expand, p.Meta, p.Time, p.State)
}

func BenchmarkCheck1024(b *testing.B) {
	src, err := os.ReadFile(bigFile)
	if err != nil {
		b.Fatal(err)
	}
	reg := testRegistry(b)
	b.ReportAllocs()
	for b.Loop() {
		Check(reg, bigFile, src, Options{})
	}
}

func BenchmarkCheckExample2(b *testing.B) {
	path := filepath.Join("testdata", "valid", "ex2_revoked_key_used.scenario.yaml")
	src, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	reg := testRegistry(b)
	b.ReportAllocs()
	for b.Loop() {
		Check(reg, path, src, Options{})
	}
}
