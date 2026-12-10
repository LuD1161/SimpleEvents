package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

func TestComma(t *testing.T) {
	for in, want := range map[int64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -12345: "-12,345"} {
		if got := Comma(in); got != want {
			t.Errorf("Comma(%d) = %s, want %s", in, got, want)
		}
	}
}

func TestCountDetailedAndLight(t *testing.T) {
	l := core.Label{Scenario: "s", Detections: []string{"d1", "d2"}, Duplicate: true, DeliveredLate: true, Poison: "p"}
	full, light := NewCounters(true), NewCounters(false)
	full.Count("src", &l)
	light.Count("src", &l)
	if full.Events.Load() != 1 || full.BySource["src"] != 1 || full.ByDetection["d2"] != 1 || full.Duplicates.Load() != 1 ||
		full.Late.Load() != 1 || full.ByPoison["p"] != 1 || full.ByScenario["s"] != 1 {
		t.Fatalf("detailed counts wrong: %+v", full)
	}
	if light.Events.Load() != 1 || light.ByScenario["s"] != 1 || len(light.BySource) != 0 || len(light.ByDetection) != 0 || light.Duplicates.Load() != 0 {
		t.Fatalf("light counters must stay light: %+v", light)
	}
}

func TestSummary(t *testing.T) {
	c := NewCounters(false)
	for i := 0; i < 3; i++ {
		c.Count("s", &core.Label{Scenario: "baseline"})
	}
	c.Count("s", &core.Label{Scenario: "x"})
	c.Count("s", &core.Label{Scenario: "poison"})
	got := c.Summary(2*time.Second, 4, true)
	if got != "5 events in 2.0s (2/s); 1 from 4 scenarios, 1 poison" {
		t.Fatal(got)
	}
	if strings.Contains(c.Summary(time.Second, 4, false), "poison") {
		t.Fatal("no poison text when off")
	}
	// 1 planted of 5 is exactly a fifth: no note. One more planted event crosses it.
	if note := c.PlantedNote(); note != "" {
		t.Fatalf("no planted-share note at 20%%: %s", note)
	}
	c.Count("s", &core.Label{Scenario: "x"})
	if note := c.PlantedNote(); !strings.HasPrefix(note, "33% of the events are planted") {
		t.Fatalf("planted-share note missing: %q", note)
	}
	// The note is separate from the summary line, so the CLI can log it as a warning.
	if got := c.Summary(time.Second, 4, false); strings.Contains(got, "planted") || strings.Contains(got, "\n") {
		t.Fatalf("summary carries the note: %s", got)
	}
	if NewCounters(false).PlantedNote() != "" {
		t.Fatal("an empty run has no note")
	}
	// The live counter the progress line reads agrees with the summary's count from the map.
	if got, want := c.Planted.Load(), c.planted(); got != want || got != 2 {
		t.Fatalf("Planted = %d, planted() = %d, want 2", got, want)
	}
}

func TestBuildAndWrite(t *testing.T) {
	c := NewCounters(true)
	c.Count("s", &core.Label{Scenario: "baseline"})
	c.Iterations.Store(2048)
	c.Samples, c.GenSamples = 2, 2
	c.GenNS, c.RenderNS, c.SinkNS = 2000, 4000, 6000 // per sample: 1us, 2us, 3us
	in := NewInputs(5, map[string]any{"count": 1})
	d := c.Build(in, "ok", 2*time.Second, time.Second, 10, 20)
	if *d.Timings.PhasesEstimatedSecs.Generation != 0.002048 || *d.Timings.PhasesEstimatedSecs.SinkWrites != 0.006144 {
		t.Fatalf("phase scaling: %+v", d.Timings.PhasesEstimatedSecs)
	}
	if *d.Timings.PhasesEstimatedSecs.Unattributed < 1.98 || d.Bytes.LabelsWritten != 20 || d.Inputs.Seed != 5 || d.Inputs.CPUCount < 1 {
		t.Fatalf("doc: %+v", d)
	}
	none := NewCounters(true).Build(in, "ok", time.Second, time.Second, 0, 0)
	if none.Timings.PhasesEstimatedSecs.Generation != nil || none.Timings.PhasesEstimatedSecs.Unattributed != nil {
		t.Fatal("unsampled phases must be null")
	}

	p := filepath.Join(t.TempDir(), "t.json")
	if err := Write(p, d); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil || back["telemetry_version"].(float64) != 1 || back["status"] != "ok" {
		t.Fatalf("round trip: %v %s", err, b)
	}
	if err := Write(filepath.Join(t.TempDir(), "no", "such", "dir.json"), d); err == nil {
		t.Fatal("unwritable path must error, not panic")
	}
	if Now() < 0 || Now() > Now()+1 {
		t.Fatal("clock")
	}
}

// countLabels is a small mix shaped like a run: mostly baseline, some scenario events with detections, a duplicate,
// a late delivery and a poison record.
var countLabels = []core.Label{
	{Scenario: "baseline"},
	{Scenario: "baseline", DeliveredLate: true},
	{Scenario: "root_account_used", Detections: []string{"d1", "d2"}},
	{Scenario: "baseline", Duplicate: true},
	{Scenario: "poison", Poison: "truncated"},
}

// The per-event counter must stay off the heap once the keys exist: an allocation per event is the kind of cost
// that shows up as CLI overhead with --telemetry. Allocation counts are deterministic, so this guard cannot flake
// the way a timing gate on a shared CI runner would.
func TestCountDoesNotAllocate(t *testing.T) {
	sources := []string{"aws.cloudtrail", "gcp.audit", "okta.system_log"}
	for _, detailed := range []bool{false, true} {
		c := NewCounters(detailed)
		for i := range countLabels {
			c.Count(sources[i%len(sources)], &countLabels[i])
		}
		i := 0
		allocs := testing.AllocsPerRun(1000, func() {
			c.Count(sources[i%len(sources)], &countLabels[i%len(countLabels)])
			i++
		})
		if allocs != 0 {
			t.Errorf("detailed=%v: Count allocates %.1f times per event, want 0", detailed, allocs)
		}
	}
}

// BenchmarkCount is the per-event cost of the counters, telemetry off (light) and on (detailed).
//
//	go test ./internal/telemetry -run ^$ -bench BenchmarkCount -count 5
func BenchmarkCount(b *testing.B) {
	sources := []string{"aws.cloudtrail", "gcp.audit", "okta.system_log"}
	for _, detailed := range []bool{false, true} {
		name := "telemetry=off"
		if detailed {
			name = "telemetry=on"
		}
		b.Run(name, func(b *testing.B) {
			c := NewCounters(detailed)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				c.Count(sources[i%len(sources)], &countLabels[i%len(countLabels)])
				i++
			}
		})
	}
}

func TestSummaryWithoutScenarios(t *testing.T) {
	var c Counters
	c.Events.Store(10)
	if got := c.Summary(time.Second, 0, false); strings.Contains(got, "scenarios") || !strings.HasPrefix(got, "10 events in") {
		t.Fatalf("summary of a run with nothing planted: %q", got)
	}
}
