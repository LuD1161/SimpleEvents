package cfg_test

import (
	"math"
	"math/rand/v2"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Choose lays the shares end to end from 0: a draw lands in the share that covers it, and a draw past the last
// share (shares summing below 1) falls into the last.
func TestChooseBoundaries(t *testing.T) {
	for _, c := range []struct {
		u      float64
		shares []float64
		want   int
	}{
		{0, []float64{0.5, 0.5}, 0},
		{0.4999, []float64{0.5, 0.5}, 0},
		{0.5, []float64{0.5, 0.5}, 1},
		{0.99, []float64{0.2, 0.3, 0.5}, 2},
		{0.2, []float64{0.2, 0.3, 0.5}, 1},
		{0.95, []float64{0.3, 0.3}, 1},     // past the end: the last share
		{0.1, []float64{0, 1}, 1},          // a zero share is never chosen
		{0.7, []float64{1}, 0},             // a single share always wins
		{0.3, []float64{0.25, 0, 0.75}, 2}, // a zero share in the middle is skipped
	} {
		if got := cfg.Choose(c.u, c.shares...); got != c.want {
			t.Errorf("Choose(%v, %v) = %d, want %d", c.u, c.shares, got, c.want)
		}
	}
}

// ChooseWeighted scales the draw by the total weight, never picks a weight of 0 (even at the edges), and
// tolerates weights that do not sum to 1.
func TestChooseWeighted(t *testing.T) {
	for _, c := range []struct {
		u       float64
		weights []float64
		want    int
	}{
		{0, []float64{0, 3, 1}, 1},
		{0.74, []float64{0, 3, 1}, 1},
		{0.76, []float64{0, 3, 1}, 2},
		{0.9999, []float64{2, 0}, 0}, // a trailing zero is never chosen
		{0.5, []float64{5, 5}, 1},
		{0.3, []float64{7}, 0},
	} {
		if got := cfg.ChooseWeighted(c.u, c.weights...); got != c.want {
			t.Errorf("ChooseWeighted(%v, %v) = %d, want %d", c.u, c.weights, got, c.want)
		}
	}
	r := rand.New(rand.NewPCG(9, 9))
	const n = 40000
	got := make([]int, 4)
	weights := []float64{10, 0, 30, 60}
	for i := 0; i < n; i++ {
		got[cfg.ChooseWeighted(r.Float64(), weights...)]++
	}
	if got[1] != 0 {
		t.Errorf("zero weight chosen %d times", got[1])
	}
	for i, w := range weights {
		if f := float64(got[i]) / n; math.Abs(f-w/100) > 0.01 {
			t.Errorf("weight %d: share %.3f, want %.2f", i, f, w/100)
		}
	}
	// Choose with the same draws reproduces the share distribution too.
	got = make([]int, 3)
	for i := 0; i < n; i++ {
		got[cfg.Choose(r.Float64(), 0.1, 0.6, 0.3)]++
	}
	for i, s := range []float64{0.1, 0.6, 0.3} {
		if f := float64(got[i]) / n; math.Abs(f-s) > 0.01 {
			t.Errorf("share %d: %.3f, want %.2f", i, f, s)
		}
	}
}

func TestClockMinutes(t *testing.T) {
	for s, want := range map[string]int{"00:00": 0, "09:30": 570, "17:05": 1025, "24:00": 1440} {
		if got, err := cfg.ClockMinutes(s); err != nil || got != want {
			t.Errorf("ClockMinutes(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"", "9:30", "09:60", "25:00", "24:01", "09-30", "ab:cd", "09:300"} {
		if _, err := cfg.ClockMinutes(s); err == nil {
			t.Errorf("ClockMinutes(%q) accepted", s)
		}
	}
}

func TestSyntheticDomainAndDistance(t *testing.T) {
	for d, want := range map[string]bool{"example.com": true, "Corp.Example.NET": true, "x.test": true, "a.invalid": true,
		"gmail.com": false, "example.com.evil.io": false, "myexample.com": false} {
		if got := cfg.SyntheticDomain(d); got != want {
			t.Errorf("SyntheticDomain(%q) = %v", d, got)
		}
	}
	a := cfg.Location{Lat: 0, Lon: 0}
	b := cfg.Location{Lat: 0, Lon: 180}
	if d := cfg.DistanceKm(a, b); math.Abs(d-math.Pi*6371) > 1 {
		t.Errorf("half the equator = %.0f km", d)
	}
	if cfg.DistanceKm(b, b) != 0 {
		t.Error("distance to self")
	}
}

// The exported vocabularies are the ones the configuration validates against.
func TestVocabularies(t *testing.T) {
	if len(cfg.Weekdays) != 7 || len(cfg.NetworkNames) == 0 || len(cfg.CountModels) == 0 ||
		len(cfg.AWSChangeKinds) == 0 || len(cfg.GCPChangeKinds) == 0 {
		t.Fatal("empty vocabulary")
	}
	for _, u := range []string{cfg.PerDay, cfg.PerWorkday, cfg.PerWeek, cfg.PerMonth} {
		if u == "" {
			t.Fatal("empty rate unit")
		}
	}
}

// RegisterCatalog makes validation reject a configured call mix that names a call outside the catalog, with a
// suggestion for a near miss; registering a catalog that holds every configured call makes it pass again. No
// source is linked into this test, so the catalog starts empty and the default configuration passes.
func TestRegisterCatalogDrivesValidation(t *testing.T) {
	const path = "aws.baseline.reads"
	def := sdktest.DefaultConfigYAML()
	if err := sdktest.CheckConfig("default.yaml", def); err != nil {
		t.Fatalf("default configuration rejected: %v", err)
	}
	var doc struct {
		AWS struct {
			Baseline struct {
				Reads []cfg.Weighted `yaml:"reads"`
			} `yaml:"baseline"`
		} `yaml:"aws"`
	}
	if err := yaml.Unmarshal(def, &doc); err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, w := range doc.AWS.Baseline.Reads {
		calls = append(calls, w.Call)
	}
	if len(calls) < 2 {
		t.Fatalf("default aws.baseline.reads has %d calls", len(calls))
	}
	cfg.RegisterCatalog(path, []string{calls[0] + "x"}) // a near miss of the first call only
	err := sdktest.CheckConfig("default.yaml", def)
	if err == nil || !strings.Contains(err.Error(), "is not a call the source knows") || !strings.Contains(err.Error(), path) {
		t.Fatalf("catalog not enforced: %v", err)
	}
	if !strings.Contains(err.Error(), "did you mean") {
		t.Errorf("no suggestion for a near miss: %v", err)
	}
	cfg.RegisterCatalog(path, calls)
	if err := sdktest.CheckConfig("default.yaml", def); err != nil {
		t.Fatalf("full catalog still rejected: %v", err)
	}
}

// The posture_drift change list is a copy: a caller cannot change the configuration's own list.
func TestPostureDriftChangesIsACopy(t *testing.T) {
	a := cfg.PostureDriftChanges()
	if len(a) == 0 {
		t.Fatal("no posture_drift changes")
	}
	a[0] = "changed"
	if cfg.PostureDriftChanges()[0] == "changed" {
		t.Fatal("PostureDriftChanges returned the configuration's own slice")
	}
}
