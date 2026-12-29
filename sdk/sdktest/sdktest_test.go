package sdktest_test

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// toy is the smallest source the helpers can drive: one record shape, one single-event scenario.
type toy struct{}

const toyKind = "toy.log"

func (toy) Name() string { return "toy" }
func (toy) Kind() string { return toyKind }

func toyEv(c *sdk.Ctx, ts float64, o sdk.LabelOpts) sdk.Ev {
	id := c.UUID()
	rec := map[string]any{"id": id, "time": sdk.ISO(ts, false), "n": c.Intn(10)}
	return sdk.Ev{TS: ts, Source: toyKind, Record: rec, Label: sdk.NewLabel(id, toyKind, o)}
}

func (toy) Baseline(c *sdk.Ctx, ts float64) sdk.Ev { return toyEv(c, ts, sdk.LabelOpts{}) }
func (toy) Retime(e *sdk.Ev, ts, _ float64) {
	e.TS = ts
	e.Record.(map[string]any)["time"] = sdk.ISO(ts, false)
}
func (toy) Scenarios() []sdk.Scenario {
	return []sdk.Scenario{{Name: "toy_incident", Source: toyKind, Summary: "one toy event",
		GenAt: func(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
			return []sdk.Ev{toyEv(c, ts, sdk.LabelOpts{Scenario: "toy_incident", Incident: inc, Write: true})}
		}}}
}

func init() { sdk.Register(toy{}) }

const end = 1793491200.0 // 2026-11-01T00:00:00Z

func TestWorldAndCtx(t *testing.T) {
	w := sdktest.World()
	if w == nil || len(w.ActivePeople) == 0 {
		t.Fatal("default world is empty")
	}
	a, b := sdktest.Ctx(3), sdktest.Ctx(3)
	if a.World != w || a.UUID() != b.UUID() {
		t.Fatal("Ctx is not seeded over the default world")
	}
}

// The plain-JSON helpers pass a correct source and record, and CheckPlainJSON rejects the values encoding/json
// would render in a way no real source does.
func TestPlainJSONHelpers(t *testing.T) {
	sdktest.AssertSourcePlain(t, toy{})
	sdktest.AssertPlainJSON(t, toy{}.Baseline(sdktest.Ctx(1), end))
	for name, v := range map[string]any{
		"time.Time": time.Unix(0, 0), "struct": struct{ A int }{1}, "bytes": []byte("x"),
		"NaN": math.NaN(), "nested": map[string]any{"a": []any{struct{}{}}}, "bad raw": json.RawMessage(`{`),
	} {
		if sdktest.CheckPlainJSON(v) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := sdktest.CheckPlainJSON(map[string]any{"a": []any{1, "x", nil}, "r": json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
}

// Generate runs the engine over the registered toy source: exactly the planned count, in delivery order, within
// the window, with the requested incidents labelled, and the same output for the same seed.
func TestGenerate(t *testing.T) {
	plan := sdktest.Plan{Count: 500, Start: end - 86400, End: end, Mix: []sdktest.Weighted{{Name: "toy", Weight: 1}},
		Scenarios: []string{"toy_incident"}, PerScenario: 3}
	collect := func() ([]float64, string, int) {
		seq, err := sdktest.Generate(sdktest.Ctx(9), plan)
		if err != nil {
			t.Fatal(err)
		}
		var times []float64
		var buf bytes.Buffer
		incidents := map[string]bool{}
		for at, e := range seq {
			times = append(times, at)
			if e.Source != toyKind {
				t.Fatalf("event from %s", e.Source)
			}
			if e.Label.Incident != nil {
				incidents[*e.Label.Incident] = true
			}
			b, _ := json.Marshal(e.Record)
			buf.Write(b)
		}
		return times, buf.String(), len(incidents)
	}
	times, out, inc := collect()
	if len(times) != 500 || inc != 3 {
		t.Fatalf("%d events, %d incidents", len(times), inc)
	}
	for i, at := range times {
		if at < plan.Start || (i > 0 && at < times[i-1]) {
			t.Fatalf("event %d at %v out of order or before the window", i, at)
		}
	}
	if _, again, _ := collect(); again != out {
		t.Fatal("same seed, different output")
	}
	if _, err := sdktest.Generate(sdktest.Ctx(1), sdktest.Plan{Count: 1, Start: 0, End: 1, Mix: []sdktest.Weighted{{Name: "nope", Weight: 1}}}); err == nil {
		t.Fatal("unknown source accepted")
	}
}

func TestSelectable(t *testing.T) {
	got := sdktest.Selectable(map[string]bool{"toy": true})
	if len(got) != 1 || got[0] != "toy_incident" {
		t.Fatalf("Selectable(toy) = %v", got)
	}
	if got := sdktest.Selectable(map[string]bool{}); len(got) != 0 {
		t.Fatalf("Selectable(none) = %v", got)
	}
}

// The default configuration parses and validates; a broken one is rejected with the offending key named.
func TestCheckConfig(t *testing.T) {
	def := sdktest.DefaultConfigYAML()
	if err := sdktest.CheckConfig("default.yaml", def); err != nil {
		t.Fatalf("default rejected: %v", err)
	}
	bad := strings.Replace(string(def), "vpn_days: 0.05", "vpn_days: 7", 1)
	if bad == string(def) {
		t.Fatal("default configuration no longer has vpn_days: 0.05; update the test")
	}
	err := sdktest.CheckConfig("bad.yaml", []byte(bad))
	if err == nil || !strings.Contains(err.Error(), "vpn_days") {
		t.Fatalf("bad value: %v", err)
	}
	if err := sdktest.CheckConfig("junk.yaml", []byte("{not: [yaml")); err == nil {
		t.Fatal("unparseable file accepted")
	}
}

func TestNewWorldIsPrivate(t *testing.T) {
	def, err := sdktest.NewWorld(nil)
	if err != nil || def == nil {
		t.Fatalf("default world: %v", err)
	}
	edited, err := sdktest.NewWorld(func(c *cfg.Config) { c.Company.Domain = "example.org" })
	if err != nil {
		t.Fatal(err)
	}
	if edited == def || edited.Domain != "example.org" || sdktest.World().Domain == "example.org" {
		t.Fatalf("NewWorld must build a separate world from the edited config: %q %q", edited.Domain, sdktest.World().Domain)
	}
}

func TestLargeCompanyWorld(t *testing.T) {
	w, err := sdktest.LargeCompanyWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Resources) <= len(sdktest.World().Resources) || len(w.AWSWorkloadRoles) == 0 {
		t.Error("the large-company world should add resources and workload roles")
	}
}
