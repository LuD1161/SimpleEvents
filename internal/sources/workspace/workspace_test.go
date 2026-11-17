package workspace

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/core/coretest"
)

const t0 = 1793491200.0

func baselines(seed int64, n int) []core.Ev {
	c := core.NewCtx(seed)
	var out []core.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+float64(i)))
	}
	return out
}

func TestSourceContract(t *testing.T) {
	var s core.Source = source{}
	coretest.AssertSourcePlain(t, s)
	if s.Name() != "workspace" || s.Kind() != "google.workspace" || s.DefaultWeight() != 0 {
		t.Fatal("identity or opt-in weight wrong")
	}
	if _, ok := core.Default.ByName("workspace"); !ok {
		t.Fatal("source must register itself")
	}
}

func TestRecordShape(t *testing.T) {
	apps := map[string]bool{}
	for _, e := range baselines(5, 500) {
		r := e.Record.(map[string]any)
		id := r["id"].(map[string]any)
		apps[id["applicationName"].(string)] = true
		if r["kind"] != "admin#reports#activity" || !strings.HasPrefix(id["customerId"].(string), "C0") {
			t.Fatal(r)
		}
		if _, ok := id["uniqueQualifier"].(string); !ok {
			t.Fatalf("uniqueQualifier must be a string: %T", id["uniqueQualifier"])
		}
		actor := r["actor"].(map[string]any)
		if !strings.HasSuffix(actor["email"].(string), "@example.com") {
			t.Fatal(actor)
		}
		for _, ch := range actor["profileId"].(string) {
			if ch < '0' || ch > '9' {
				t.Fatalf("profileId not numeric: %v", actor["profileId"])
			}
		}
		evts := r["events"].([]any)
		if len(evts) == 0 || evts[0].(map[string]any)["name"] == "" {
			t.Fatal(r)
		}
		if id["time"] != core.ISO(e.TS, true) {
			t.Fatal(id["time"])
		}
		if *e.Label.EventID != id["customerId"].(string)+"/"+id["uniqueQualifier"].(string) {
			t.Fatal("event id")
		}
	}
	if !apps["login"] || !apps["admin"] {
		t.Fatalf("applications seen: %v", apps)
	}
}

func TestAdminBaselineIsAWrite(t *testing.T) {
	for _, e := range baselines(1, 300) {
		app := e.Record.(map[string]any)["id"].(map[string]any)["applicationName"]
		if (app == "admin") != *e.Label.Write {
			t.Fatalf("write flag %v for %v", *e.Label.Write, app)
		}
	}
}

func TestRetime(t *testing.T) {
	e := baselines(1, 1)[0]
	source{}.Retime(&e, t0+60, 60)
	if got := e.Record.(map[string]any)["id"].(map[string]any)["time"]; got != "2026-11-01T00:01:00.000000Z" {
		t.Fatal(got)
	}
}

func TestScenarios(t *testing.T) {
	c := core.NewCtx(5)
	for _, sc := range (source{}).Scenarios() {
		evs := sc.Gen(c, t0, sc.Name+"-1")
		if sc.Attack != "T1078.004" || len(evs) == 0 {
			t.Fatalf("%s: %+v", sc.Name, sc)
		}
		last := evs[len(evs)-1]
		if !reflect.DeepEqual(last.Label.Detections, sc.Detections) {
			t.Fatalf("%s: %v", sc.Name, last.Label.Detections)
		}
		switch sc.Name {
		case "workspace_offboarded_login":
			if last.Record.(map[string]any)["actor"].(map[string]any)["email"] != "mallory@example.com" {
				t.Fatal("wrong actor")
			}
		case "workspace_suspicious_login":
			if len(evs) != 2 || evs[1].TS <= evs[0].TS || len(evs[0].Label.Detections) != 0 {
				t.Fatalf("%+v", evs)
			}
			ip0, ip1 := evs[0].Record.(map[string]any)["ipAddress"], evs[1].Record.(map[string]any)["ipAddress"]
			if ip0 == ip1 || !strings.HasPrefix(ip1.(string), "198.51.100.") {
				t.Fatal(ip0, ip1)
			}
			if name := func(e core.Ev) any {
				return e.Record.(map[string]any)["events"].([]any)[0].(map[string]any)["name"]
			}; name(evs[0]) != "login_failure" || name(evs[1]) != "login_success" {
				t.Fatal("event names")
			}
		}
	}
}

// jsonNames lists the JSON field names of a vendor struct type.
func jsonNames(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		if n := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]; n != "" && n != "-" {
			out[n] = true
		}
	}
	return out
}

func onlyKnown(t *testing.T, path string, m map[string]any, vendor any) {
	t.Helper()
	known := jsonNames(reflect.TypeOf(vendor))
	for k := range m {
		if !known[k] {
			t.Errorf("%s.%s is not a field of %T", path, k, vendor)
		}
	}
}

// Spec conformance: every emitted field name at every level is a JSON name of the reports/v1 vendor types, and the
// record survives a round trip through Activity unchanged (so types and wire forms agree, notably
// uniqueQualifier as a string).
func TestSpecConformance(t *testing.T) {
	c := core.NewCtx(11)
	evs := baselines(11, 300)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sc.Gen(c, t0, "x-1")...)
	}
	for _, e := range evs {
		r := e.Record.(map[string]any)
		onlyKnown(t, "activity", r, reports.Activity{})
		onlyKnown(t, "id", r["id"].(map[string]any), reports.ActivityId{})
		onlyKnown(t, "actor", r["actor"].(map[string]any), reports.ActivityActor{})
		for _, ev := range r["events"].([]any) {
			em := ev.(map[string]any)
			onlyKnown(t, "event", em, reports.ActivityEvents{})
			for _, p := range em["parameters"].([]any) {
				onlyKnown(t, "parameter", p.(map[string]any), reports.ActivityEventsParameters{})
			}
		}
		want, _ := json.Marshal(r)
		var a reports.Activity
		if err := json.Unmarshal(want, &a); err != nil {
			t.Fatalf("record does not decode into Activity: %v\n%s", err, want)
		}
		got, _ := json.Marshal(&a)
		if string(got) != string(want) {
			t.Fatalf("round trip differs:\n%s\n%s", want, got)
		}
		if a.Id.UniqueQualifier <= 0 {
			t.Fatal("uniqueQualifier")
		}
	}
}
