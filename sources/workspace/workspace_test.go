package workspace

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/workspace/conformance"
)

const t0 = 1793491200.0

// baselines returns n baseline events an hour apart: long enough for the clock-driven admin changes (a few a
// week) to appear.
func baselines(seed int64, n int) []sdk.Ev {
	c := sdktest.Ctx(seed)
	var out []sdk.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+3600*float64(i)))
	}
	return out
}

func TestSourceContract(t *testing.T) {
	var s sdk.Source = source{}
	sdktest.AssertSourcePlain(t, s)
	if s.Name() != "workspace" || s.Kind() != "google.workspace" {
		t.Fatal("identity or opt-in weight wrong")
	}
	if _, ok := sdk.SourceByName("workspace"); !ok {
		t.Fatal("source must register itself")
	}
}

func TestRecordShape(t *testing.T) {
	apps := map[string]bool{}
	for _, e := range baselines(5, 1000) {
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
		if id["time"] != sdk.ISOMillis(e.TS) {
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
	for _, e := range baselines(1, 1000) {
		app := e.Record.(map[string]any)["id"].(map[string]any)["applicationName"]
		if (app == "admin") != *e.Label.Write {
			t.Fatalf("write flag %v for %v", *e.Label.Write, app)
		}
	}
}

func TestRetime(t *testing.T) {
	e := baselines(1, 1)[0]
	source{}.Retime(&e, t0+60, 60)
	if got := e.Record.(map[string]any)["id"].(map[string]any)["time"]; got != "2026-11-01T00:01:00.000Z" {
		t.Fatal(got)
	}
}

func TestScenarios(t *testing.T) {
	c := sdktest.Ctx(5)
	for _, sc := range (source{}).Scenarios() {
		evs := sdk.GenerateIncident(c, sc, t0, sc.Name+"-1")
		if sc.OptIn { // the change stories: TestRecycledUnseen
			continue
		}
		if sc.Attack != "T1078.004" || len(evs) == 0 {
			t.Fatalf("%s: %+v", sc.Name, sc)
		}
		last := evs[len(evs)-1]
		if !reflect.DeepEqual(last.Label.Detections, sc.Detections) {
			t.Fatalf("%s: %v", sc.Name, last.Label.Detections)
		}
		switch sc.Name {
		case "workspace_offboarded_login":
			if last.Record.(map[string]any)["actor"].(map[string]any)["email"] != "mateo.rossi@example.com" {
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
			if name := func(e sdk.Ev) any {
				return e.Record.(map[string]any)["events"].([]any)[0].(map[string]any)["name"]
			}; name(evs[0]) != "login_failure" || name(evs[1]) != "login_success" {
				t.Fatal("event names")
			}
		}
	}
}

// TestSpecConformance runs the strict check in sources/workspace/conformance (the Admin SDK Reports Activity type, unknown
// fields rejected at every level) over baseline and every scenario record. The round trip additionally pins
// wire forms: the record survives Activity unchanged, notably uniqueQualifier as a string.
func TestSpecConformance(t *testing.T) {
	c := sdktest.Ctx(11)
	evs := baselines(11, 300)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, t0, "x-1")...)
	}
	for _, e := range evs {
		want, _ := json.Marshal(e.Record)
		for _, v := range conformance.Workspace(want) {
			t.Errorf("%s: %s\n%s", v.Check, v.Detail, want)
		}
		var a reports.Activity
		if err := json.Unmarshal(want, &a); err != nil {
			t.Fatal(err)
		}
		// The vendor type drops a false bool on output unless told to send it; the record sends is_suspicious's.
		for _, ev := range a.Events {
			for _, p := range ev.Parameters {
				if p.Name == "is_suspicious" {
					p.ForceSendFields = []string{"BoolValue"}
				}
			}
		}
		got, _ := json.Marshal(&a)
		if string(got) != string(want) {
			t.Fatalf("round trip differs:\n%s\n%s", want, got)
		}
	}
}

// UserChange carries the timeline truth of the user it changes, with one of the three verbs (a suspension is an
// update of status), and refuses an event it does not build.
func TestUserChange(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(4)
	p := c.World.ActivePeople[0]
	e := UserChange(c, 1793491200, p.Email(), "person:x", "CREATE_USER", "change-1", "change.person_connected_later")
	if len(e.Changes) != 1 || e.Changes[0].Subject != p.Email() || e.Changes[0].Action != "create" || e.Changes[0].SourceAction != "CREATE_USER" {
		t.Fatalf("changes %+v", e.Changes)
	}
	if s := UserChange(c, 1793491300, p.Email(), "person:x", "SUSPEND_USER", "change-1", "s"); s.Changes[0].Action != "update" || s.Changes[0].Paths[0].Path != "status" {
		t.Fatalf("suspension %+v", s.Changes)
	}
	if e.Label.Person != p.Email() || e.Label.Story == nil || *e.Label.Story != "change.person_connected_later" {
		t.Fatalf("label %+v", e.Label)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("an unknown action must panic")
		}
	}()
	UserChange(c, 1793491200, p.Email(), "person:x", "RENAME_USER", "change-1", "s")
}

// The unseen offboarding: a suspension and its lifting stay one person; the later create of the same address is a
// new person, flagged.
func TestRecycledUnseen(t *testing.T) {
	t.Parallel()
	evs := recycledUnseen(sdktest.Ctx(6), t0, "change.recycled_unseen_offboarding-1")
	var actions, keys []string
	for _, e := range evs {
		actions, keys = append(actions, e.Changes[0].Action+" "+e.Changes[0].SourceAction), append(keys, e.Changes[0].Entity)
	}
	if strings.Join(actions, ",") != "update SUSPEND_USER,update UNSUSPEND_USER,create CREATE_USER" || keys[0] != keys[1] || keys[1] == keys[2] {
		t.Fatalf("%v %v", actions, keys)
	}
	if evs[0].Changes[0].Subject != evs[2].Changes[0].Subject || len(evs[2].Changes[0].Flags) != 1 || len(evs[1].Changes[0].Flags) != 0 {
		t.Fatalf("%+v", evs[2].Changes)
	}
}
