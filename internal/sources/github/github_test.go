package github

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v89/github"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/core/coretest"
)

const t0 = 1793491200.0 // 2026-11-01T00:00:00Z

func gen(c *core.Ctx, n int) []core.Ev {
	var out []core.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+float64(i)))
	}
	return out
}

func TestSourceContract(t *testing.T) {
	var s core.Source = source{}
	coretest.AssertSourcePlain(t, s)
	if s.Name() != "github" || s.Kind() != "github.audit" || s.DefaultWeight() != 0 {
		t.Fatal("identity or opt-in weight wrong")
	}
	if _, ok := core.Default.ByName("github"); !ok {
		t.Fatal("source must register itself")
	}
}

func TestRecordShape(t *testing.T) {
	for _, e := range gen(core.NewCtx(5), 400) {
		r := e.Record.(map[string]any)
		if len(r["_document_id"].(string)) != 32 {
			t.Fatal(r["_document_id"])
		}
		if r["created_at"].(int64) != int64(e.TS*1000) || r["@timestamp"] != core.ISOMillis(e.TS) {
			t.Fatalf("timestamps: %v", r)
		}
		if r["org"] != "example-org" || r["action"] == "" {
			t.Fatal(r)
		}
		ip := r["ip"].(string)
		if !strings.HasPrefix(ip, "203.0.113.") && !strings.HasPrefix(ip, "198.51.100.") {
			t.Fatal(ip)
		}
		if strings.HasPrefix(r["action"].(string), "repo.") && !strings.HasPrefix(r["repo"].(string), "example-org/") {
			t.Fatalf("repo action without repo: %v", r)
		}
		if !*e.Label.Write {
			t.Fatal("audit logs hold no reads")
		}
	}
}

func TestBaselineActions(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range gen(core.NewCtx(2), 600) {
		r := e.Record.(map[string]any)
		seen[r["action"].(string)] = true
		if _, ok := r["user"]; ok != strings.Contains(r["action"].(string), "member") {
			t.Fatalf("user field must accompany member actions only: %v", r)
		}
	}
	for _, a := range benign {
		if !seen[a] {
			t.Errorf("baseline never produced %s", a)
		}
	}
}

func TestRetime(t *testing.T) {
	e := source{}.Baseline(core.NewCtx(1), t0)
	source{}.Retime(&e, t0+90.5, 90.5)
	r := e.Record.(map[string]any)
	if r["created_at"] != int64((t0+90.5)*1000) || r["@timestamp"] != "2026-11-01T00:01:30.500Z" {
		t.Fatal(r)
	}
}

func TestOffboardedScenario(t *testing.T) {
	c := core.NewCtx(5)
	found := false
	for _, sc := range (source{}).Scenarios() {
		for _, e := range sc.Gen(c, t0, sc.Name+"-1") {
			if sc.Name != "github_offboarded_repo_destroyed" {
				continue
			}
			found = true
			if !reflect.DeepEqual(e.Label.Detections, []string{"offboarded_still_active"}) || e.Record.(map[string]any)["actor"] != "mallory" {
				t.Fatalf("%+v", e)
			}
		}
		if sc.Attack == "" || len(sc.Detections) == 0 {
			t.Fatalf("%s lacks technique or detections", sc.Name)
		}
	}
	if !found {
		t.Fatal("scenario missing")
	}
}

func TestScenarioLabels(t *testing.T) {
	c := core.NewCtx(3)
	for _, sc := range (source{}).Scenarios() {
		evs := sc.Gen(c, t0, sc.Name+"-1")
		if len(evs) != 1 || evs[0].Label.Scenario != sc.Name || !reflect.DeepEqual(evs[0].Label.Detections, sc.Detections) {
			t.Fatalf("%s: %+v", sc.Name, evs)
		}
	}
	// the platform actor is labelled as such and never carries detections in baseline traffic
	platform := 0
	for _, e := range gen(core.NewCtx(9), 400) {
		if e.Label.ActorIsPlatform {
			platform++
			if len(e.Label.Detections) != 0 {
				t.Fatal("platform event with detections")
			}
		}
	}
	if platform == 0 {
		t.Fatal("no platform actor seen")
	}
}

// Spec conformance: every emitted JSON field name must be one go-github's AuditEntry (the vendor type for GitHub's
// audit-log entry) knows, except the documented extras it does not model, and the wire values must decode into
// AuditEntry's field types. created_at is epoch milliseconds and @timestamp an ISO 8601 string .
func TestSpecConformance(t *testing.T) {
	known := map[string]bool{}
	rt := reflect.TypeOf(gogithub.AuditEntry{})
	for i := 0; i < rt.NumField(); i++ {
		if tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]; tag != "" && tag != "-" {
			known[tag] = true
		}
	}
	// Fields GitHub documents on audit-log entries that AuditEntry does not model.
	extras := map[string]bool{"repo": true, "ip": true, "hashed_ip": true, "user_agent": true}
	c := core.NewCtx(11)
	evs := gen(c, 300)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sc.Gen(c, t0, "x-1")...)
	}
	for _, e := range evs {
		r := e.Record.(map[string]any)
		for k := range r {
			if !known[k] && !extras[k] {
				t.Errorf("field %q is neither in go-github AuditEntry nor a documented extra", k)
			}
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var entry gogithub.AuditEntry
		if err := json.Unmarshal(b, &entry); err != nil {
			t.Fatalf("record does not decode into AuditEntry: %v\n%s", err, b)
		}
		if entry.CreatedAt == nil || entry.Timestamp == nil || entry.DocumentID == nil || entry.Action == nil ||
			entry.Actor == nil || entry.ActorID == nil || entry.Org == nil || entry.OrgID == nil {
			t.Fatalf("typed fields lost: %s", b)
		}
		want := time.UnixMilli(int64(e.TS * 1000))
		if !entry.CreatedAt.Time.Equal(want) {
			t.Fatalf("created_at decodes to %v, want %v", entry.CreatedAt.Time, want)
		}
		if _, ok := r["created_at"].(int64); !ok {
			t.Fatal("created_at must be a number of epoch milliseconds")
		}
		if _, err := time.Parse("2006-01-02T15:04:05.000Z", r["@timestamp"].(string)); err != nil {
			t.Fatal(err)
		}
		for k := range entry.AdditionalFields {
			if !extras[k] && k != "data" { // data is modelled, but an empty map is omitted on re-marshal
				t.Fatalf("unexpected additional field %q", k)
			}
		}
	}
}
