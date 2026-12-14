package github

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v89/github"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/github/conformance"
)

const t0 = 1793491200.0 // 2026-11-01T00:00:00Z

func gen(c *sdk.Ctx, n int) []sdk.Ev {
	var out []sdk.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+float64(i)))
	}
	return out
}

func TestSourceContract(t *testing.T) {
	var s sdk.Source = source{}
	sdktest.AssertSourcePlain(t, s)
	if s.Name() != "github" || s.Kind() != "github.audit" {
		t.Fatal("identity or opt-in weight wrong")
	}
	if _, ok := sdk.SourceByName("github"); !ok {
		t.Fatal("source must register itself")
	}
}

func TestRecordShape(t *testing.T) {
	for _, e := range gen(sdktest.Ctx(5), 400) {
		r := e.Record.(map[string]any)
		if len(r["_document_id"].(string)) != 22 {
			t.Fatal(r["_document_id"])
		}
		if ms := sdk.FromEpoch(e.TS).UnixMilli(); r["created_at"] != ms || r["@timestamp"] != ms {
			t.Fatalf("timestamps: %v", r)
		}
		if r["org"] != "example-org" || r["action"] == "" {
			t.Fatal(r)
		}
		ip, has := r["actor_ip"].(string)
		bot := strings.HasSuffix(r["actor"].(string), "[bot]")
		switch {
		case bot && has:
			t.Fatalf("bot actor with an address: %v", r)
		case !bot && !strings.HasPrefix(ip, "203.0.113.") && !strings.HasPrefix(ip, "198.51.100."):
			t.Fatal(ip)
		}
		if _, ok := r["ip"]; ok {
			t.Fatalf("undocumented ip field: %v", r)
		}
		if strings.HasPrefix(r["action"].(string), "repo.") && !strings.HasPrefix(r["repo"].(string), "example-org/") {
			t.Fatalf("repo action without repo: %v", r)
		}
		if !*e.Label.Write {
			t.Fatal("audit logs hold no reads")
		}
	}
}

// spread is n baseline entries spaced step seconds apart: organization changes follow the clock, so a test that
// wants them must span weeks.
func spread(c *sdk.Ctx, n int, step float64) []sdk.Ev {
	var out []sdk.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+float64(i)*step))
	}
	return out
}

func TestBaselineActions(t *testing.T) {
	seen := map[string]int{}
	for _, e := range spread(sdktest.Ctx(2), 20000, 240) { // about eight weeks
		r := e.Record.(map[string]any)
		action := r["action"].(string)
		seen[action]++
		_, hasUser := r["user"]
		// The capture: member and token actions name the user, and so do pull requests (the author), topic changes
		// (the actor) and GitHub's follow-up to a deleted repository (whoever deleted it).
		wantUser := strings.Contains(action, "member") || strings.HasPrefix(action, "personal_access_token.") ||
			strings.HasPrefix(action, "pull_request.") || strings.HasSuffix(action, "_topic") ||
			action == "repository_vulnerability_alerts.disable"
		if hasUser != wantUser {
			t.Fatalf("user field must accompany member and token-grant actions only: %v", r)
		}
		if strings.HasPrefix(action, "pull_request") {
			d := r
			if d["pull_request_url"] == nil || !strings.HasPrefix(d["pull_request_url"].(string), "https://github.com/"+r["repo"].(string)+"/pull/") {
				t.Fatalf("pull request data: %v", r)
			}
		}
	}
	for _, a := range []string{"pull_request.create", "pull_request.merge", "pull_request.close", "pull_request_review.submit",
		"workflows.completed_workflow_run", "repo.add_topic", "repo.change_merge_setting", "org.invite_member", "team.add_member",
		"repo.create", "personal_access_token.request_created", "personal_access_token.access_granted"} {
		if seen[a] == 0 {
			t.Errorf("baseline never produced %s: %v", a, seen)
		}
	}
	// A 16-person organization invites a few people a month, not hundreds a week.
	if weeks := 20000 * 240.0 / (7 * 86400); float64(seen["org.invite_member"])/weeks > 3 || float64(seen["repo.create"])/weeks > 3 {
		t.Fatalf("organization changes too frequent over %.1f weeks: %v", weeks, seen)
	}
	if seen["pull_request.merge"] > seen["pull_request.create"] {
		t.Fatalf("more merges than pull requests: %v", seen)
	}
}

func TestRetime(t *testing.T) {
	e := source{}.Baseline(sdktest.Ctx(1), t0)
	source{}.Retime(&e, t0+90.5, 90.5)
	r := e.Record.(map[string]any)
	if r["created_at"] != int64(1793491290500) || r["@timestamp"] != int64(1793491290500) {
		t.Fatal(r)
	}
	// The Source contract: Retime sets e.TS itself (it used to leave it to the engine).
	if e.TS != t0+90.5 {
		t.Fatalf("Retime left e.TS at %v", e.TS)
	}
}

// TestStampSameMillisecond pins the 1 ms disagreement the sanity check found: created_at used to truncate
// ts*1000 while @timestamp rounded to the microsecond first, so a ts whose float form sits just below a
// millisecond boundary got two different milliseconds.
func TestStampSameMillisecond(t *testing.T) {
	for _, ts := range []float64{t0 + 0.861, t0 + 0.669, t0 + 0.383, t0 + 0.9999996, t0} {
		rec := map[string]any{}
		stamp(rec, ts)
		want := sdk.FromEpoch(ts).UnixMilli()
		if rec["created_at"] != want || rec["@timestamp"] != want {
			t.Fatalf("ts %.7f: created_at %v, @timestamp %v, want %d", ts, rec["created_at"], rec["@timestamp"], want)
		}
	}
}

func TestOffboardedScenario(t *testing.T) {
	c := sdktest.Ctx(5)
	found := false
	for _, sc := range (source{}).Scenarios() {
		for _, e := range sdk.GenerateIncident(c, sc, t0, sc.Name+"-1") {
			if sc.Name != "github_offboarded_repo_destroyed" {
				continue
			}
			found = true
			r := e.Record.(map[string]any)
			if r["action"] == "repository_vulnerability_alerts.disable" { // GitHub's follow-up: in the incident, no detection
				if len(e.Label.Detections) != 0 || e.Label.Scenario != sc.Name || r["user"] != "mateo-rossi" || r["actor"] != nil {
					t.Fatalf("follow-up %+v", e)
				}
				continue
			}
			if !reflect.DeepEqual(e.Label.Detections, []string{"offboarded_still_active"}) || r["actor"] != "mateo-rossi" {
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
	c := sdktest.Ctx(3)
	for _, sc := range (source{}).Scenarios() {
		evs := sdk.GenerateIncident(c, sc, t0, sc.Name+"-1")
		want := 1
		if sc.Name == "github_offboarded_repo_destroyed" {
			want = 2 // the repo.destroy and GitHub's repository_vulnerability_alerts.disable follow-up
		}
		if len(evs) != want || evs[0].Label.Scenario != sc.Name || !reflect.DeepEqual(evs[0].Label.Detections, sc.Detections) {
			t.Fatalf("%s: %+v", sc.Name, evs)
		}
		for _, e := range evs[1:] {
			if e.Label.Scenario != sc.Name || len(e.Label.Detections) != 0 || e.TS <= evs[0].TS {
				t.Fatalf("%s follow-up: %+v", sc.Name, e)
			}
		}
	}
	// the platform actor is labelled as such and never carries detections in baseline traffic
	platform := 0
	c9 := sdktest.Ctx(9)
	for i := 0; i < 4000; i++ { // 4000 events 5 minutes apart: two weeks, so the weekly platform updates appear
		e := source{}.Baseline(c9, t0+300*float64(i))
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

// TestSpecConformance runs the strict check in sources/github/conformance (go-github's AuditEntry, unknown fields
// rejected, the four documented extras allow-listed there with their source) over baseline and every scenario
// record. It also pins the wire forms the decode alone cannot: created_at is epoch milliseconds and decodes
// to the event time, and @timestamp is the same integer (the REST schema declares both integers).
func TestSpecConformance(t *testing.T) {
	c := sdktest.Ctx(11)
	evs := gen(c, 300)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, t0, "x-1")...)
	}
	for _, e := range evs {
		r := e.Record.(map[string]any)
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range conformance.GitHub(b) {
			t.Errorf("%s: %s\n%s", v.Check, v.Detail, b)
		}
		var entry gogithub.AuditEntry
		if err := json.Unmarshal(b, &entry); err != nil {
			t.Fatal(err)
		}
		want := time.UnixMilli(sdk.FromEpoch(e.TS).UnixMilli())
		if entry.CreatedAt == nil || !entry.CreatedAt.Time.Equal(want) {
			t.Fatalf("created_at decodes to %v, want %v", entry.CreatedAt, want)
		}
		if _, ok := r["created_at"].(int64); !ok {
			t.Fatal("created_at must be a number of epoch milliseconds")
		}
		if entry.Timestamp == nil || !entry.Timestamp.Time.Equal(entry.CreatedAt.Time) || r["@timestamp"] != r["created_at"] {
			t.Fatalf("@timestamp %v must be the integer created_at %v", r["@timestamp"], r["created_at"])
		}
	}
}

// TeamAddHalf adds the person's login to a team and carries the row a change timeline writes for it.
func TestTeamAddHalf(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(8)
	p := c.World.ActivePeople[1]
	e := TeamAddHalf(c, 1793491200, p, "change-1", "change.person_connected_later")
	r := e.Record.(map[string]any)
	if r["action"] != "team.add_member" || r["user"] != login(p) {
		t.Fatalf("record %v", r)
	}
	ch := e.Changes
	if len(ch) != 1 || ch[0].Subject != login(p) || ch[0].Entity != sdk.PersonKey(p.Email()) || ch[0].ActorRaw != r["actor"] {
		t.Fatalf("changes %+v", ch)
	}
	if e.Label.Person != p.Email() || *e.Label.Story != "change.person_connected_later" {
		t.Fatalf("label %+v", e.Label)
	}
}
