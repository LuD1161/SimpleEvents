package github

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// worldWith builds a private world from the default configuration edited by edit, so a test can turn one knob
// without touching the shared default world.
func worldWith(edit func(c *cfg.Config)) *sdk.World {
	w, err := sdktest.NewWorld(edit)
	if err != nil {
		panic(err)
	}
	return w
}

// allEmitted is eight weeks of baseline traffic (so every planned organization change appears) plus every
// scenario's events.
func allEmitted(t *testing.T) []sdk.Ev {
	t.Helper()
	c := sdktest.Ctx(21)
	evs := spread(c, 20000, 240)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, t0, sc.Name+"-1")...)
	}
	// Every branch protection setting once, so a rarely drawn one is still covered whatever the weights.
	for k := range cfg.BranchSettingNames {
		action, data := branchSetting(c, k)
		data["name"] = "main"
		if action == "required_status_check.create" {
			delete(data, "name")
		}
		evs = append(evs, ev(c, t0, platformActor(repos(c.World)[0]), action, opts{data: data}))
	}
	// Stream-only entries (github.stream, off by default) with the documented example setting.
	return append(evs, gen(streamCtx(2121, *exampleStream()), 3000)...)
}

func TestAvailable(t *testing.T) {
	t.Parallel()
	if !(source{}).Available(sdktest.World()) {
		t.Fatal("the default world configures github: the source must be available")
	}
	if (source{}).Available(worldWith(func(c *cfg.Config) { c.GitHub = nil })) {
		t.Fatal("without a github section the source must be unavailable")
	}
}

// TestDeterministicBytes: the same seed gives byte-identical records over baseline and scenarios; another seed
// gives different ones.
func TestDeterministicBytes(t *testing.T) {
	t.Parallel()
	run := func(seed int64) []byte {
		c := sdktest.Ctx(seed)
		var recs []any
		for _, e := range spread(c, 500, 600) {
			recs = append(recs, e.Record)
		}
		for _, sc := range (source{}).Scenarios() {
			for _, e := range sdk.GenerateIncident(c, sc, t0, sc.Name+"-1") {
				recs = append(recs, e.Record)
			}
		}
		b, err := json.Marshal(recs)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if first, second := string(run(4)), string(run(4)); first != second {
		t.Fatal("same seed, different bytes")
	}
	if string(run(4)) == string(run(5)) {
		t.Fatal("different seeds, same bytes")
	}
}

// TestCatalogCoversEmittedEvents: every emitted action has a catalog row, every row is emitted by baseline or a
// scenario, and the catalog's event id is the record's action.
func TestCatalogCoversEmittedEvents(t *testing.T) {
	t.Parallel()
	emitted := map[string]bool{}
	for _, e := range allEmitted(t) {
		id, ok := githubEventID(e.Record.(map[string]any))
		if !ok || id != e.Record.(map[string]any)["action"] {
			t.Fatalf("event id %q, ok %v for %v", id, ok, e.Record)
		}
		emitted[id] = true
	}
	rows := map[string]bool{}
	for _, r := range githubEventRows {
		if rows[r.ID] {
			t.Errorf("catalog row %s appears twice", r.ID)
		}
		rows[r.ID] = true
		if r.Doc.When == "" || r.Doc.UI == "" || r.Doc.Transitive == "" {
			t.Errorf("catalog row %s is incomplete: %+v", r.ID, r.Doc)
		}
		if !emitted[r.ID] {
			t.Errorf("catalog row %s: nothing emits it", r.ID)
		}
		if !githubActions[r.ID] {
			t.Errorf("catalog row %s is not in the sanity rule's documented actions", r.ID)
		}
	}
	for id := range emitted {
		if !rows[id] {
			t.Errorf("action %s has no catalog row", id)
		}
	}
	if len(githubActions) != len(rows) {
		t.Errorf("sanity knows %d actions, the catalog documents %d", len(githubActions), len(rows))
	}
	for _, rec := range []map[string]any{{}, {"action": ""}, {"action": 7}} {
		if id, ok := githubEventID(rec); ok {
			t.Errorf("record %v has no action but yields id %q", rec, id)
		}
	}
}

func ghRules(t *testing.T) map[string]sanity.Rule {
	t.Helper()
	rules := map[string]sanity.Rule{}
	for _, r := range GitHubRules() {
		if r.Source != Kind || r.Citation == "" || r.Description == "" || r.Event == nil {
			t.Fatalf("rule %s is incomplete", r.ID)
		}
		rules[r.ID] = r
	}
	registered := 0
	for _, r := range sanity.Registered() {
		if r.Source == Kind {
			registered++
		}
	}
	if registered != len(rules) {
		t.Fatalf("%d rules registered for %s, want %d", registered, Kind, len(rules))
	}
	return rules
}

// TestSanityRulesAcceptGenerated runs every registered github rule over eight weeks of baseline and every
// scenario, after a Retime as the engine does: generated records must pass them all.
func TestSanityRulesAcceptGenerated(t *testing.T) {
	t.Parallel()
	rules := ghRules(t)
	x := sanity.NewEnv(sdktest.Ctx(1).World, t0-3600, t0+60*86400, false)
	evs := allEmitted(t)
	for i := range evs {
		if i%3 == 0 {
			source{}.Retime(&evs[i], evs[i].TS+0.123, 0.123)
		}
	}
	var recs []*sanity.Rec
	for i := range evs {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		for _, rule := range rules {
			if msgs := rule.Event(x, r); len(msgs) > 0 {
				t.Fatalf("%s on a generated %s record: %v", rule.ID, r.M["action"], msgs)
			}
		}
	}
	if v := rules["github.document_id"].Run(x, recs); len(v) > 0 {
		t.Fatalf("github.document_id on generated records: %v", v)
	}
}

// TestSanityRulesRejectBad: each rule rejects a crafted bad record, so a rule that cannot fail is caught.
func TestSanityRulesRejectBad(t *testing.T) {
	t.Parallel()
	rules := ghRules(t)
	x := sanity.NewEnv(sdktest.Ctx(1).World, t0-3600, t0+86400, false)
	c := sdktest.Ctx(1)
	sc, _ := sdk.ScenarioByName("github_protected_branch_destroyed")
	base := sdk.GenerateIncident(c, sc, t0+0.5, "x-1")[0]
	rec := func(mutate func(m map[string]any)) *sanity.Rec {
		e := base
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		mutate(r.M)
		return r
	}
	ms := sdk.FromEpoch(base.TS).UnixMilli()
	num := func(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

	for _, tc := range []struct {
		rule, name string
		mutate     func(m map[string]any)
		want       string // substring of the message; "" means the record must pass
	}{
		{"github.action_known", "undocumented action", func(m map[string]any) { m["action"] = "repo.teleport" }, "not an event"},
		{"github.org_repo", "other org", func(m map[string]any) { m["org"] = "elsewhere" }, "not the configured organization"},
		{"github.org_repo", "repo action without repo", func(m map[string]any) { delete(m, "repo") }, "without repo"},
		{"github.org_repo", "org action without repo", func(m map[string]any) { delete(m, "repo"); m["action"] = "org.invite_member" }, ""},
		{"github.org_repo", "repo in another org", func(m map[string]any) { m["repo"] = "elsewhere/platform-api" }, "is not example-org/<name>"},
		{"github.org_repo", "repo without name", func(m map[string]any) { m["repo"] = "example-org" }, "is not example-org/<name>"},
		{"github.org_repo", "bad repo name", func(m map[string]any) { m["repo"] = "example-org/has space" }, "is not example-org/<name>"},
		{"github.org_repo", "bad login", func(m map[string]any) { m["actor"] = "-starts-with-dash" }, "not a GitHub login"},
		{"github.org_repo", "bot login", func(m map[string]any) { m["actor"] = "github-actions[bot]" }, ""},
		{"github.actor_ip", "top-level ip", func(m map[string]any) { m["ip"] = "203.0.113.7" }, `undocumented field "ip"`},
		{"github.actor_ip", "hashed_ip", func(m map[string]any) { m["hashed_ip"] = "ab" }, `undocumented field "hashed_ip"`},
		{"github.actor_ip", "actor_ip", func(m map[string]any) { m["actor_ip"] = "203.0.113.7" }, ""},
		{"github.bot_no_ip", "bot with an address", func(m map[string]any) { m["actor"] = "github-actions[bot]"; m["actor_ip"] = "198.51.100.7" }, "has actor_ip"},
		{"github.bot_no_ip", "bot without an address", func(m map[string]any) { m["actor"] = "github-actions[bot]"; delete(m, "actor_ip") }, ""},
		{"github.document_id", "short id", func(m map[string]any) { m["_document_id"] = "abc" }, "not a 22-character base64url token"},
		{"github.document_id", "unsafe id", func(m map[string]any) { m["_document_id"] = strings.Repeat("a/", 11) }, "not a 22-character base64url token"},
		{"github.document_id", "hex id", func(m map[string]any) { m["_document_id"] = strings.Repeat("ab", 16) }, "not a 22-character base64url token"},
		{"github.action_fields", "branch_name", func(m map[string]any) { m["branch_name"] = "main" }, "carries branch_name"},
		{"github.action_fields", "no branch", func(m map[string]any) { delete(m, "name") }, "names no branch"},
		{"github.action_fields", "oauth app without fields", func(m map[string]any) {
			m["action"] = "oauth_application.create"
		}, "has no oauth_application"},
		{"github.action_fields", "oauth app id not an integer", func(m map[string]any) {
			m["action"], m["oauth_application"], m["oauth_application_id"] = "oauth_application.create", "x", json.Number("1.5")
		}, "is not an integer"},
		{"github.action_fields", "oauth app id missing", func(m map[string]any) {
			m["action"], m["oauth_application"] = "oauth_application.create", "x"
		}, "no integer oauth_application_id"},
		{"github.action_fields", "oauth app with scopes", func(m map[string]any) {
			m["action"], m["oauth_application"], m["oauth_application_id"] = "oauth_application.create", "x", json.Number("7")
			m["oauth_app_scope"] = []any{"repo"}
		}, "undocumented oauth_app_scope"},
		{"github.action_fields", "documented oauth app", func(m map[string]any) {
			m["action"], m["oauth_application"], m["oauth_application_id"] = "oauth_application.create", "x", json.Number("7")
		}, ""},
		{"github.common_fields", "nested data", func(m map[string]any) { m["data"] = map[string]any{"name": "main"} }, "nested under data"},
		{"github.common_fields", "actor_is_bot string", func(m map[string]any) { m["actor_is_bot"] = "false" }, "is not a boolean"},
		{"github.common_fields", "person flagged bot", func(m map[string]any) { m["actor_is_bot"] = true }, "actor_is_bot true for actor"},
		{"github.common_fields", "repo without repo_id", func(m map[string]any) { delete(m, "repo_id") }, "without an integer repo_id"},
		{"github.common_fields", "fractional repo_id", func(m map[string]any) { m["repo_id"] = json.Number("1.5") }, "is not an integer"},
		{"github.common_fields", "business alone", func(m map[string]any) { delete(m, "business_id") }, "must come together"},
		{"github.common_fields", "other business", func(m map[string]any) { m["business"] = "elsewhere" }, "want the configured"},
		{"github.created_at", "string created_at", func(m map[string]any) { m["created_at"] = "2026-11-01T00:00:00Z" }, "not integer milliseconds"},
		{"github.created_at", "fractional created_at", func(m map[string]any) { m["created_at"] = json.Number("1.5") }, "not integer milliseconds"},
		{"github.created_at", "created_at off the event time", func(m map[string]any) { m["created_at"] = num(ms + 5000) }, "is not the event time"},
		{"github.timestamp_consistent", "@timestamp off by one", func(m map[string]any) { m["@timestamp"] = num(ms + 1) }, "differs from created_at"},
		{"github.timestamp_consistent", "@timestamp not an integer", func(m map[string]any) { m["@timestamp"] = json.Number("1.5") }, "differs from created_at"},
		{"github.timestamp_consistent", "@timestamp string, same instant", func(m map[string]any) {
			m["@timestamp"] = sdk.FromEpoch(base.TS).UTC().Format("2006-01-02T15:04:05.000Z")
		}, ""},
		{"github.timestamp_consistent", "@timestamp string, other instant", func(m map[string]any) {
			m["@timestamp"] = sdk.FromEpoch(base.TS + 2).UTC().Format("2006-01-02T15:04:05.000Z")
		}, "differs from created_at"},
		{"github.timestamp_consistent", "@timestamp string, not UTC", func(m map[string]any) { m["@timestamp"] = "2026-11-01T01:00:00.500+01:00" }, "not RFC 3339 UTC"},
		{"github.timestamp_consistent", "@timestamp string, not a time", func(m map[string]any) { m["@timestamp"] = "yesterday" }, "not RFC 3339 UTC"},
		{"github.timestamp_consistent", "@timestamp boolean", func(m map[string]any) { m["@timestamp"] = true }, "neither a number nor a string"},
		{"github.timestamp_consistent", "bad created_at is left to github.created_at", func(m map[string]any) { m["created_at"] = "x"; m["@timestamp"] = true }, ""},
		{"github.timestamp_integer", "@timestamp string", func(m map[string]any) { m["@timestamp"] = "2026-11-01T00:00:00Z" }, "not an integer"},
	} {
		msgs := rules[tc.rule].Event(x, rec(tc.mutate))
		switch {
		case tc.want == "" && len(msgs) > 0:
			t.Errorf("%s / %s: want no violation, got %v", tc.rule, tc.name, msgs)
		case tc.want != "" && !slices.ContainsFunc(msgs, func(s string) bool { return strings.Contains(s, tc.want) }):
			t.Errorf("%s / %s: want a violation containing %q, got %v", tc.rule, tc.name, tc.want, msgs)
		}
	}

	r := rec(func(map[string]any) {})
	if v := rules["github.document_id"].Run(x, []*sanity.Rec{r, r}); len(v) == 0 || v[0].Rule != "github.document_id" {
		t.Errorf("github.document_id accepted a repeated _document_id: %v", v)
	}
}

// TestOrgAdminFromOwnerTeams: organization changes are made by owners (github.owner_teams), and when no team is
// configured as owners any active person may act as one.
func TestOrgAdminFromOwnerTeams(t *testing.T) {
	t.Parallel()
	loginsOf := func(ps []sdk.Person) map[string]bool {
		m := map[string]bool{}
		for _, p := range ps {
			m[login(p)] = true
		}
		return m
	}
	w := sdktest.World()
	owners := loginsOf(w.TeamMembers(w.GitHub.OwnerTeams))
	if len(owners) == 0 || len(owners) == len(w.ActivePeople) {
		t.Fatalf("the default world needs a strict subset of owners, got %d of %d", len(owners), len(w.ActivePeople))
	}
	c := sdktest.Ctx(3)
	for i := range 200 {
		if a := orgAdmin(c, t0+float64(i)*3600); !owners[a.login] || a.ip == "" || a.kind != "user" {
			t.Fatalf("orgAdmin %+v is not an owner from their address of the day", a)
		}
	}

	nw := worldWith(func(c *cfg.Config) { c.GitHub.OwnerTeams = nil })
	active := loginsOf(nw.ActivePeople)
	c = sdk.NewCtx(3, nw)
	seenNonOwner := false
	for i := range 400 {
		a := orgAdmin(c, t0+float64(i)*3600)
		if !active[a.login] {
			t.Fatalf("orgAdmin %s is not an active person", a.login)
		}
		seenNonOwner = seenNonOwner || !owners[a.login]
	}
	if !seenNonOwner {
		t.Fatal("with no owner teams, admins must come from all active people")
	}

	// The planned member changes carry an owner as actor.
	for _, e := range spread(sdktest.Ctx(2), 20000, 240) {
		r := e.Record.(map[string]any)
		switch r["action"] {
		case "org.invite_member", "team.add_member", "team.remove_member", "repo.add_member", "personal_access_token.access_granted":
			if !owners[r["actor"].(string)] {
				t.Fatalf("%s by %s, who is not an owner", r["action"], r["actor"])
			}
		}
	}
}

// TestBaselineKnobs: the configured actor and workflow shares change the output.
func TestBaselineKnobs(t *testing.T) {
	t.Parallel()
	ciOnly := worldWith(func(c *cfg.Config) {
		c.GitHub.Baseline.Actors.People, c.GitHub.Baseline.Actors.CI = 0, 1
		c.GitHub.Baseline.WorkflowFailures, c.GitHub.Baseline.WorkflowPRs = 1, 1
	})
	c := sdk.NewCtx(7, ciOnly)
	runs := 0
	for i := range 300 {
		e := source{}.Baseline(c, t0+float64(i))
		r := e.Record.(map[string]any)
		if r["action"] != "workflows.completed_workflow_run" {
			continue // a planned organization change may take the slot
		}
		runs++
		d := r
		if r["actor"] != "github-actions[bot]" || r["user_agent"] != nil || d["conclusion"] != "failure" ||
			d["event"] != "pull_request" || !strings.HasPrefix(d["head_branch"].(string), "feature/") {
			t.Fatalf("workflow run ignores the knobs: %v", r)
		}
		if e.Label.Attribution == nil || e.Label.Attribution.Kind != "repo" || e.Label.Attribution.Value != r["repo"].(string)+"@refs/heads/main" {
			t.Fatalf("CI attribution %+v", e.Label.Attribution)
		}
		if d["completed_at"].(string) <= d["started_at"].(string) {
			t.Fatalf("run ends before it starts: %v", d)
		}
	}
	if runs < 290 {
		t.Fatalf("people share 0: want almost only workflow runs, got %d of 300", runs)
	}

	pushOK := worldWith(func(c *cfg.Config) {
		c.GitHub.Baseline.Actors.People, c.GitHub.Baseline.Actors.CI = 0, 1
		c.GitHub.Baseline.WorkflowFailures, c.GitHub.Baseline.WorkflowPRs = 0, 0
	})
	c = sdk.NewCtx(7, pushOK)
	for i := range 300 {
		r := source{}.Baseline(c, t0+float64(i)).Record.(map[string]any)
		if r["action"] != "workflows.completed_workflow_run" {
			continue
		}
		d := r
		if d["conclusion"] != "success" || d["event"] != "push" || d["head_branch"] != "main" {
			t.Fatalf("workflow run ignores the knobs: %v", d)
		}
	}

	peopleOnly := worldWith(func(c *cfg.Config) {
		c.GitHub.Baseline.Actors.People, c.GitHub.Baseline.Actors.CI = 1, 0
		c.GitHub.Baseline.Actions.PullRequestCreate, c.GitHub.Baseline.Actions.PullRequestMerge = 1, 0
		c.GitHub.Baseline.Actions.PullRequestClose, c.GitHub.Baseline.Actions.Reviews = 0, 0
	})
	c = sdk.NewCtx(7, peopleOnly)
	for i := range 300 {
		e := source{}.Baseline(c, t0+float64(i))
		r := e.Record.(map[string]any)
		if a := r["action"].(string); a == "workflows.completed_workflow_run" || strings.HasPrefix(a, "pull_request") && a != actPRCreate {
			t.Fatalf("people-only, create-only mix produced %s", a)
		}
		if r["action"] == actPRCreate && (e.Label.Attribution == nil || e.Label.Attribution.Kind != "person") {
			t.Fatalf("person attribution %+v", e.Label.Attribution)
		}
	}
}

// TestPullRequestLifecycle: a merge, close or review always names a pull request that was created and is still
// open, and a pull request is merged or closed at most once.
func TestPullRequestLifecycle(t *testing.T) {
	t.Parallel()
	open := map[string]bool{}
	created := 0
	for _, e := range gen(sdktest.Ctx(8), 5000) {
		r := e.Record.(map[string]any)
		a := r["action"].(string)
		if !strings.HasPrefix(a, "pull_request") {
			continue
		}
		url := r["pull_request_url"].(string)
		switch a {
		case actPRCreate:
			if open[url] {
				t.Fatalf("%s created twice", url)
			}
			open[url] = true
			created++
		case actPRMerge, actPRClose:
			if !open[url] {
				t.Fatalf("%s on %s, which is not open", a, url)
			}
			delete(open, url)
		case actReview:
			if !open[url] {
				t.Fatalf("review on %s, which is not open", url)
			}
		}
	}
	if created == 0 {
		t.Fatal("no pull request created")
	}
}

// TestTwoStepSequences: an invitation is followed by team.add_member for the same invitee within accept_hours,
// and a token request by its approval for the requester within approve_minutes.
func TestTwoStepSequences(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	acc, appr := w.GitHub.Events.OrgInviteMember.AcceptHours, w.GitHub.Events.TokenRequest.ApproveMinutes
	invited := map[string]float64{}
	requested := map[string]float64{}
	invites, grants := 0, 0
	for _, e := range spread(sdktest.Ctx(2), 20000, 240) {
		r := e.Record.(map[string]any)
		switch r["action"] {
		case "org.invite_member":
			u := r["user"].(string)
			if !strings.HasPrefix(u, "new-hire-") || r["user_id"] != stableID(u) {
				t.Fatalf("invite %v", r)
			}
			invited[u] = e.TS
		case "team.add_member":
			u := r["user"].(string)
			if at, ok := invited[u]; ok {
				invites++
				if gap := (e.TS - at) / 3600; gap < acc.Min || gap > acc.Max+2 { // a busy slot may wait a little
					t.Fatalf("%s added %.1f h after the invite, want %v to %v", u, gap, acc.Min, acc.Max)
				}
			}
			if !strings.HasPrefix(r["team"].(string), "example-org/") {
				t.Fatalf("team %v", r)
			}
		case "personal_access_token.request_created":
			requested[r["actor"].(string)] = e.TS
		case "personal_access_token.access_granted":
			u := r["user"].(string)
			at, ok := requested[u]
			if !ok {
				t.Fatalf("token granted to %s, who requested none", u)
			}
			grants++
			if gap := (e.TS - at) / 60; gap < appr.Min || gap > appr.Max+120 {
				t.Fatalf("token approved %.0f min after the request, want %v to %v", gap, appr.Min, appr.Max)
			}
		}
	}
	if invites == 0 || grants == 0 {
		t.Fatalf("sequences incomplete: %d accepted invites, %d grants", invites, grants)
	}
}

// TestScenarioRecords pins each scenario's record and label: who acts, on what, and what it carries.
func TestScenarioRecords(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(6)
	active := map[string]bool{}
	for _, p := range c.World.ActivePeople {
		active[login(p)] = true
	}
	for _, sc := range (source{}).Scenarios() {
		e := sdk.GenerateIncident(c, sc, t0, sc.Name+"-7")[0]
		r := e.Record.(map[string]any)
		l := e.Label
		if l.Incident == nil || *l.Incident != sc.Name+"-7" || !*l.Write || l.ActorIsPlatform || e.TS != t0 || e.Source != Kind {
			t.Fatalf("%s label %+v", sc.Name, l)
		}
		if l.EventID == nil || *l.EventID != r["_document_id"] {
			t.Fatalf("%s: event id is not the _document_id", sc.Name)
		}
		if l.Attribution == nil || l.Attribution.Kind != "person" || r["user_agent"] != browserUA {
			t.Fatalf("%s attribution %+v", sc.Name, l.Attribution)
		}
		d := r
		switch sc.Name {
		case "github_protected_branch_destroyed":
			if r["action"] != "protected_branch.destroy" || r["repo"] != "example-org/platform-api" || d["name"] != "main" || !active[r["actor"].(string)] {
				t.Fatalf("%v", r)
			}
		case "github_oauth_app_created":
			if r["action"] != "oauth_application.create" || !strings.HasPrefix(d["oauth_application"].(string), "ci-metrics-") ||
				d["oauth_application_id"] == nil || d["oauth_app_scope"] != nil || !active[r["actor"].(string)] {
				t.Fatalf("%v", r)
			}
			owner := false
			for _, p := range c.World.TeamMembers(c.World.GitHub.OwnerTeams) {
				owner = owner || login(p) == r["actor"]
			}
			if ip, err := netip.ParseAddr(r["actor_ip"].(string)); !owner || err != nil || !c.World.Net.Unfamiliar.Contains(ip) {
				t.Fatalf("only an owner registers an organization's OAuth app; the attack's session comes from networks.unfamiliar: %v", r)
			}
			if _, ok := r["repo"]; ok {
				t.Fatalf("an OAuth app belongs to no repository: %v", r)
			}
		case "github_offboarded_repo_destroyed":
			if r["action"] != "repo.destroy" || active[r["actor"].(string)] || d["visibility"] != "private" {
				t.Fatalf("%v", r)
			}
		default:
			t.Fatalf("scenario %s has no record test", sc.Name)
		}
	}
}

// TestBaselineNeverLabelled: no baseline entry, platform updates included, carries an incident or a detection.
func TestBaselineNeverLabelled(t *testing.T) {
	t.Parallel()
	for _, e := range spread(sdktest.Ctx(2), 20000, 240) {
		l := e.Label
		if l.Scenario != "baseline" || l.Incident != nil || len(l.Detections) != 0 {
			t.Fatalf("baseline entry labelled: %+v", l)
		}
		if r := e.Record.(map[string]any); (r["actor"] == "remediation-bot[bot]") != l.ActorIsPlatform {
			t.Fatalf("only the remediation app's branch protection entries are platform actions: %v %+v", r, l)
		}
	}
}
