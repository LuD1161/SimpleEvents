package stories

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/aws"
	awsschema "github.com/LuD1161/SimpleEvents/sources/aws/schema"
	"github.com/LuD1161/SimpleEvents/sources/github"
	githubschema "github.com/LuD1161/SimpleEvents/sources/github/schema"
	"github.com/LuD1161/SimpleEvents/sources/okta"
	oktaschema "github.com/LuD1161/SimpleEvents/sources/okta/schema"
	"github.com/LuD1161/SimpleEvents/sources/workspace"
	workspaceschema "github.com/LuD1161/SimpleEvents/sources/workspace/schema"
)

// Scenario files that use Okta, Workspace or GitHub actions: the AWS file plumbing binds and times them, and each
// source's registered file renderer writes its records. They are tested here, where every source is linked.

// fileEnd is the end of the window the file tests generate in (2026-11-01T00:00:00Z).
const fileEnd = 1_793_491_200.0

var fileSchemas = map[string]fs.FS{"aws": awsschema.FS, "okta": oktaschema.FS, "workspace": workspaceschema.FS, "github": githubschema.FS}

func rec(e sdk.Ev) map[string]any { return e.Record.(map[string]any) }

// unverifiedCtx is a context whose configuration sets identities.lifecycle.allow_unverified_outcomes to allow.
func unverifiedCtx(t *testing.T, allow bool) *sdk.Ctx {
	t.Helper()
	w, err := sdktest.NewWorld(func(cf *cfg.Config) {
		lc := *cf.Identities.LifecycleSettings()
		lc.AllowUnverifiedOutcomes = allow
		cf.Identities.Lifecycle = &lc
	})
	if err != nil {
		t.Fatal(err)
	}
	return sdk.NewCtx(3, w)
}

// renderFile checks, compiles and renders one incident of the scenario file at path, twice: one seed gives one
// output, and the file's counters add up. Unverified outcomes are allowed, so dead uses that rest on Assumed
// outcome rows render.
func renderFile(t *testing.T, path string) (sdk.Scenario, []sdk.Ev) {
	t.Helper()
	return renderFileIn(t, path, true)
}

func renderFileIn(t *testing.T, path string, allow bool) (sdk.Scenario, []sdk.Ev) {
	t.Helper()
	cp, err := sdk.CompileScenarioFile(path, fileSchemas)
	if err != nil {
		t.Fatal(err)
	}
	sc, st, err := aws.FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	gen := func() ([]sdk.Ev, string) {
		evs := sdk.GenerateIncident(unverifiedCtx(t, allow), sc, fileEnd-30*86400, sc.Name+"-1")
		b, _ := json.Marshal(evs)
		return evs, string(b)
	}
	evs, a := gen()
	if len(evs) == 0 {
		t.Fatalf("%s: no events (its Plan found no subject)", path)
	}
	if _, b := gen(); a != b {
		t.Errorf("%s: two generations with one seed differ", path)
	}
	if st.Incidents.Load() != 2 || st.Records.Load()+st.NoEvents.Load() != int64(2*len(evs)) {
		t.Errorf("%s: stats %d incidents, %d records, %d NoEvents for 2 x %d events", path, st.Incidents.Load(), st.Records.Load(), st.NoEvents.Load(), len(evs))
	}
	return sc, evs
}

// split separates records from NoEvent labels and checks every record is the source's and the incident's.
func split(t *testing.T, sc sdk.Scenario, evs []sdk.Ev) (recs, dead []sdk.Ev) {
	t.Helper()
	for _, e := range evs {
		if e.NoEvent {
			if e.Label.NoEvent == nil || e.Label.NoEvent.Reason != sdk.ReasonAuthRejected || e.Label.Incident == nil {
				t.Errorf("NoEvent label %+v", e.Label)
			}
			dead = append(dead, e)
			continue
		}
		if e.Label.Scenario != sc.Name || e.Label.Incident == nil || *e.Label.Incident != sc.Name+"-1" {
			t.Errorf("label %+v", e.Label)
		}
		if b, _ := json.Marshal(e.Record); strings.Contains(string(b), "{hex:") {
			t.Errorf("a name template was not filled: %s", b)
		}
		recs = append(recs, e)
	}
	return recs, dead
}

// The Okta file renders through the Okta builders: a created account, a group add, a Super Administrator grant
// with its detection, a deactivation with its timeline row, and the dead account's sign-in as a NoEvent label.
func TestFileOkta(t *testing.T) {
	sc, evs := renderFile(t, "testdata/files/okta_admin_then_leaver.scenario.yaml")
	if sc.Source != okta.Kind {
		t.Fatalf("source %q", sc.Source)
	}
	recs, dead := split(t, sc, evs)
	var types []string
	for _, e := range recs {
		if e.Source != okta.Kind {
			t.Fatalf("record of %s", e.Source)
		}
		types = append(types, rec(e)["eventType"].(string))
	}
	want := "user.lifecycle.create,user.lifecycle.activate,group.user_membership.add,user.account.privilege.grant,user.authentication.sso,user.lifecycle.deactivate"
	if strings.Join(types, ",") != want {
		t.Fatalf("event types %v", types)
	}
	target := rec(recs[0])["target"].([]any)[0].(map[string]any)["alternateId"].(string)
	if !strings.HasPrefix(target, "new-hire-") {
		t.Errorf("created account %q", target)
	}
	if d := recs[3].Label.Detections; len(d) != 1 || d[0] != "okta_admin_role_granted" {
		t.Errorf("grant detections %v", d)
	}
	if c := recs[5].Changes; len(c) != 1 || c[0].Action != "update" || c[0].Paths[0].Path != "status" {
		t.Errorf("deactivation truth %+v", c)
	}
	if len(dead) != 1 || dead[0].Source != okta.Kind || dead[0].TS <= recs[5].TS {
		t.Fatalf("dead sign-in %+v", dead)
	}
}

// The Workspace file renders admin console changes and sign-ins through the Workspace builders, and the
// suspended account's sign-in as a NoEvent label.
func TestFileWorkspace(t *testing.T) {
	sc, evs := renderFile(t, "testdata/files/workspace_suspended_login.scenario.yaml")
	if sc.Source != workspace.Kind {
		t.Fatalf("source %q", sc.Source)
	}
	recs, dead := split(t, sc, evs)
	var names []string
	for _, e := range recs {
		names = append(names, rec(e)["events"].([]any)[0].(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "CREATE_USER,CREATE_GROUP,CHANGE_APPLICATION_SETTING,login_success,SUSPEND_USER" {
		t.Fatalf("event names %v", names)
	}
	if c := recs[4].Changes; len(c) != 1 || c[0].Action != "update" || c[0].SourceAction != "SUSPEND_USER" || c[0].Subject != recs[3].Label.Attribution.Value {
		t.Errorf("suspension truth %+v, login by %v", c, recs[3].Label.Attribution)
	}
	if len(dead) != 1 || dead[0].Source != workspace.Kind || dead[0].Label.NoEvent.Actor != recs[3].Label.Attribution.Value {
		t.Fatalf("dead sign-in %+v", dead)
	}
}

// The GitHub file renders a team add with its timeline row, a branch protection change with GitHub's types and a
// topic change in the bound repository, and the removed member's refused call as a NoEvent label.
func TestFileGitHub(t *testing.T) {
	sc, evs := renderFile(t, "testdata/files/github_removed_member.scenario.yaml")
	if sc.Source != github.Kind {
		t.Fatalf("source %q", sc.Source)
	}
	recs, dead := split(t, sc, evs)
	var actions []string
	for _, e := range recs {
		actions = append(actions, rec(e)["action"].(string))
	}
	if strings.Join(actions, ",") != "team.add_member,protected_branch.update_required_approving_review_count,repo.add_topic" {
		t.Fatalf("actions %v", actions)
	}
	if c := recs[0].Changes; len(c) != 1 || c[0].Action != "update" || c[0].Paths[0].Op != "add" || !strings.HasSuffix(rec(recs[0])["team"].(string), "/backend") {
		t.Errorf("team add %+v %v", c, rec(recs[0]))
	}
	if n, ok := rec(recs[1])["required_approving_review_count"].(int); !ok || n != 0 || rec(recs[1])["name"] != "main" {
		t.Errorf("protection change %v", rec(recs[1]))
	}
	if rec(recs[2])["topic"] != "go" || rec(recs[2])["repo"] == nil || rec(recs[2])["actor"] != rec(recs[0])["user"] {
		t.Errorf("topic change %v", rec(recs[2]))
	}
	if len(dead) != 1 || dead[0].Source != github.Kind || !strings.Contains(dead[0].Label.NoEvent.Change, "404") {
		t.Fatalf("dead call %+v", dead)
	}
}

// A file whose events span sources is one incident across them, as the Go stories are: each source renders its
// own records, every record names the file as its story and carries one person's email, and that person is the
// one the records are about.
func TestFileCrossProvider(t *testing.T) {
	for _, tc := range []struct{ path, source string }{
		{"../../examples/aws/story_offboarded_still_active.scenario.yaml", okta.Kind + "+" + aws.Kind},
		{"../../examples/aws/story_okta_admin_then_aws_admin.scenario.yaml", okta.Kind + "+" + aws.Kind},
		{"../../examples/aws/change.person_connected_later.scenario.yaml", workspace.Kind + "+" + okta.Kind + "+" + github.Kind + "+" + aws.Kind},
	} {
		sc, evs := renderFile(t, tc.path)
		if sc.Source != tc.source {
			t.Errorf("%s: source %q", tc.path, sc.Source)
		}
		recs, _ := split(t, sc, evs)
		kinds := map[string]bool{}
		person := recs[0].Label.Person
		for _, e := range recs {
			kinds[e.Source] = true
			if e.Label.Story == nil || *e.Label.Story != sc.Name || e.Label.Person != person || person == "" {
				t.Errorf("%s: story link %v %q, want %q", tc.path, e.Label.Story, e.Label.Person, person)
			}
		}
		if len(kinds) != strings.Count(tc.source, "+")+1 {
			t.Errorf("%s: records from %v", tc.path, kinds)
		}
		switch sc.Name {
		case "story_offboarded_still_active":
			// the person Okta deactivates is the owner of the IAM user whose key keeps working
			target := rec(recs[0])["target"].([]any)[0].(map[string]any)["alternateId"]
			if target != person || recs[2].Label.Attribution.Value != person {
				t.Errorf("deactivated %v, key owner %v, story person %s", target, recs[2].Label.Attribution.Value, person)
			}
		case "story_okta_admin_then_aws_admin":
			target := rec(recs[0])["target"].([]any)[0].(map[string]any)["alternateId"]
			if target != person || recs[1].Label.Attribution.Value != person {
				t.Errorf("granted %v, key owner %v, story person %s", target, recs[1].Label.Attribution.Value, person)
			}
		case "change_person_connected_later":
			if recs[len(recs)-1].Label.Attribution.Value != person {
				t.Errorf("first AWS row by %v, story person %s", recs[len(recs)-1].Label.Attribution, person)
			}
		}
	}
}

// The evidence rule: Okta's and Workspace's dead-account outcome rows are Assumed, so with
// allow_unverified_outcomes off (the default) a file that relies on one plants nothing, and with it on the NoEvent
// label says the outcome is assumed. GitHub's row is Observed and renders with the switch off.
func TestFileUnverifiedOutcomes(t *testing.T) {
	for _, path := range []string{"testdata/files/okta_admin_then_leaver.scenario.yaml", "testdata/files/workspace_suspended_login.scenario.yaml"} {
		cp, err := sdk.CompileScenarioFile(path, fileSchemas)
		if err != nil {
			t.Fatal(err)
		}
		sc, _, err := aws.FileScenario(cp)
		if err != nil {
			t.Fatal(err)
		}
		if evs := sdk.GenerateIncident(unverifiedCtx(t, false), sc, fileEnd-30*86400, "u-1"); len(evs) != 0 {
			t.Errorf("%s: rendered %d events with unverified outcomes off", path, len(evs))
		}
		_, evs := renderFileIn(t, path, true)
		found := false
		for _, e := range evs {
			if e.NoEvent {
				found = true
				if !strings.Contains(e.Label.NoEvent.Change, "outcome assumed") {
					t.Errorf("%s: the label does not say the outcome is assumed: %q", path, e.Label.NoEvent.Change)
				}
			}
		}
		if !found {
			t.Errorf("%s: no NoEvent label", path)
		}
	}
	_, evs := renderFileIn(t, "testdata/files/github_removed_member.scenario.yaml", false)
	for _, e := range evs {
		if e.NoEvent && strings.Contains(e.Label.NoEvent.Change, "outcome assumed") {
			t.Errorf("an Observed GitHub outcome is labelled assumed: %q", e.Label.NoEvent.Change)
		}
	}
}

// A bot's team change carries its timeline row with no person link: the actor is an app, and a person key made from
// its name would name no one (hub ADR-0002, "People"; drift audit D31). A person's team change still links.
func TestFileGitHubBotLinksNoPerson(t *testing.T) {
	sc, evs := renderFile(t, "testdata/files/github_bot_team.scenario.yaml")
	recs, _ := split(t, sc, evs)
	if len(recs) != 1 || len(recs[0].Changes) != 1 {
		t.Fatalf("records %d, changes %+v", len(recs), recs[0].Changes)
	}
	ch := recs[0].Changes[0]
	if ch.ActorRaw != "remediation-bot[bot]" || ch.ActorEntity != "" || recs[0].Label.Attribution.Kind != "platform" {
		t.Fatalf("bot row %+v, label %+v", ch, recs[0].Label.Attribution)
	}
	_, evs = renderFile(t, "testdata/files/github_removed_member.scenario.yaml")
	for _, e := range evs {
		for _, ch := range e.Changes {
			if ch.SourceAction == "team.add_member" && !strings.HasPrefix(ch.ActorEntity, "person:") {
				t.Fatalf("person row %+v", ch)
			}
		}
	}
}
