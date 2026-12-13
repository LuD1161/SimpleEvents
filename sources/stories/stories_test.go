package stories

import (
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	_ "github.com/LuD1161/SimpleEvents/sources/aws"
	_ "github.com/LuD1161/SimpleEvents/sources/okta"
)

const (
	offboardedStoryName = "story_offboarded_still_active"
	escalationStoryName = "story_okta_admin_then_aws_admin"
)

// The subjects must exist: the offboarding story needs an offboarded person with an IAM user, the escalation
// story an active person with one. A world without them is a broken build, not a runtime surprise.
func TestSubjectsExist(t *testing.T) {
	subjects := offboardedSubjects(sdktest.World())
	if len(subjects) == 0 {
		t.Fatal("no offboarded person owns an IAM user")
	}
	for _, p := range subjects {
		if u, ok := sdktest.World().IamUserOwnedBy(p.Email()); !ok || !p.Offboarded || u.Owner != p.Email() {
			t.Fatalf("offboarded subject %s owns %s", p.Email(), u.Name)
		}
	}
	p, u := adminSubject(sdktest.World())
	if p.Offboarded || u.Owner != p.Email() {
		t.Fatalf("admin subject %s owns %s", p.Email(), u.Name)
	}
}

// The stories are registered, span two sources and are selectable when both sources are.
func TestStoriesRegistered(t *testing.T) {
	for _, name := range []string{offboardedStoryName, escalationStoryName} {
		sc, ok := sdk.ScenarioByName(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		if !sc.Story() {
			t.Fatalf("%s does not span sources: %s", name, sc.Source)
		}
		for _, k := range strings.Split(sc.Source, "+") {
			if _, ok := sdk.SourceByKind(k); !ok {
				t.Fatalf("%s names unregistered kind %s", name, k)
			}
		}
		sel := sdktest.Selectable(map[string]bool{"aws": true, "okta": true})
		if !contains(sel, name) {
			t.Fatalf("%s is not selectable with aws+okta", name)
		}
		if contains(sdktest.Selectable(map[string]bool{"aws": true}), name) {
			t.Fatalf("%s is selectable without okta", name)
		}
	}
}

func contains(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// gen runs a story once and returns its events.
func gen(t *testing.T, name string) []sdk.Ev {
	t.Helper()
	sc, ok := sdk.ScenarioByName(name)
	if !ok {
		t.Fatalf("%s is not registered", name)
	}
	return sdk.GenerateIncident(sdktest.Ctx(11), sc, 1793491200, name+"-1")
}

// The offboarding story: two Okta events then two AWS events, all labelled with the story and the same person,
// in time order, with the detections where the single-source scenarios put them.
func TestOffboardedStoryShape(t *testing.T) {
	evs := gen(t, offboardedStoryName)
	if len(evs) != 4 {
		t.Fatalf("%d events, want 4", len(evs))
	}
	wantSource := []string{"okta.system_log", "okta.system_log", "aws.cloudtrail", "aws.cloudtrail"}
	wantName := []string{"user.lifecycle.deactivate", "application.user_membership.remove", "ListBuckets", "PutBucketAcl"}
	for i, e := range evs {
		if e.Source != wantSource[i] {
			t.Fatalf("event %d is %s, want %s", i, e.Source, wantSource[i])
		}
		rec := e.Record.(map[string]any)
		if rec["eventType"] == "user.lifecycle.deactivate" || rec["eventName"] == wantName[i] {
			if rec["eventName"] != nil && rec["eventName"] != wantName[i] {
				t.Fatalf("event %d is %v, want %s", i, rec["eventName"], wantName[i])
			}
		}
		l := e.Label
		if l.Story == nil || *l.Story != offboardedStoryName {
			t.Fatalf("event %d carries story %v", i, l.Story)
		}
		if l.Scenario != offboardedStoryName || l.Incident == nil || !strings.HasPrefix(*l.Incident, offboardedStoryName+"-") {
			t.Fatalf("event %d has scenario %s incident %v", i, l.Scenario, l.Incident)
		}
		if l.Person == "" {
			t.Fatalf("event %d has no person link", i)
		}
		if i > 0 && evs[i-1].TS > e.TS {
			t.Fatalf("event %d is out of order", i)
		}
	}
	offboarded := evs[0].Label.Person
	if !strings.HasSuffix(offboarded, "@example.com") {
		t.Fatalf("person link %q is not a synthetic address", offboarded)
	}
	for _, e := range evs {
		if e.Label.Person != offboarded {
			t.Fatalf("event %v links %q, want %q", e.Label.EventID, e.Label.Person, offboarded)
		}
	}
	if d := evs[0].Label.Detections; len(d) != 1 || d[0] != "okta_user_deactivated" {
		t.Fatalf("deactivation detections %v", d)
	}
	if d := evs[1].Label.Detections; len(d) != 0 {
		t.Fatalf("membership removal detections %v", d)
	}
	if d := evs[3].Label.Detections; len(d) != 1 || d[0] != "offboarded_still_active" {
		t.Fatalf("ACL write detections %v", d)
	}
	if !*evs[3].Label.Write || *evs[2].Label.Write {
		t.Fatalf("write flags: read %v write %v", *evs[2].Label.Write, *evs[3].Label.Write)
	}
}

// The escalation story: one Okta grant, the three AWS IAM calls, then the minted key's first use, all
// story-labelled with the same person.
// (The scenario's declared technique is stamped by the engine's incident placement; see the engine test.)
func TestEscalationStoryShape(t *testing.T) {
	evs := gen(t, escalationStoryName)
	if len(evs) != 5 {
		t.Fatalf("%d events, want 5", len(evs))
	}
	wantName := []string{"user.account.privilege.grant", "CreateUser", "AttachUserPolicy", "CreateAccessKey", "ListRoles"}
	person := evs[0].Label.Person
	for i, e := range evs {
		rec := e.Record.(map[string]any)
		got := rec["eventName"]
		if got == nil {
			got = rec["eventType"]
		}
		if got != wantName[i] {
			t.Fatalf("event %d is %v, want %s", i, got, wantName[i])
		}
		if e.Label.Story == nil || *e.Label.Story != escalationStoryName || e.Label.Person != person {
			t.Fatalf("event %d carries story %v person %q", i, e.Label.Story, e.Label.Person)
		}
		if i > 0 && evs[i-1].TS > e.TS {
			t.Fatalf("event %d is out of order", i)
		}
	}
	if d := evs[2].Label.Detections; len(d) != 1 || d[0] != "iam_privilege_escalation" {
		t.Fatalf("AttachUserPolicy detections %v", d)
	}
	for _, i := range []int{1, 3, 4} {
		if len(evs[i].Label.Detections) != 0 {
			t.Fatalf("event %d detections %v", i, evs[i].Label.Detections)
		}
	}
}

// Through the engine: a plan that selects both stories emits both sources' halves, every story event keeps its
// label through retime, and each story still correlates by person.
func TestStoriesThroughEngine(t *testing.T) {
	plan := sdktest.Plan{
		Count: 500, Start: 1793491200, End: 1793491200 + 86400,
		Mix:         []sdktest.Weighted{{Name: "aws", Weight: 1}, {Name: "okta", Weight: 1}},
		Scenarios:   []string{offboardedStoryName, escalationStoryName},
		PerScenario: 1,
	}
	it, err := sdktest.Generate(sdktest.Ctx(3), plan)
	if err != nil {
		t.Fatal(err)
	}
	story := map[string]map[string]bool{}
	tech := 0
	for _, e := range it {
		if e.Label.Story == nil {
			continue
		}
		name := *e.Label.Story
		if story[name] == nil {
			story[name] = map[string]bool{}
		}
		story[name][e.Label.Person] = true
		if e.Label.Technique != nil && e.Label.Technique.Attack != "" {
			tech++
		}
	}
	// The engine stamps the declared technique on every event of a story that declares one: T1078.004 on the
	// offboarding story's four events, T1136.003 on the escalation story's five.
	if tech != 9 {
		t.Fatalf("%d events carry a technique, want 9", tech)
	}
	if len(story[offboardedStoryName]) != 1 || len(story[escalationStoryName]) != 1 {
		t.Fatalf("story people: %v", story)
	}
	for email := range story[offboardedStoryName] {
		if !slices.ContainsFunc(offboardedSubjects(sdktest.World()), func(p sdk.Person) bool { return p.Email() == email }) {
			t.Fatalf("offboarding story person %s owns no IAM user or is not offboarded", email)
		}
	}
	if !story[escalationStoryName]["priya.sharma@example.com"] {
		t.Fatalf("story people: %v", story)
	}
}
