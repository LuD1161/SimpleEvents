package okta

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// One group rule run: one event per person (never one event with many targets), all naming the same rule, the
// actor Okta itself, as many people as change_stories.group_rule.max_members allows.
func TestGroupRule(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(12)
	evs := scGroupRule(c, t0, "change.okta_group_rule-1")
	want := min(c.World.ChangeStories.GroupRule.MaxMembers, len(c.World.ActivePeople))
	if len(evs) != want {
		t.Fatalf("%d events, want %d", len(evs), want)
	}
	rule := at(rec(evs[0]), "debugContext.debugData.triggeredByGroupRuleId")
	subjects := map[string]bool{}
	for i, e := range evs {
		r := rec(e)
		if r["eventType"] != "group.user_membership.add" || at(r, "actor.type") != "SystemPrincipal" || len(r["target"].([]any)) != 2 {
			t.Fatalf("event %d: %v", i, r)
		}
		if at(r, "debugContext.debugData.triggeredByGroupRuleId") != rule || rule == nil {
			t.Fatalf("event %d names rule %v, want %v", i, at(r, "debugContext.debugData.triggeredByGroupRuleId"), rule)
		}
		ch := e.Changes[0]
		if subjects[ch.Subject] || ch.Action != "update" || ch.ActorEntity != "" || e.Label.Attribution.Kind != "okta_system" {
			t.Fatalf("event %d: %+v", i, ch)
		}
		// two rows, one per noun, each naming the other (hub ADR-0002: groups on the user, members on the group)
		g := at(r, "target").([]any)[1].(map[string]any)["id"]
		if len(e.Changes) != 2 || ch.Paths[0].Path != "groups" || ch.Paths[0].Op != "add" || len(ch.Related) != 1 || ch.Related[0] != g ||
			e.Changes[1].Subject != g || e.Changes[1].Entity != "okta:"+g.(string) || e.Changes[1].Action != "update" ||
			e.Changes[1].Paths[0].Path != "members" || e.Changes[1].Paths[0].Op != "add" || e.Changes[1].Related[0] != ch.Subject {
			t.Fatalf("event %d: membership rows %+v", i, e.Changes)
		}
		subjects[ch.Subject] = true
		if i > 0 && e.TS <= evs[i-1].TS {
			t.Fatal("events out of order")
		}
	}
	w, err := sdktest.NewWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	w.ChangeStories.GroupRule.MaxMembers = 2
	if n := len(scGroupRule(sdk.NewCtx(1, w), t0, "x")); n != 2 {
		t.Fatalf("max_members 2 gave %d people", n)
	}
}

// A rehire gets a new id and a new person under the same address; the chain of rehires stays inside maxRehires.
func TestRehireAccount(t *testing.T) {
	t.Parallel()
	p := sdktest.World().Offboarded[0]
	a, b, c := AccountOf(p), RehireAccount(p, 0), RehireAccount(p, maxRehires)
	if a.ID == b.ID || a.Key == b.Key || b.ID != c.ID || !rehired(p, b.ID) || rehired(p, a.ID) {
		t.Fatalf("%+v %+v %+v", a, b, c)
	}
	if a.target().AlternateID != b.target().AlternateID || b.target().ID != b.ID {
		t.Fatal("the rehire must keep the address and take the new id")
	}
}
