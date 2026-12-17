package okta

import (
	"slices"
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// The change stories' Okta records (docs/timeline-truth.md): user lifecycle and group membership changes, each
// carrying in Ev.Changes the timeline row a perfect change timeline writes for the user it changes.
//
// Event types are from Okta's event types reference: user.lifecycle.create, user.lifecycle.activate,
// user.lifecycle.deactivate, user.lifecycle.delete.initiated and group.user_membership.add. A group rule adds
// people with one group.user_membership.add entry per person, each naming the rule in
// debugContext.debugData.triggeredByGroupRuleId (Okta Support, "How to search System Log for actions created by
// group rules"); the entries of one rule run are separate events, not one event with many targets. The
// UserGroup target's alternateId and the 0pr prefix of rule ids are plausible, not checked against a capture.

// maxRehires bounds how many times change.recycled_email can hand one address on in a run (RehireOktaID).
const maxRehires = 16

// groups are the Okta groups the change stories use: name and the department rule behind it.
var groups = []string{"engineering-all", "aws-developers", "github-members"}

func groupTarget(name string) logTarget {
	return logTarget{ID: sdk.OktaID("00g", "group:"+name), Type: "UserGroup", AlternateID: name, DisplayName: name}
}

// Account is one Okta user account in a change story: the person, the account's id (a recycled address gets a
// new one) and the person's timeline key.
type Account struct {
	Person sdk.Person
	ID     string
	Key    string
}

// AccountOf is p's own account.
func AccountOf(p sdk.Person) Account {
	return Account{Person: p, ID: p.OktaID(), Key: sdk.PersonKey(p.Email())}
}

// RehireAccount is the n-th new hire's account under offboarded person p's address: a new id and a new person.
func RehireAccount(p sdk.Person, n int) Account {
	n %= maxRehires
	return Account{Person: p, ID: p.RehireOktaID(n), Key: sdk.PersonKey(p.Email() + "#rehire-" + strconv.Itoa(n))}
}

func (a Account) target() logTarget {
	t := userTarget(a.Person)
	t.ID = a.ID
	return t
}

// change is the timeline truth of one Okta event on account a. action is create, update or delete (hub ADR-0002,
// "Noun and verb"): activating, deactivating, a role or a membership change the user, so they are update, and the
// path says what changed.
func (a Account) change(action, sourceAction, actorRaw string, paths ...sdk.ChangePath) []sdk.Change {
	return []sdk.Change{{Subject: a.ID, Entity: a.Key, Action: action, SourceAction: sourceAction, Paths: paths, ActorRaw: actorRaw,
		ActorEntity: ""}}
}

// joinGroup is the timeline truth of account a joining group g (group.user_membership.add): two rows, one on
// each noun, each naming the other in related (hub ADR-0002, "Noun and verb", rule 5 and its examples table:
// update, paths groups and members). The group is keyed by its Okta id, which Okta never reuses.
func (a Account) joinGroup(g logTarget, actorRaw string) []sdk.Change {
	user := a.change("update", "group.user_membership.add", actorRaw, sdk.ChangePath{Path: "groups", Known: true, Op: "add"})
	user[0].Related = []string{g.ID}
	return append(user, sdk.Change{Subject: g.ID, Entity: "okta:" + g.ID, Action: "update", SourceAction: "group.user_membership.add",
		Paths: []sdk.ChangePath{{Path: "members", Known: true, Op: "add"}}, ActorRaw: actorRaw, Related: []string{a.ID}})
}

// adminChange is one admin action on account a, with its truth. The admin acting is a configured person; the
// timeline links them by their Okta user id (a high-confidence link: Okta is the identity provider).
func adminChange(c *sdk.Ctx, ts float64, admin sdk.Person, a Account, eventType, message, legacy, uri string,
	targets []logTarget, kw opts, action string, paths ...sdk.ChangePath) sdk.Ev {
	kw.write, kw.deviceless, kw.uri = true, true, uri
	e := ev(c, ts, &admin, eventType, message, legacy, targets, kw)
	e.Changes = a.change(action, eventType, admin.OktaID(), paths...)
	e.Changes[0].ActorEntity = sdk.PersonKey(admin.Email())
	return e
}

func storyOpts(scenario, incident, story string, a Account) opts {
	o := opts{scenario: scenario, incident: incident, provider: "OKTA_AUTHENTICATION_PROVIDER"}
	if story != "" {
		o.story, o.person = story, a.Person.Email()
	}
	return o
}

// JoinHalf creates and activates account a, then adds it to group: three events, step seconds apart.
func JoinHalf(c *sdk.Ctx, ts float64, a Account, group, incident, story string, step func() float64) []sdk.Ev {
	admin := sdk.Pick(c, admins(c.World))
	kw := storyOpts(story, incident, story, a)
	status := sdk.ChangePath{Path: "status", Known: true}
	out := []sdk.Ev{
		adminChange(c, ts, admin, a, "user.lifecycle.create", "Create Okta user", "core.user.config.user_creation.success",
			"/api/v1/users", []logTarget{a.target()}, kw, "create", status),
	}
	ts += step()
	out = append(out, adminChange(c, ts, admin, a, "user.lifecycle.activate", "Activate Okta user", "core.user.config.user_activated",
		"/api/v1/users/"+a.ID+"/lifecycle/activate", []logTarget{a.target()}, kw, "update", status))
	ts += step()
	g := groupTarget(group)
	e := adminChange(c, ts, admin, a, "group.user_membership.add", "Add user to group membership",
		"core.user_group_member.user_add", "/api/v1/groups/"+g.ID+"/users/"+a.ID, []logTarget{a.target(), g}, kw, "update")
	e.Changes = a.joinGroup(g, admin.OktaID())
	for i := range e.Changes {
		e.Changes[i].ActorEntity = sdk.PersonKey(admin.Email())
	}
	return append(out, e)
}

// LeaveHalf deactivates account a and deletes it: two events, step seconds apart.
func LeaveHalf(c *sdk.Ctx, ts float64, a Account, incident, story string, step func() float64) []sdk.Ev {
	admin := deactivatingAdmin(c)
	kw := storyOpts(story, incident, story, a)
	status := sdk.ChangePath{Path: "status", Known: true}
	e := deactivate(c, ts, &admin, a.target(), kw)
	e.Changes = a.change("update", "user.lifecycle.deactivate", admin.OktaID(), status)
	e.Changes[0].ActorEntity = sdk.PersonKey(admin.Email())
	ts += step()
	return []sdk.Ev{e, adminChange(c, ts, admin, a, "user.lifecycle.delete.initiated", "Delete Okta user", "core.user.config.user_deleted",
		"/api/v1/users/"+a.ID, []logTarget{a.target()}, kw, "delete", status)}
}

// scGroupRule is change.okta_group_rule: a group rule run adds up to change_stories.group_rule.max_members active
// people to one group, milliseconds apart. One rule, many people: each person gets their own timeline row, all
// pointing at the same rule.
func scGroupRule(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	const name = "change.okta_group_rule"
	gr := c.World.ChangeStories.GroupRule
	group := sdk.Pick(c, groups)
	g := groupTarget(group)
	rule := sdk.OktaID("0pr", "rule:"+group)
	people := slices.Clone(c.World.ActivePeople)
	c.RNG.Shuffle(len(people), func(i, j int) { people[i], people[j] = people[j], people[i] })
	people = people[:min(gr.MaxMembers, len(people))]
	out := make([]sdk.Ev, 0, len(people))
	for _, p := range people {
		a := AccountOf(p)
		e := ev(c, ts, nil, "group.user_membership.add", "Add user to group membership", "core.user_group_member.user_add",
			[]logTarget{a.target(), g}, opts{scenario: name, incident: inc, write: true,
				uri: "/api/v1/groups/" + g.ID + "/users/" + a.ID, extraDebug: map[string]any{"triggeredByGroupRuleId": rule}})
		e.Changes = a.joinGroup(g, "system@okta.com")
		out = append(out, e)
		ts += c.Uniform(gr.SpacingMs.Min, gr.SpacingMs.Max) / 1000
	}
	return out
}

func changeScenarios() []sdk.Scenario {
	return []sdk.Scenario{{Name: "change.okta_group_rule", Source: Kind, Class: sdk.ClassAttributionCase, OptIn: true, GenAt: scGroupRule,
		Summary: "Change timeline: one Okta group rule run adds many people to a group, one group.user_membership.add per person naming the rule. Every person gets their own row; none may be lost to deduplication by rule or transaction."}}
}
