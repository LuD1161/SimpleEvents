package workspace

import (
	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// The change stories' Workspace records (docs/timeline-truth.md): an admin creates, suspends or deletes a user in
// the admin console. CREATE_USER, SUSPEND_USER and DELETE_USER are USER_SETTINGS events with a USER_EMAIL
// parameter in the Reports API admin user-settings activity list. Each record carries, in Ev.Changes, the timeline
// row of the user it changes. Workspace names a user only by email, so a recycled address is the same subject
// for two different people; only the time between the delete and the create tells them apart.

// UserChange is one admin console change to the user with address email, whose timeline key is key: action
// create, disable (suspend), enable (unsuspend) or delete. story names the change story; the record carries it
// and the email as the cross-source link. flags are the row flags the story asserts.
func UserChange(c *sdk.Ctx, ts float64, email, key, action, incident, story string, flags ...string) sdk.Ev {
	name := map[string]string{"create": "CREATE_USER", "disable": "SUSPEND_USER", "enable": "UNSUSPEND_USER", "delete": "DELETE_USER"}[action]
	if name == "" {
		panic("workspace: no user change for action " + action) // a programming error the tests catch
	}
	admins := c.World.TeamMembers(c.World.Workspace.AdminTeams)
	if len(admins) == 0 {
		admins = c.World.ActivePeople
	}
	admin := sdk.PickFree(c, admins, ts, 0)
	a := person(c, admin)
	e := ev(c, ts, a, "admin", []*reports.ActivityEvents{{Type: "USER_SETTINGS", Name: name,
		Parameters: []*reports.ActivityEventsParameters{param("USER_EMAIL", email)}}},
		opts{write: true, scenario: story, incident: incident})
	e.Label.Story, e.Label.Person = &story, email
	e.Changes = []sdk.Change{{Subject: email, Entity: key, Action: action, SourceAction: name,
		Paths: []sdk.ChangePath{{Path: "status", Known: true}}, ActorRaw: admin.Email(), ActorEntity: sdk.PersonKey(admin.Email()), Flags: flags}}
	return e
}

// changeScenarios are the Workspace-only change stories.
func changeScenarios() []sdk.Scenario {
	return []sdk.Scenario{{Name: "change.recycled_unseen_offboarding", Source: Kind, Class: sdk.ClassAttributionCase, OptIn: true,
		Gen:     recycledUnseen,
		Summary: "Change timeline: a person is suspended and unsuspended (still one person); later the same address is created again with no deletion in the log (it fell outside retention). The create starts a new person, flagged recycled_identity."}}
}

// recycledUnseen is change.recycled_unseen_offboarding. The subject is an offboarded person's address, so the
// earlier holder really did leave; only their suspension and return are in the window. The new account's person
// key is per incident.
func recycledUnseen(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	const name = "change.recycled_unseen_offboarding"
	p := sdk.Pick(c, c.World.Offboarded)
	email := p.Email()
	old, hire := sdk.PersonKey(email), sdk.PersonKey(email+"#unseen-"+inc)
	r := c.World.ChangeStories.StepSeconds
	out := []sdk.Ev{UserChange(c, ts, email, old, "disable", inc, name)}
	ts += c.Uniform(r.Min, r.Max)
	out = append(out, UserChange(c, ts, email, old, "enable", inc, name))
	d := c.World.ChangeStories.RecycledEmail.RehireAfterDays
	ts += 86400 * c.Uniform(d.Min, d.Max)
	return append(out, UserChange(c, ts, email, hire, "create", inc, name, sdk.FlagRecycledIdentity))
}
