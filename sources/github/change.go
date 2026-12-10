package github

import "github.com/LuD1161/SimpleEvents/sdk"

// TeamAddHalf is the GitHub half of the change stories (docs/timeline-truth.md): an organization owner adds
// person p to a team (team.add_member, the action the planned membership changes use). The record carries, in
// Ev.Changes, the timeline row of p's GitHub login, keyed as p's person.
func TeamAddHalf(c *sdk.Ctx, ts float64, p sdk.Person, incident, story string) sdk.Ev {
	admin := orgAdmin(c, ts)
	team := c.World.GithubOrg + "/" + sdk.Pick(c, teams)
	e := ev(c, ts, admin, "team.add_member", opts{userLogin: login(p), data: map[string]any{"team": team},
		scenario: story, incident: incident})
	e.Label.Story, e.Label.Person = &story, p.Email()
	adminEmail := admin.attr.Value
	e.Changes = []sdk.Change{{Subject: login(p), Entity: sdk.PersonKey(p.Email()), Action: "add_member", SourceAction: "team.add_member",
		Paths: []sdk.ChangePath{{Path: "teams/" + team, Known: true, Op: "add"}}, ActorRaw: admin.login, ActorEntity: sdk.PersonKey(adminEmail)}}
	return e
}
