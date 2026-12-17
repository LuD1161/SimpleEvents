package stories

import (
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sources/aws"
	"github.com/LuD1161/SimpleEvents/sources/github"
	"github.com/LuD1161/SimpleEvents/sources/okta"
	"github.com/LuD1161/SimpleEvents/sources/workspace"
)

// The cross-source change stories (docs/timeline-truth.md): opt-in scenarios that plant the ground truth of a
// person's change timeline across sources. Each event carries its timeline rows in Ev.Changes.

const (
	recycledEmailName  = "change.recycled_email"
	connectedLaterName = "change.person_connected_later"
	recycledRoundsKey  = "change.recycled_email.rounds"
	connectedUsedKey   = "change.person_connected_later.used"
)

func changeStories() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: recycledEmailName, Source: "okta.system_log+google.workspace", Class: sdk.ClassAttributionCase, OptIn: true, GenAt: recycledEmail,
			Summary: "Change timeline: a leaver is suspended and deleted in Workspace and deactivated and deleted in Okta; days later a new hire gets the same address (a new Okta id). Two people, never merged."},
		{Name: connectedLaterName, Source: "google.workspace+okta.system_log+github.audit+aws.cloudtrail", Class: sdk.ClassAttributionCase, OptIn: true, GenAt: connectedLater,
			Summary: "Change timeline: one person is created in Workspace and Okta, added to an Okta group and a GitHub team; days later their first AWS row appears, through an IAM Identity Center session. One person across four sources."},
	}
}

// stepper draws the gap between two steps of a story (change_stories.step_seconds).
func stepper(c *sdk.Ctx) func() float64 {
	return func() float64 {
		r := c.World.ChangeStories.StepSeconds
		return c.Uniform(r.Min, r.Max)
	}
}

func byTime(evs []sdk.Ev) []sdk.Ev {
	slices.SortStableFunc(evs, func(a, b sdk.Ev) int {
		switch {
		case a.TS < b.TS:
			return -1
		case a.TS > b.TS:
			return 1
		}
		return 0
	})
	return evs
}

// recycledEmail: the address of an offboarded person passes to a new hire. Each instance in a run takes the
// offboarded person whose address was handed on the fewest times, so the chain stays consistent: the previous new
// hire is the next leaver.
func recycledEmail(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	rounds, _ := c.Sessions[recycledRoundsKey].(map[string]int)
	if rounds == nil {
		rounds = map[string]int{}
		c.Sessions[recycledRoundsKey] = rounds
	}
	pool := c.World.Offboarded
	p := pool[0]
	for _, q := range pool[1:] {
		if rounds[q.Handle] < rounds[p.Handle] {
			p = q
		}
	}
	r := rounds[p.Handle]
	rounds[p.Handle] = r + 1
	leaver, joiner := okta.AccountOf(p), okta.RehireAccount(p, r)
	if r > 0 {
		leaver = okta.RehireAccount(p, r-1)
	}
	step := stepper(c)
	email := p.Email()
	out := []sdk.Ev{workspace.UserChange(c, ts, email, leaver.Key, "SUSPEND_USER", inc, recycledEmailName)}
	ts += step()
	out = append(out, okta.LeaveHalf(c, ts, leaver, inc, recycledEmailName, step)...)
	ts = out[len(out)-1].TS + step()
	out = append(out, workspace.UserChange(c, ts, email, leaver.Key, "DELETE_USER", inc, recycledEmailName))
	rh := c.World.ChangeStories.RecycledEmail.RehireAfterDays
	ts += 86400 * c.Uniform(rh.Min, rh.Max)
	out = append(out, workspace.UserChange(c, ts, email, joiner.Key, "CREATE_USER", inc, recycledEmailName))
	ts += step()
	return byTime(append(out, okta.JoinHalf(c, ts, joiner, "engineering-all", inc, recycledEmailName, step)...))
}

// connectedLater: a person's Workspace, Okta and GitHub rows, then, days later, their first AWS row. The person
// is an active one not used by an earlier instance in the run while any is left.
func connectedLater(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	used, _ := c.Sessions[connectedUsedKey].([]string)
	var fresh []sdk.Person
	for _, p := range c.World.ActivePeople {
		if !slices.Contains(used, p.Handle) {
			fresh = append(fresh, p)
		}
	}
	if len(fresh) == 0 {
		fresh, used = c.World.ActivePeople, nil
	}
	p := sdk.Pick(c, fresh)
	c.Sessions[connectedUsedKey] = append(used, p.Handle)
	step := stepper(c)
	key := sdk.PersonKey(p.Email())
	out := []sdk.Ev{workspace.UserChange(c, ts, p.Email(), key, "CREATE_USER", inc, connectedLaterName)}
	ts += step()
	out = append(out, okta.JoinHalf(c, ts, okta.AccountOf(p), "aws-developers", inc, connectedLaterName, step)...)
	ts = out[len(out)-1].TS + step()
	out = append(out, github.TeamAddHalf(c, ts, p, inc, connectedLaterName))
	r := c.World.ChangeStories.ConnectedLater.AWSAfterDays
	ts += 86400 * c.Uniform(r.Min, r.Max)
	return byTime(append(out, aws.ConnectedLaterHalf(c, ts, p, inc, connectedLaterName)))
}
