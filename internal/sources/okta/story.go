package okta

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// OffboardedStoryHalf emits the Okta half of the offboarding story: an admin deactivates the offboarded person,
// and the AWS app assignment goes with it. The events carry the story's scenario id, the story link and the
// person's email, so a detector can correlate them with the AWS half across sources. Detections ride the
// deactivation event only, as in the okta_user_deactivated scenario the shapes come from.
func OffboardedStoryHalf(c *core.Ctx, ts float64, incident, story string, dets []string) []core.Ev {
	m := c.World.Offboarded[0]
	admin := core.Pick(c, admins(c.World))
	kw := opts{scenario: story, incident: incident, story: story, person: m.Email(), write: true,
		provider: "OKTA_AUTHENTICATION_PROVIDER"}
	return []core.Ev{
		ev(c, ts, &admin, "user.lifecycle.deactivate", "Deactivate Okta user", "core.user.config.user_deactivated",
			[]map[string]any{userTarget(m)},
			withDets(withURI(kw, "/api/v1/users/"+m.OktaID()+"/lifecycle/deactivate"), dets)),
		ev(c, ts+c.Uniform(1, 5), &admin, "application.user_membership.remove",
			"Remove user from application membership", "app.user_management.deactivate_user",
			[]map[string]any{appTarget(awsApp), userTarget(m)}, withURI(kw, "/api/v1/apps/"+awsApp[0]+"/users/"+m.OktaID())),
	}
}

// AdminGrantStoryHalf emits the Okta half of the Okta-admin escalation story: an admin grants the target person
// Super Administrator, with the story ids and the person link on the event.
func AdminGrantStoryHalf(c *core.Ctx, ts float64, target world.Person, incident, story string, dets []string) []core.Ev {
	return []core.Ev{grantAdmin(c, ts, target, core.Pick(c, admins(c.World)),
		opts{scenario: story, incident: incident, story: story, person: target.Email(), detections: dets})}
}
