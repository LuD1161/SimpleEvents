package okta

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

// OffboardedStoryHalf emits the Okta half of the offboarding story: an admin deactivates the offboarded person m
// (the caller picks m, with NextDeactivated, so the AWS half can use m's key), and the AWS app assignment goes with it. The events carry the story's scenario id, the story link and the
// person's email, so a detector can correlate them with the AWS half across sources. Detections ride the
// deactivation event only, as in the okta_user_deactivated scenario the shapes come from.
//
// scale multiplies the gap between the two events, so the half fits a squeezed story (OffboardedStorySpan bounds it
// at full scale).
func OffboardedStoryHalf(c *sdk.Ctx, ts, scale float64, m sdk.Person, incident, story string, dets []string) []sdk.Ev {
	admin := deactivatingAdmin(c)
	kw := opts{scenario: story, incident: incident, story: story, person: m.Email(), write: true,
		provider: "OKTA_AUTHENTICATION_PROVIDER"}
	return []sdk.Ev{
		deactivate(c, ts, &admin, userTarget(m), withDets(kw, dets)),
		ev(c, ts+c.Uniform(1, 5)*scale, &admin, "application.user_membership.remove",
			"Remove user from application membership", "app.user_management.deactivate_user",
			[]map[string]any{appTarget(awsApp), userTarget(m)}, withURI(kw, "/api/v1/apps/"+awsApp[0]+"/users/"+m.OktaID())),
	}
}

// OffboardedStorySpan bounds OffboardedStoryHalf at full scale: the app removal up to 5 s after the deactivation.
const OffboardedStorySpan = 5

// AdminGrantStoryHalf emits the Okta half of the Okta-admin escalation story: an admin grants the target person
// Super Administrator, with the story ids and the person link on the event.
func AdminGrantStoryHalf(c *sdk.Ctx, ts float64, target sdk.Person, incident, story string, dets []string) []sdk.Ev {
	return []sdk.Ev{grantAdmin(c, ts, target, sdk.Pick(c, admins(c.World)),
		opts{scenario: story, incident: incident, story: story, person: target.Email(), detections: dets})}
}
