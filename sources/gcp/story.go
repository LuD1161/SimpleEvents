package gcp

import "github.com/LuD1161/SimpleEvents/sdk"

// SAKeyStoryHalf emits the GCP half of a cross-source story at ts: person p, from gcloud, mints a long-lived key
// for a production service account. The record is the gcp_service_account_key_created scenario's (saKeyCreate,
// IAM's documented "creating a service account key" entry); the event carries the story's ids and p's email,
// the address that links it to the person's events in the other source.
func SAKeyStoryHalf(c *sdk.Ctx, ts float64, p sdk.Person, story, incident string, dets []string) []sdk.Ev {
	sa := sdk.Pick(c, c.World.Res("google_service_account", sdk.Query{Account: prod(c)}))
	e := saKeyCreate(c, ts, userActor(c, p, false), prod(c), sa, story, incident, dets)
	e.Label.Story = &story
	e.Label.Person = p.Email()
	return []sdk.Ev{e}
}
