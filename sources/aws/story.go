package aws

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

// OffboardedKeySpan bounds OffboardedKeyStoryHalf at full scale: PutBucketAcl up to 120 s after ListBuckets.
const OffboardedKeySpan = 120

// OffboardedKeyStoryHalf emits the AWS half of the offboarding story from sl.At, at sl's scale: the IAM user key
// owned by the offboarded person (k, bound by the story's Plan) still lists buckets and then makes a bucket
// public. The record shapes are the offboarded_user_active scenario's; the events carry the story ids and the
// person's email instead of that scenario's own.
func OffboardedKeyStoryHalf(c *sdk.Ctx, sl sdk.Slot, k BoundKey, story, person string, dets []string) []sdk.Ev {
	ts, incident := sl.At, sl.Incident
	actor := keyedUser(c, k)
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	return []sdk.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "ListBuckets", Region: "us-east-1", Account: prod(c),
			ReadOnly: true, Params: readParams(c, "s3.amazonaws.com", "ListBuckets", prod(c), "us-east-1"), Scenario: story, Incident: incident, Story: story, Person: person}),
		Event(c, ts+sgap(c, sl, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: prod(c),
			Res: &b, Params: publicReadACL(prod(c), b.Name),
			Scenario: story, Incident: incident, Story: story, Person: person, Detections: dets}),
	}
}

// AdminEscalationSpan bounds AdminEscalationStoryHalf at full scale.
const AdminEscalationSpan = escalationSpan

// AdminEscalationStoryHalf emits the AWS half of the Okta-admin escalation story from sl.At, at sl's scale: the
// person's long-lived IAM user key (k) creates a user, attaches AdministratorAccess to it and mints its key, which
// is then used. The record shapes are the iam_privilege_escalation scenario's; the events carry the story ids and
// the person's email.
func AdminEscalationStoryHalf(c *sdk.Ctx, sl sdk.Slot, k BoundKey, story, person string, dets []string) []sdk.Ev {
	return escalation(c, sl, keyedUser(c, k), scn{story, sl.Incident}, story, person, dets)
}
