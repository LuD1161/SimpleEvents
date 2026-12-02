package aws

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

// OffboardedKeyStoryHalf emits the AWS half of the offboarding story: the IAM user key owned by the offboarded
// person still lists buckets and then makes a bucket public. The record shapes are the offboarded_user_active
// scenario's; the events carry the story ids and the person's email instead of that scenario's own.
func OffboardedKeyStoryHalf(c *sdk.Ctx, ts float64, u sdk.IamUser, incident, story, person string, dets []string) []sdk.Ev {
	actor := IAMUser(c, u, prod(c))
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)}))
	return []sdk.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "ListBuckets", Region: "us-east-1", Account: prod(c),
			ReadOnly: true, Params: readParams(c, "s3.amazonaws.com", "ListBuckets", prod(c), "us-east-1"), Scenario: story, Incident: incident, Story: story, Person: person}),
		Event(c, ts+gap(c, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: prod(c),
			Res: &b, Params: publicReadACL(prod(c), b.Name),
			Scenario: story, Incident: incident, Story: story, Person: person, Detections: dets}),
	}
}

// AdminEscalationStoryHalf emits the AWS half of the Okta-admin escalation story: the person's long-lived IAM
// user key creates a user, attaches AdministratorAccess to it and mints its key. The record shapes are the
// iam_privilege_escalation scenario's; the events carry the story ids and the person's email.
func AdminEscalationStoryHalf(c *sdk.Ctx, ts float64, u sdk.IamUser, incident, story, person string, dets []string) []sdk.Ev {
	actor := IAMUser(c, u, prod(c))
	user := "temp-" + c.Hex(6)
	call := func(name string, params, resp map[string]any, det ...string) Call {
		return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: prod(c), Params: params, Response: resp,
			Scenario: story, Incident: incident, Story: story, Person: person, Detections: det}
	}
	return []sdk.Ev{
		Event(c, ts, actor, call("CreateUser", map[string]any{"userName": user}, createUserResponse(c, ts, prod(c), user, nil))),
		Event(c, ts+gap(c, 1, 10), actor, call("AttachUserPolicy",
			map[string]any{"userName": user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, nil, dets...)),
		func() sdk.Ev {
			t := ts + gap(c, 10, 30)
			return Event(c, t, actor, call("CreateAccessKey", map[string]any{"userName": user}, createAccessKeyResponse(c, t, user)))
		}(),
	}
}
