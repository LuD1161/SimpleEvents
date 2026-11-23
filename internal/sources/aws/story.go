package aws

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// OffboardedKeyStoryHalf emits the AWS half of the offboarding story: the IAM user key owned by the offboarded
// person still lists buckets and then makes a bucket public. The record shapes are the offboarded_user_active
// scenario's; the events carry the story ids and the person's email instead of that scenario's own.
func OffboardedKeyStoryHalf(c *core.Ctx, ts float64, u world.IamUser, incident, story, person string, dets []string) []core.Ev {
	actor := IAMUser(c, u, prod(c))
	b := core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{Account: prod(c), Managed: world.Managed(true)}))
	return []core.Ev{
		Event(c, ts, actor, Call{Source: "s3.amazonaws.com", Name: "ListBuckets", Region: "us-east-1", Account: prod(c),
			ReadOnly: true, Scenario: story, Incident: incident, Story: story, Person: person}),
		Event(c, ts+gap(c, 5, 120), actor, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: prod(c),
			Res: &b, Params: map[string]any{"bucketName": b.Name, "acl": ""},
			Scenario: story, Incident: incident, Story: story, Person: person, Detections: dets}),
	}
}

// AdminEscalationStoryHalf emits the AWS half of the Okta-admin escalation story: the person's long-lived IAM
// user key creates a user, attaches AdministratorAccess to it and mints its key. The record shapes are the
// iam_privilege_escalation scenario's; the events carry the story ids and the person's email.
func AdminEscalationStoryHalf(c *core.Ctx, ts float64, u world.IamUser, incident, story, person string, dets []string) []core.Ev {
	actor := IAMUser(c, u, prod(c))
	user := "temp-" + c.Hex(6)
	call := func(name string, params, resp map[string]any, det ...string) Call {
		return Call{Source: "iam.amazonaws.com", Name: name, Region: "us-east-1", Account: prod(c), Params: params, Response: resp,
			Scenario: story, Incident: incident, Story: story, Person: person, Detections: det}
	}
	return []core.Ev{
		Event(c, ts, actor, call("CreateUser", map[string]any{"userName": user},
			map[string]any{"user": map[string]any{"userName": user, "arn": "arn:aws:iam::" + prod(c) + ":user/" + user}})),
		Event(c, ts+gap(c, 1, 10), actor, call("AttachUserPolicy",
			map[string]any{"userName": user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, nil, dets...)),
		Event(c, ts+gap(c, 10, 30), actor, call("CreateAccessKey", map[string]any{"userName": user},
			map[string]any{"accessKey": map[string]any{"userName": user, "status": "Active", "accessKeyId": key(c, false)}})),
	}
}
