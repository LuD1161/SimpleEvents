package aws

import (
	"fmt"
	"math"
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// The change stories: opt-in scenarios (named change.*) that plant ground truth for change-timeline tools
// (docs/timeline-truth.md). Each event carries, in Ev.Changes, the row a perfect timeline would write for every
// entity it changes. Record shapes are the ones the baseline and the other scenarios already emit, plus
// CreateBucket and DeleteBucket, whose shapes are in corpus/ (aws_cloudtrail_shapes.json, real_test_account_shapes.json),
// and the IAM role calls of change.iam_role_path_recreated (see scRolePathRecreated for which of those are captured).
// Timing comes from change_stories in the configuration.

const s3Source = "s3.amazonaws.com"

// changeScenarios are the AWS-only change stories.
func changeScenarios() []sdk.Scenario {
	steps := func(n float64, extra func(*sdk.World) float64) func(*sdk.World) float64 {
		return func(w *sdk.World) float64 {
			x := n * w.ChangeStories.StepSeconds.Max
			if extra != nil {
				x += extra(w)
			}
			return x
		}
	}
	sc := func(name, summary string, span func(*sdk.World) float64, pl func(*sdk.Planner, sdk.Slot) (sdk.Handles, error), gen func(*sdk.Ctx, sdk.Slot, sdk.Handles) []sdk.Ev) sdk.Scenario {
		return sdk.Scenario{Name: name, Source: Kind, Summary: summary, MaxSpan: span, Plan: pl, Gen: gen, Class: sdk.ClassAttributionCase, OptIn: true}
	}
	recreate := func(w *sdk.World) float64 { return 60 * w.ChangeStories.BucketRecreate.RecreateAfterMinutes.Max }
	same := sc("change.same_second_policy", "Change timeline: two people write the policy of one new bucket in the same CloudTrail second. The log cannot order them: both rows are flagged order_ambiguous and either order is accepted.", steps(1, func(*sdk.World) float64 { return 1 }), nil, scSameSecond)
	same.MinScale = sameSecondMinScale
	return []sdk.Scenario{
		sc("change.s3_bucket_recreated", "Change timeline: a bucket is created, gets a policy and a lifecycle rule, is deleted, then created again under the same name and given a policy. Two incarnations of one entity.", steps(4, recreate), nil, scBucketRecreated),
		same,
		sc("change.failed_and_interleaved", "Change timeline: a bucket gets a policy, an ACL, a public policy that fails with AccessDenied (no change), and another policy; a role gets one managed policy attached (op add). The second policy's before is the first policy, never the ACL or the failed call.", steps(5, nil), nil, scFailedInterleaved),
		sc("change.iam_role_path_recreated", "Change timeline: a role is created under path /service/, gets a managed policy that is then detached, is deleted, then created again under the same name with path /app/ and given a policy. One entity (role names are unique per account, whatever the path), two incarnations, each subject carrying its own path.", steps(4, recreate), nil, scRolePathRecreated),
		sc("change.self_asserted_session", "Change timeline: an IAM user key assumes a role with --role-session-name set to another employee's email, then changes a bucket. The actor must not be linked to that employee.", steps(1, nil), planOwned, scSelfAsserted),
	}
}

// changeBucket is a fresh bucket for a change story: a name nothing else in the run uses.
func changeBucket(c *sdk.Ctx) sdk.Resource {
	name := "example-change-" + c.Hex(8)
	return sdk.Resource{Kind: "aws_s3_bucket", Name: name, ARN: "arn:aws:s3:::" + name, Region: "us-east-1", Account: prod(c)}
}

// step is the gap between two steps of a change story (change_stories.step_seconds), at the slot's scale.
func step(c *sdk.Ctx, sl sdk.Slot) float64 {
	r := c.World.ChangeStories.StepSeconds
	return c.Uniform(r.Min, r.Max) * sl.Scale
}

// sameSecondMinScale keeps change.same_second_policy's slot a few seconds long at least: its two writes share one
// whole second after the create, which no scale shrinks.
const sameSecondMinScale = 0.01

// actorRaw is how a timeline names the actor: the identity ARN.
func actorRaw(a *Actor) string { s, _ := a.Identity["arn"].(string); return s }

// bucketCall is one S3 call on b by a, carrying the timeline truth ch (with the bucket as subject).
func bucketCall(c *sdk.Ctx, ts float64, a *Actor, b sdk.Resource, name string, params map[string]any, s scn, ch sdk.Change) sdk.Ev {
	p := map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com"}
	for k, v := range params {
		p[k] = v
	}
	e := Event(c, ts, a, Call{Source: s3Source, Name: name, Region: b.Region, Account: b.Account, Res: &b, Params: p,
		Scenario: s.scenario, Incident: s.incident})
	ch.Subject, ch.Entity, ch.SourceAction = b.ARN, "aws:"+b.ARN, name
	if ch.ActorRaw == "" {
		ch.ActorRaw = actorRaw(a)
	}
	e.Changes = []sdk.Change{ch}
	return e
}

func bucketPolicy(b sdk.Resource, role string) map[string]any {
	return map[string]any{"bucketPolicy": map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Sid": "AppRead", "Effect": "Allow", "Principal": map[string]any{"AWS": role}, "Action": "s3:GetObject",
		"Resource": "arn:aws:s3:::" + b.Name + "/*"}}}, "policy": ""}
}

func lifecycle(days int) map[string]any {
	return map[string]any{"lifecycle": "", "LifecycleConfiguration": map[string]any{"xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
		"Rule": map[string]any{"ID": "archive-old-objects", "Status": "Enabled", "Filter": map[string]any{"Prefix": ""},
			"Transition": map[string]any{"StorageClass": "GLACIER", "Days": days}}}}
}

// policyRoleARN is a managed role of b's account for a bucket policy to allow.
func policyRoleARN(c *sdk.Ctx, b sdk.Resource) string {
	return sdk.Pick(c, c.World.Res("aws_iam_role", sdk.Query{Account: b.Account, Managed: sdk.Managed(true)})).ARN
}

// identityCenterSSO is p's IAM Identity Center session carrying the Identity Center user context real records
// carry, userIdentity.onBehalfOf {userId, identityStoreArn}: the evidence ADR-0002 needs for a high-confidence
// person link. The role and session names alone are not evidence (anyone who can create a role can choose them).
// The user id is a stable UUID per person and the identity store id a stable d-<10 hex> per account.
func identityCenterSSO(c *sdk.Ctx, p sdk.Person, account, permset string) *Actor {
	a := SSO(c, p, account, permset, false)
	u := sdk.PersonKey("identitystore-user:" + p.Email())[len("person:"):]
	store := fmt.Sprintf("d-%010x", c.Stable("identity-store", account)%(1<<40))
	a.Identity["onBehalfOf"] = map[string]any{"userId": u,
		"identityStoreArn": "arn:aws:identitystore::" + account + ":identitystore/" + store}
	return a
}

// ssoChanger is a person, present until the end of the slot, changing things through IAM Identity Center from the
// CLI: a high-confidence link.
func ssoChanger(c *sdk.Ctx, sl sdk.Slot) (*Actor, string) {
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	return identityCenterSSO(c, p, prod(c), "AdministratorAccess"), sdk.PersonKey(p.Email())
}

// scBucketRecreated: create, policy, lifecycle rule ("archiving" is a lifecycle rule, labelled as the API names
// it), delete, then the same name created again and given a policy.
func scBucketRecreated(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"change.s3_bucket_recreated", inc}
	a, who := ssoChanger(c, sl)
	b := changeBucket(c)
	ch := func(action, life string, paths ...sdk.ChangePath) sdk.Change {
		return sdk.Change{Action: action, Lifetime: life, Paths: paths, ActorEntity: who}
	}
	policy := sdk.ChangePath{Path: "bucketPolicy", Known: true}
	out := []sdk.Ev{bucketCall(c, ts, a, b, "CreateBucket", nil, s, ch("create", "L1"))}
	ts += step(c, sl)
	out = append(out, bucketCall(c, ts, a, b, "PutBucketPolicy", bucketPolicy(b, policyRoleARN(c, b)), s, ch("update", "L1", policy)))
	ts += step(c, sl)
	out = append(out, bucketCall(c, ts, a, b, "PutBucketLifecycle", lifecycle(c.Range(30, 90)), s,
		ch("update", "L1", sdk.ChangePath{Path: "LifecycleConfiguration", Known: true})))
	ts += step(c, sl)
	out = append(out, bucketCall(c, ts, a, b, "DeleteBucket", nil, s, ch("delete", "L1")))
	r := c.World.ChangeStories.BucketRecreate.RecreateAfterMinutes
	ts += 60 * c.Uniform(r.Min, r.Max) * sl.Scale
	out = append(out, bucketCall(c, ts, a, b, "CreateBucket", nil, s, ch("create", "L2")))
	ts += step(c, sl)
	return append(out, bucketCall(c, ts, a, b, "PutBucketPolicy", bucketPolicy(b, policyRoleARN(c, b)), s, ch("update", "L2", policy)))
}

// scSameSecond: a new bucket, then two people write its policy inside one second. CloudTrail records eventTime to
// the second, so the two rows tie on occurred_at, and nothing in the log says which write won.
func scSameSecond(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"change.same_second_policy", inc}
	people := slices.Clone(c.World.ActivePeople)
	c.RNG.Shuffle(len(people), func(i, j int) { people[i], people[j] = people[j], people[i] })
	b := changeBucket(c)
	policy := sdk.ChangePath{Path: "bucketPolicy", Known: true}
	first := identityCenterSSO(c, people[0], prod(c), "AdministratorAccess")
	out := []sdk.Ev{bucketCall(c, ts, first, b, "CreateBucket", nil, s,
		sdk.Change{Action: "create", Lifetime: "L1", ActorEntity: sdk.PersonKey(people[0].Email())})}
	sec := math.Floor(math.Min(ts+step(c, sl), sl.Until-1))
	if sec < ts { // a squeezed slot: the next whole second after the create
		sec = math.Ceil(ts)
	}
	for i, frac := range []float64{c.Uniform(0.05, 0.45), c.Uniform(0.5, 0.95)} {
		p := people[i]
		a := identityCenterSSO(c, p, prod(c), "AdministratorAccess")
		out = append(out, bucketCall(c, sec+frac, a, b, "PutBucketPolicy", bucketPolicy(b, policyRoleARN(c, b)), s,
			sdk.Change{Action: "update", Lifetime: "L1", Paths: []sdk.ChangePath{policy}, ActorEntity: sdk.PersonKey(p.Email())}))
	}
	return out
}

// scSelfAsserted: an owner-tagged IAM user key assumes the support role and names the session after another
// employee's email, then tags a bucket that existed before the window. The session name is self-asserted: the
// only defensible links are none, or a low-confidence suggestion; never the named employee.
func scSelfAsserted(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"change.self_asserted_session", inc}
	k := h.(BoundKey)
	u := k.user
	var others []sdk.Person
	for _, p := range c.World.ActivePeople {
		if p.Email() != u.Owner {
			others = append(others, p)
		}
	}
	named := sdk.Pick(c, others)
	caller := keyedUser(c, k)
	attr := sdk.Attribution{Kind: "person", Value: u.Owner, Confidence: "low", Via: []string{"role/" + supportRole}, SessionName: named.Email()}
	assume, a := assumeRole(c, ts, caller, prod(c), supportRole, named.Email(), attr, s)
	b := changeBucket(c)
	tags := map[string]any{"Tagging": map[string]any{"TagSet": map[string]any{"Tag": []any{
		map[string]any{"Key": "cost-center", "Value": "cc-" + c.Hex(4)}}}}}
	return []sdk.Ev{assume, bucketCall(c, ts+step(c, sl), a, b, "PutBucketTagging", tags, s, sdk.Change{Action: "update",
		Lifetime: sdk.LifetimePreWindow, Paths: []sdk.ChangePath{{Path: "Tagging", Known: true}}, ActorNot: sdk.PersonKey(named.Email())})}
}

// ConnectedLaterHalf is the AWS half of change.person_connected_later: the person, signed in through IAM Identity
// Center (an AWSReservedSSO role session named by their email, a high-confidence link), tags a bucket that
// existed before the window. In that story it is the person's first AWS row, days after their other sources.
func ConnectedLaterHalf(c *sdk.Ctx, ts float64, p sdk.Person, incident, story string) sdk.Ev {
	a := identityCenterSSO(c, p, prod(c), "PowerUserAccess")
	b := changeBucket(c)
	tags := map[string]any{"Tagging": map[string]any{"TagSet": map[string]any{"Tag": []any{
		map[string]any{"Key": "owner", "Value": p.Email()}}}}}
	e := bucketCall(c, ts, a, b, "PutBucketTagging", tags, scn{story, incident}, sdk.Change{Action: "update",
		Lifetime: sdk.LifetimePreWindow, Paths: []sdk.ChangePath{{Path: "Tagging", Known: true}}, ActorEntity: sdk.PersonKey(p.Email())})
	e.Label.Story, e.Label.Person = &story, p.Email()
	return e
}

// scFailedInterleaved: create, policy, ACL, a public policy that fails (AccessDenied: a failed call changes
// nothing and makes no row), policy again; then one managed policy attached to a role that existed before the
// window (op add: one ARN joins the attached set). The last policy's before is the first policy row: the ACL is
// another path, and the failed call is no row.
func scFailedInterleaved(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"change.failed_and_interleaved", inc}
	a, who := ssoChanger(c, sl)
	b := changeBucket(c)
	policy := []sdk.ChangePath{{Path: "bucketPolicy", Known: true, Op: "set"}}
	upd := func(paths []sdk.ChangePath) sdk.Change {
		return sdk.Change{Action: "update", Lifetime: "L1", Paths: paths, ActorEntity: who}
	}
	out := []sdk.Ev{bucketCall(c, ts, a, b, "CreateBucket", nil, s, sdk.Change{Action: "create", Lifetime: "L1", ActorEntity: who})}
	ts += step(c, sl)
	out = append(out, bucketCall(c, ts, a, b, "PutBucketPolicy", bucketPolicy(b, policyRoleARN(c, b)), s, upd(policy)))
	ts += step(c, sl)
	acl := aclParams(b.Account, b.Name, map[string]any{"Grantee": groupGrantee(logDeliveryURI), "Permission": "WRITE"})
	delete(acl, "bucketName")
	delete(acl, "Host")
	out = append(out, bucketCall(c, ts, a, b, "PutBucketAcl", acl, s, upd([]sdk.ChangePath{{Path: "AccessControlPolicy", Known: true, Op: "set"}})))
	ts += step(c, sl)
	// Someone with a read-only permission set tries to make the bucket public and is denied: no change, no row.
	var reader sdk.Person
	for _, p := range c.World.ActivePeople {
		if sdk.PersonKey(p.Email()) != who {
			reader = p
			break
		}
	}
	ro := SSO(c, reader, prod(c), "ReadOnlyAccess", false)
	public := map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "policy": "", "bucketPolicy": map[string]any{
		"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
			"Resource": "arn:aws:s3:::" + b.Name + "/*"}}}}
	out = append(out, Event(c, ts, ro, Call{Source: s3Source, Name: "PutBucketPolicy", Region: b.Region, Account: b.Account, Res: &b,
		Params: public, Err: &ErrInfo{Code: "AccessDenied", Message: "Access Denied"}, Scenario: s.scenario, Incident: s.incident}))
	ts += step(c, sl)
	out = append(out, bucketCall(c, ts, a, b, "PutBucketPolicy", bucketPolicy(b, policyRoleARN(c, b)), s, upd(policy)))
	ts += step(c, sl)
	role := "example-change-role-" + c.Hex(6)
	arn := "arn:aws:iam::" + prod(c) + ":role/" + role
	e := Event(c, ts, a, Call{Source: "iam.amazonaws.com", Name: "AttachRolePolicy", Region: "us-east-1", Account: prod(c),
		Params: map[string]any{"roleName": role, "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, Scenario: s.scenario, Incident: s.incident})
	e.Changes = []sdk.Change{{Subject: arn, Entity: "aws:" + arn, Action: "update", SourceAction: "AttachRolePolicy", ActorRaw: actorRaw(a),
		ActorEntity: who, Lifetime: sdk.LifetimePreWindow, Paths: []sdk.ChangePath{{Path: "attachedPolicies", Known: true, Op: "add"}}}}
	return append(out, e)
}

// Record shapes of the IAM role calls in scRolePathRecreated. Published CloudTrail records have CreateRole and
// AttachRolePolicy (corpus/aws_cloudtrail_shapes.json); no record of DetachRolePolicy or DeleteRole is captured in
// corpus/, so their shapes are not captured: they follow the IAM API reference, with the request parameters CloudTrail
// logs in lowerCamel case as for the other IAM calls (both are input members in corpus/api_input_members.json) and no
// responseElements, since neither call returns data. CreateRole's response is the Role the API returns, with the
// fields the reference marks required; its path is not in the captured record, which used the default path.
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_Role.html
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachRolePolicy.html
//   https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRole.html

// roleTrust is the trust policy of the story's role (EC2 may assume it), as the JSON string CreateRole takes.
const roleTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`

// createRoleResponse is the responseElements of an IAM CreateRole: the Role, with a new role id for every create,
// so a recreated name gets an id of its own.
func createRoleResponse(c *sdk.Ctx, ts float64, arn, path, name string) map[string]any {
	return map[string]any{"role": map[string]any{"path": path, "roleName": name, "roleId": roleID(c), "arn": arn,
		"createDate": sdk.ISO(ts, false)}}
}

// scRolePathRecreated: a role is created under /service/, gets a managed policy, has it detached (a role must have
// no attached policy before DeleteRole), and is deleted; after change_stories.bucket_recreate.recreate_after_minutes
// the same name is created under /app/ and given a policy. IAM role names are unique per account whatever the path,
// so the entity key leaves the path out: one entity, two incarnations. The subject is the ARN as each record names
// it, path included, so each lifetime keeps its own path.
func scRolePathRecreated(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc := sl.At, sl.Incident
	s := scn{"change.iam_role_path_recreated", inc}
	a, who := ssoChanger(c, sl)
	acct, name := prod(c), "example-change-role-"+c.Hex(6)
	entity := "aws:arn:aws:iam::" + acct + ":role/" + name
	call := func(ts float64, path, api, action, life string, params, resp map[string]any, paths ...sdk.ChangePath) sdk.Ev {
		k := iamCall(acct, api, params)
		k.Response, k.Scenario, k.Incident = resp, s.scenario, s.incident
		e := Event(c, ts, a, k)
		e.Changes = []sdk.Change{{Subject: "arn:aws:iam::" + acct + ":role" + path + name, Entity: entity, Action: action,
			SourceAction: api, ActorRaw: actorRaw(a), ActorEntity: who, Lifetime: life, Paths: paths}}
		return e
	}
	create := func(ts float64, path, life string) sdk.Ev {
		arn := "arn:aws:iam::" + acct + ":role" + path + name
		// the record carries the trust policy the role starts with, so the create row records it (hub ADR-0002:
		// a value the record includes is the row's after)
		return call(ts, path, "CreateRole", "create", life,
			map[string]any{"roleName": name, "path": path, "assumeRolePolicyDocument": roleTrust},
			createRoleResponse(c, ts, arn, path, name), sdk.ChangePath{Path: "assumeRolePolicyDocument", Known: true})
	}
	policy := func(ts float64, path, api, op, life, arn string) sdk.Ev {
		return call(ts, path, api, "update", life, map[string]any{"roleName": name, "policyArn": arn}, nil,
			sdk.ChangePath{Path: "attachedPolicies", Known: true, Op: op})
	}
	const first, second = "/service/", "/app/"
	readOnly := "arn:aws:iam::aws:policy/ReadOnlyAccess"
	out := []sdk.Ev{create(ts, first, "L1")}
	ts += step(c, sl)
	out = append(out, policy(ts, first, "AttachRolePolicy", "add", "L1", readOnly))
	ts += step(c, sl)
	out = append(out, policy(ts, first, "DetachRolePolicy", "remove", "L1", readOnly))
	ts += step(c, sl)
	out = append(out, call(ts, first, "DeleteRole", "delete", "L1", map[string]any{"roleName": name}, nil))
	r := c.World.ChangeStories.BucketRecreate.RecreateAfterMinutes
	ts += 60 * c.Uniform(r.Min, r.Max) * sl.Scale
	out = append(out, create(ts, second, "L2"))
	ts += step(c, sl)
	return append(out, policy(ts, second, "AttachRolePolicy", "add", "L2", "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"))
}
