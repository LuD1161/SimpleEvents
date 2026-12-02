package aws

import (
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Lookalikes that give an attack's event name a benign twin in the baseline (aws.lookalikes), so a rule on the
// event name alone pays for it. Each differs from the planted attack in one field docs/scoring.md "Lookalikes" names.
// Rates and gaps are configuration; the records are built here.

// ciCalls runs a CI session in account: the OIDC session record first, then each call of steps in turn, the
// gaps drawn from gap. steps get the session's actor.
func ciCalls(account string, gap func(c *sdk.Ctx) cfg.Range, steps ...func(c *sdk.Ctx, ts float64, a *Actor) sdk.Ev) cadence.Next {
	var a *Actor
	i := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		g := gap(c)
		if a == nil {
			rec, actor := ciSession(c, ts, account, sdk.Pick(c, c.World.CIRepos), c.World.AWS.Events.Deploy.SessionMinutes*60)
			a = actor
			return wrapAssume(rec, a, ts, account, scn{}), cadence.Gap(c, g), false
		}
		e := steps[i](c, ts, a)
		i++
		return e, cadence.Gap(c, g), i == len(steps)
	}
}

// testTrail is the lookalike of cloudtrail_logging_disabled: a Terraform fixture in CI checks the audit pipeline
// in the staging account. It creates a short-lived trail and starts its logging, sets enable_logging false
// (StopLogging, which the alerting under test should see), then destroys the fixture (DeleteTrail). The trail is
// alerting-test-<hex>, never a configured trail: the attack stops or deletes the account's own trail.
func testTrail(account string) cadence.Next {
	var name, arn string
	call := func(op string) func(c *sdk.Ctx, ts float64, a *Actor) sdk.Ev {
		return func(c *sdk.Ctx, ts float64, a *Actor) sdk.Ev {
			var params, resp map[string]any
			if op == "CreateTrail" {
				name = "alerting-test-" + c.Hex(6)
				arn = "arn:aws:cloudtrail:us-east-1:" + account + ":trail/" + name
				bucket := artifactBucket(c, account)
				params = map[string]any{"name": name, "s3BucketName": bucket, "isMultiRegionTrail": false, "includeGlobalServiceEvents": false}
				resp = map[string]any{"name": name, "s3BucketName": bucket, "trailARN": arn, "isMultiRegionTrail": false,
					"includeGlobalServiceEvents": false, "logFileValidationEnabled": false, "isOrganizationTrail": false}
			} else {
				params = map[string]any{"name": arn}
			}
			return Event(c, ts, a, Call{Source: "cloudtrail.amazonaws.com", Name: op, Region: "us-east-1", Account: account,
				Params: params, Response: resp, Resources: []any{map[string]any{"accountId": account, "type": resType["aws_cloudtrail"], "ARN": arn}}})
		}
	}
	return ciCalls(account, func(c *sdk.Ctx) cfg.Range { return c.World.AWS.Lookalikes.TestTrail.GapSeconds },
		call("CreateTrail"), call("StartLogging"), call(nameStopLogging), call(nameDeleteTrail))
}

// bucketPolicyUpdate is a lookalike of s3_bucket_made_public: Terraform reads, then rewrites the policy of a
// managed bucket. The policy allows one of the account's roles to read objects and denies every request without
// TLS (Principal "*" with Effect Deny, the usual TLS-only statement). The attack allows Principal "*".
func bucketPolicyUpdate(account string) cadence.Next {
	var b sdk.Resource
	read := func(c *sdk.Ctx, ts float64, a *Actor) sdk.Ev {
		b = sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: account, Managed: sdk.Managed(true)}))
		return refresh(c, ts, a, b)
	}
	write := func(c *sdk.Ctx, ts float64, a *Actor) sdk.Ev {
		role := policyRole(c, account, b.Name)
		policy := map[string]any{"Version": "2012-10-17", "Statement": []any{
			map[string]any{"Sid": "AppRead", "Effect": "Allow", "Principal": map[string]any{"AWS": role.ARN},
				"Action": "s3:GetObject", "Resource": "arn:aws:s3:::" + b.Name + "/*"},
			map[string]any{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
				"Resource":  "arn:aws:s3:::" + b.Name + "/*",
				"Condition": map[string]any{"Bool": map[string]any{"aws:SecureTransport": "false"}}},
		}}
		return Event(c, ts, a, Call{Source: "s3.amazonaws.com", Name: "PutBucketPolicy", Region: "us-east-1", Account: account, Res: &b,
			Params: map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "bucketPolicy": policy, "policy": ""}})
	}
	return ciCalls(account, func(c *sdk.Ctx) cfg.Range { return c.World.AWS.Lookalikes.BucketPolicyUpdate.GapSeconds }, read, write)
}

// policyRole is the managed role of account the next policy rewrite of bucket allows: not the one the bucket's
// last rewrite in this run allowed while the account has another, so a rewrite changes the policy (Terraform
// writes nothing when the policy is unchanged).
func policyRole(c *sdk.Ctx, account, bucket string) sdk.Resource {
	key := "aws.bucket_policy_role." + account + "." + bucket
	roles := c.World.Res("aws_iam_role", sdk.Query{Account: account, Managed: sdk.Managed(true)})
	last, _ := c.Sessions[key].(string)
	other := slices.DeleteFunc(slices.Clone(roles), func(r sdk.Resource) bool { return r.ARN == last })
	if len(other) == 0 {
		other = roles
	}
	role := sdk.Pick(c, other)
	c.Sessions[key] = role.ARN
	return role
}

// logDeliveryACL is a lookalike of offboarded_user_active's PutBucketAcl: Terraform in CI grants the S3 log
// delivery group write access to a managed bucket so server access logs can land there. The attack's call is
// made with an offboarded person's key and grants AllUsers.
func logDeliveryACL(account string) cadence.Next {
	return ciCalls(account, func(c *sdk.Ctx) cfg.Range { return *c.World.AWS.Events.Deploy.FirstCallSeconds },
		func(c *sdk.Ctx, ts float64, a *Actor) sdk.Ev {
			b := logDeliveryBucket(c, account)
			return Event(c, ts, a, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: account, Res: &b,
				Params: logDeliveryGrant(account, b.Name)})
		})
}

// logDeliveryBucket is the managed bucket of account the next log delivery grant goes to: one that does not
// have it yet in this run, so the same grant never lands twice on a bucket while others lack it (a re-apply of an
// unchanged ACL is not a change). When every managed bucket has it, the one granted longest ago.
func logDeliveryBucket(c *sdk.Ctx, account string) sdk.Resource {
	key := "aws.log_delivery_acl." + account
	granted, _ := c.Sessions[key].([]string)
	all := c.World.Res("aws_s3_bucket", sdk.Query{Account: account, Managed: sdk.Managed(true)})
	var fresh []sdk.Resource
	for _, r := range all {
		if !slices.Contains(granted, r.Name) {
			fresh = append(fresh, r)
		}
	}
	var b sdk.Resource
	if len(fresh) > 0 {
		b = sdk.Pick(c, fresh)
	} else {
		for _, r := range all {
			if r.Name == granted[0] {
				b = r
			}
		}
		granted = granted[1:]
	}
	c.Sessions[key] = append(granted, b.Name)
	return b
}

// rootCheck is the lookalike of root_account_used: the documented break-glass check, a root sign-in someone
// holding the root credentials makes now and then to prove they still work. The root user signs in with MFA from
// the corporate VPN egress, opens the CloudTrail console to confirm the audit trail is logging (DescribeTrails,
// then GetTrailStatus) and signs out. The planted attack signs in from a people (home) address, not the VPN
// egress, and creates a root access key; the check only reads.
func rootCheck(account string) cadence.Next {
	var a *Actor
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		gap := cadence.Gap(c, c.World.AWS.Lookalikes.RootCheck.GapSeconds)
		step++
		switch step {
		case 1:
			a = root(c, account)
			a.IP = c.IPIn(c.World.Net.VPN) // the office and VPN egress: the check is done from a company network
			return consoleLogin(c, ts, a, account, "", ""), gap, false
		case 2:
			return Event(c, ts, a, Call{Source: "cloudtrail.amazonaws.com", Name: "DescribeTrails", Region: "us-east-1", Account: account,
				ReadOnly: true, Params: readParams(c, "cloudtrail.amazonaws.com", "DescribeTrails", account, "us-east-1")}), gap, false
		default:
			return Event(c, ts, a, Call{Source: "cloudtrail.amazonaws.com", Name: "GetTrailStatus", Region: "us-east-1", Account: account,
				ReadOnly: true, Params: readParams(c, "cloudtrail.amazonaws.com", "GetTrailStatus", account, "us-east-1")}), 0, true
		}
	}
}
