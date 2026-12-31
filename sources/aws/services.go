package aws

import (
	"math"
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// How AWS services and other accounts appear in a customer's trail, from the CloudTrail userIdentity reference
// (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html):
//   - type AWSService with invokedBy: an AWS service principal calling in its own name. In real trails that is
//     almost only AssumeRole of a role whose trust policy names the service (Lambda execution roles, ECS task
//     roles), plus a few service-internal calls such as CloudTrail's GetBucketAcl on its log bucket.
//   - a customer identity with invokedBy: a service calling for that customer, as when Lambda calls kms:Decrypt for
//     the person reading a function's encrypted environment. The identity keeps its type; source address and user
//     agent name the service, and there are no tlsDetails (record contents: tlsDetails "is not present if the API
//     call was made by an AWS service on your behalf").
//   - type AWSAccount: the call came from another account.
//   - no type at all: service events (eventType AwsServiceEvent) carry only accountId and invokedBy, as in the
//     documented examples (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/non-api-aws-service-events.html).
// How often each appears is aws.baseline.readers; which service call, aws.baseline.service_calls.

// lambdaFn is one Lambda function of the account, for calls about a function.
func lambdaFn(c *sdk.Ctx, account string) sdk.Resource {
	if r, ok := pickRes(c, "aws_lambda_function", account); ok {
		return r
	}
	region := c.World.AWS.HomeRegion
	return sdk.Resource{Kind: "aws_lambda_function", Name: "app", Region: region, Account: account,
		ARN: "arn:aws:lambda:" + region + ":" + account + ":function:app"}
}

// trailBucket is the bucket CloudTrail delivers the account's logs to (aws.baseline.trail_bucket).
func trailBucket(c *sdk.Ctx, account string) string {
	for _, r := range c.World.Res("aws_s3_bucket", sdk.Query{Account: account}) {
		if r.TFName == c.World.AWS.Baseline.TrailBucket {
			return r.Name
		}
	}
	return resName(c, "aws_s3_bucket", account, "example-bucket")
}

// serviceCall is a call by an AWS service principal in its own name.
func serviceCall(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	sc := c.World.AWS.Baseline.ServiceCalls
	switch cfg.ChooseWeighted(c.Float(), sc.AssumeRole, sc.GetBucketAcl, sc.GenerateDataKey) {
	case 1:
		b := trailBucket(c, account)
		return Event(c, ts, Service("cloudtrail.amazonaws.com"), Call{Source: "s3.amazonaws.com", Name: "GetBucketAcl", Region: "us-east-1",
			Account: account, Params: map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", "acl": ""}, ReadOnly: true})
	case 2:
		fn := lambdaFn(c, account)
		return Event(c, ts, Service("lambda.amazonaws.com"), Call{Source: "kms.amazonaws.com", Name: "GenerateDataKey", Region: fn.Region,
			Account: account, ReadOnly: true, Params: map[string]any{"keyId": "arn:aws:kms:" + fn.Region + ":" + account + ":alias/aws/lambda",
				"keySpec": "AES_256", "encryptionContext": map[string]any{"aws:lambda:FunctionArn": fn.ARN}}})
	}
	return serviceAssume(c, ts, account)
}

// serviceAssume is Lambda or ECS assuming the workload role. The response hands out the workload's own stable
// session (see workload): the same role id, session name and access key its calls carry in that credential window.
func serviceAssume(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	s := c.World.AWS.Baseline.Services
	kind := "lambda"
	if cfg.ChooseWeighted(c.Float(), s.Lambda, s.ECSTask) == 1 {
		kind = "ecs_task"
	}
	w := workload(c, ts, kind, account)
	caller := Service(w.Attribution.Value)
	issuer, _ := w.Identity["sessionContext"].(map[string]any)["sessionIssuer"].(map[string]any)
	roleARN, _ := issuer["arn"].(string)
	principal, _ := w.Identity["principalId"].(string)
	session := sessionName(w)
	return Event(c, ts, caller, Call{Source: "sts.amazonaws.com", Name: "AssumeRole", Region: "us-east-1", Account: account,
		Params:    map[string]any{"roleArn": roleARN, "roleSessionName": session, "durationSeconds": 3600},
		Response:  map[string]any{"credentials": sessionCreds(c, ts, w.AccessKey), "assumedRoleUser": map[string]any{"assumedRoleId": principal, "arn": w.Identity["arn"]}},
		Resources: []any{roleResource(account, roleARN)}, ReadOnly: true})
}

// sessionName is the role session name of an assumed-role actor: the last part of its ARN.
func sessionName(a *Actor) string {
	arn, _ := a.Identity["arn"].(string)
	for i := len(arn) - 1; i >= 0; i-- {
		if arn[i] == '/' {
			return arn[i+1:]
		}
	}
	return arn
}

// onBehalf is caller a as seen when service svc calls for it: the same identity plus invokedBy, the service as
// source address and user agent. Kind service keeps tlsDetails off; the attribution stays the caller's.
func onBehalf(a *Actor, svc string) *Actor {
	ident := cloneMap(a.Identity)
	ident["invokedBy"] = svc
	return &Actor{Kind: "service", Identity: ident, IP: svc, UA: svc, Attribution: a.Attribution, AccessKey: a.AccessKey, started: a.started}
}

// onBehalfDecrypt is Lambda decrypting a function's environment for the person or script reading the function.
func onBehalfDecrypt(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	w := c.World
	var caller *Actor
	if sdk.Choose(c, w.AWSBaseline.Readers.People, w.AWSBaseline.Readers.IAMUsers) == 0 {
		set, _ := readPermissionSet(c, "kms:Decrypt")
		caller = baselineSSO(c, ts, sdk.PersonAt(c, ts), account, set, false)
	} else {
		caller = baselineIAMUser(c, ts, w.OwnedIamUser(), account)
		if caller.dead != credValid {
			return deadUse(c, ts, caller, account, "kms.amazonaws.com", "kms:Decrypt")
		}
	}
	fn := lambdaFn(c, account)
	return Event(c, ts, onBehalf(caller, "lambda.amazonaws.com"), Call{Source: "kms.amazonaws.com", Name: "Decrypt", Region: fn.Region,
		Account: account, ReadOnly: true, Params: map[string]any{"encryptionAlgorithm": "SYMMETRIC_DEFAULT",
			"encryptionContext": map[string]any{"aws:lambda:FunctionArn": fn.ARN}}})
}

// s3OnBehalfDecrypt is S3 calling KMS for a customer identity reading an encrypted object. The caller keeps its
// IAMUser or AssumedRole identity; S3 supplies invokedBy, the source address, and the user agent.
func s3OnBehalfDecrypt(c *sdk.Ctx, ts float64, account string, asRole bool) sdk.Ev {
	var caller *Actor
	if asRole {
		caller = workload(c, ts, "lambda", account)
	} else {
		user := c.World.OwnedIamUser()
		caller = baselineIAMUser(c, ts, user, account)
		if caller.dead != credValid {
			return deadUse(c, ts, caller, account, "kms.amazonaws.com", "kms:Decrypt")
		}
	}
	region := sdk.Pick(c, c.World.AWSRegions)
	bucket := resName(c, "aws_s3_bucket", account, "example-bucket")
	objectARN := "arn:aws:s3:::" + bucket + "/object-" + c.Hex(8)
	return Event(c, ts, onBehalf(caller, "fas.s3.amazonaws.com"), Call{Source: "kms.amazonaws.com", Name: "Decrypt", Region: region,
		Account: account, ReadOnly: true, Params: map[string]any{"keyId": kmsKeyARN(c, account, region),
			"encryptionAlgorithm": "SYMMETRIC_DEFAULT", "encryptionContext": map[string]any{"aws:s3:arn": objectARN}}})
}

// crossAccountAssume is the staging account assuming a prod role. Prod's trail sees the caller only as
// userIdentity type AWSAccount: the other account's id and the caller's principal id, no ARN. Who it was is in
// staging's own trail, which this record does not link to, so attribution is none. The caller is the staging
// workload role's stable session, so its principal id is the same on every call.
func crossAccountAssume(c *sdk.Ctx, ts float64) sdk.Ev {
	from := workload(c, ts, "ecs_task", staging(c))
	principal, _ := from.Identity["principalId"].(string)
	caller := &Actor{Kind: "account", IP: from.IP, UA: sdkUA, Attribution: sdk.Attribution{Kind: "none", Confidence: "none"},
		Identity: map[string]any{"type": "AWSAccount", "principalId": principal, "accountId": staging(c)}}
	role := c.World.AWS.Baseline.CrossAccountRole
	session := "audit-" + c.StableB32(8, "cross-account", role)
	// The role's id belongs to the role, and the session's key lasts a credential window, as for workloads: a
	// routine cross-account read is not a new principal each time.
	hours := c.World.AWS.Baseline.Workloads.CredentialHours * 3600
	n := strconv.FormatFloat(math.Floor(ts/hours), 'f', 0, 64)
	rid := "AROA" + "EXAMPLE" + c.StableB32(10, "role-id", prod(c), role)
	k := "ASIA" + "EXAMPLE" + c.StableB32(9, "cross-account-key", role, session, n)
	roleARN := "arn:aws:iam::" + prod(c) + ":role/" + role
	return Event(c, ts, caller, Call{Source: "sts.amazonaws.com", Name: "AssumeRole", Region: "us-east-1", Account: prod(c),
		Params: map[string]any{"roleArn": roleARN, "roleSessionName": session, "durationSeconds": 3600},
		Response: map[string]any{"credentials": sessionCreds(c, ts, k), "assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session,
			"arn": "arn:aws:sts::" + prod(c) + ":assumed-role/" + role + "/" + session}},
		Resources: []any{roleResource(prod(c), roleARN)}, ReadOnly: true})
}

// ec2ServiceEvent is an EC2 service event: a default VPC created for a newly enabled Region, or a volume created
// from a snapshot another account shared. userIdentity has accountId and invokedBy and no type; parsers that
// assume a type exists break on these.
func ec2ServiceEvent(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	region := sdk.Pick(c, c.World.AWSRegions)
	return ec2ServiceEventOf(c, ts, account, region, sdk.Pick(c, ec2ServiceEventNames))
}

// ec2ServiceEventNames are the EC2 service events the source emits, equally likely.
var ec2ServiceEventNames = []string{"AutomatedDefaultVpcCreation", "SharedSnapshotVolumeCreated"}

// ec2ServiceEventOf is the EC2 service event name in region of account.
func ec2ServiceEventOf(c *sdk.Ctx, ts float64, account, region, name string) sdk.Ev {
	const svc = "ec2.amazonaws.com"
	a := &Actor{Kind: "service", Identity: map[string]any{"accountId": account, "invokedBy": svc}, IP: svc, UA: svc,
		Attribution: sdk.Attribution{Kind: "aws_service", Value: svc, Confidence: "high"}}
	if name == "AutomatedDefaultVpcCreation" {
		vpc := "vpc-0" + c.Hex(16)
		return Event(c, ts, a, Call{Source: svc, Name: "AutomatedDefaultVpcCreation", Region: region, Account: account, EventType: "AwsServiceEvent",
			Resources: []any{map[string]any{"accountId": account, "type": "AWS::EC2::VPC", "ARN": "arn:aws:ec2:" + region + ":" + account + ":vpc/" + vpc}},
			Extra:     map[string]any{"serviceEventDetails": map[string]any{"vpcId": vpc}}})
	}
	e := Event(c, ts, a, Call{Source: svc, Name: "SharedSnapshotVolumeCreated", Region: region, Account: account, EventType: "AwsServiceEvent",
		Extra: map[string]any{"serviceEventDetails": map[string]any{"snapshotId": "snap-0" + c.Hex(16)}, "sharedEventID": c.UUID()}})
	delete(e.Record.(map[string]any), "requestID") // a service event answers no request
	return e
}
