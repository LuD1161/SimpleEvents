package aws

import (
	"strconv"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// prod and staging are the account ids of the fictional company's prod and staging accounts.
func prod(c *core.Ctx) string    { return c.World.AWSProd }
func staging(c *core.Ctx) string { return c.World.AWSStaging }

// op is a plausible change to a resource.
type op struct {
	source, name     string
	params, response map[string]any
}

func opFor(c *core.Ctx, r world.Resource) op {
	switch r.Kind {
	case "aws_s3_bucket":
		switch c.Intn(3) {
		case 0:
			return op{"s3.amazonaws.com", "PutBucketTagging", map[string]any{"bucketName": r.Name, "Tagging": map[string]any{"TagSet": map[string]any{"Tag": []any{
				map[string]any{"Key": "cost-center", "Value": strconv.Itoa(c.Range(100, 998))}}}}}, nil}
		case 1:
			return op{"s3.amazonaws.com", "PutBucketVersioning", map[string]any{"bucketName": r.Name, "VersioningConfiguration": map[string]any{"Status": "Enabled"}}, nil}
		}
		return op{"s3.amazonaws.com", "PutBucketLifecycle", map[string]any{"bucketName": r.Name, "lifecycle": ""}, nil}
	case "aws_security_group":
		port := core.Pick(c, []int{443, 5432, 6379, 8080})
		perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": port, "toPort": port,
			"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": "10.0.0.0/8"}}}}}}
		name := core.Pick(c, []string{"AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"})
		return op{"ec2.amazonaws.com", name, map[string]any{"groupId": r.Name, "ipPermissions": perm}, map[string]any{"_return": true}}
	case "aws_iam_role":
		if c.Intn(2) == 0 {
			return op{"iam.amazonaws.com", "AttachRolePolicy", map[string]any{"roleName": r.Name, "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}, nil}
		}
		return op{"iam.amazonaws.com", "PutRolePolicy", map[string]any{"roleName": r.Name, "policyName": "inline-app", "policyDocument": "{...}"}, nil}
	case "aws_lambda_function":
		if c.Intn(2) == 0 {
			return op{"lambda.amazonaws.com", "UpdateFunctionCode20150331v2", map[string]any{"functionName": r.Name, "publish": true},
				map[string]any{"functionName": r.Name, "functionArn": r.ARN}}
		}
		return op{"lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2",
			map[string]any{"functionName": r.Name, "memorySize": core.Pick(c, []int{256, 512, 1024})}, map[string]any{"functionArn": r.ARN}}
	case "aws_ssm_parameter":
		return op{"ssm.amazonaws.com", "PutParameter", map[string]any{"name": r.Name, "type": "SecureString", "overwrite": true},
			map[string]any{"version": c.Range(2, 89), "tier": "Standard"}}
	case "aws_instance":
		if c.Intn(2) == 0 {
			return op{"ec2.amazonaws.com", "CreateTags", map[string]any{"resourcesSet": map[string]any{"items": []any{map[string]any{"resourceId": r.Name}}},
				"tagSet": map[string]any{"items": []any{map[string]any{"key": "owner", "value": "platform"}}}}, map[string]any{"_return": true}}
		}
		return op{"ec2.amazonaws.com", "ModifyInstanceAttribute", map[string]any{"instanceId": r.Name,
			"instanceType": map[string]any{"value": core.Pick(c, []string{"m7g.large", "m7g.xlarge"})}}, map[string]any{"_return": true}}
	}
	return op{"cloudtrail.amazonaws.com", "UpdateTrail", map[string]any{"name": r.Name, "isMultiRegionTrail": true}, map[string]any{}}
}

// scn names the scenario and incident an event belongs to; the zero value is baseline traffic.
type scn struct{ scenario, incident string }

// change is a write to r by actor a. IAM and S3 calls are recorded in us-east-1 (global endpoints).
func change(c *core.Ctx, ts float64, a *Actor, r world.Resource, s scn) core.Ev {
	o := opFor(c, r)
	region := r.Region
	if o.source == "iam.amazonaws.com" || o.source == "s3.amazonaws.com" {
		region = "us-east-1"
	}
	return Event(c, ts, a, Call{Source: o.source, Name: o.name, Region: region, Account: r.Account, Res: &r,
		Params: o.params, Response: o.response, Scenario: s.scenario, Incident: s.incident})
}

type read struct {
	source, name string
	params       func(c *core.Ctx) map[string]any
}

func fixed(m map[string]any) func(*core.Ctx) map[string]any {
	return func(*core.Ctx) map[string]any { return m }
}

var reads = []read{
	{"ec2.amazonaws.com", "DescribeInstances", func(*core.Ctx) map[string]any {
		return map[string]any{"instancesSet": map[string]any{}, "filterSet": map[string]any{}}
	}},
	{"ec2.amazonaws.com", "DescribeSecurityGroups", func(*core.Ctx) map[string]any {
		return map[string]any{"securityGroupSet": map[string]any{}, "filterSet": map[string]any{}}
	}},
	{"ec2.amazonaws.com", "DescribeVpcs", func(*core.Ctx) map[string]any {
		return map[string]any{"vpcSet": map[string]any{}, "filterSet": map[string]any{}}
	}},
	{"s3.amazonaws.com", "ListBuckets", func(*core.Ctx) map[string]any { return map[string]any{"Host": "s3.amazonaws.com"} }},
	{"s3.amazonaws.com", "GetBucketPolicy", func(c *core.Ctx) map[string]any {
		return map[string]any{"bucketName": core.Pick(c, c.World.Res("aws_s3_bucket", world.Query{})).Name, "policy": ""}
	}},
	{"iam.amazonaws.com", "ListRoles", fixed(nil)},
	{"iam.amazonaws.com", "GetRole", func(*core.Ctx) map[string]any { return map[string]any{"roleName": "app-api-role"} }},
	{"sts.amazonaws.com", "GetCallerIdentity", fixed(nil)},
	{"lambda.amazonaws.com", "ListFunctions20150331", fixed(nil)},
	{"cloudtrail.amazonaws.com", "DescribeTrails", func(*core.Ctx) map[string]any { return map[string]any{"trailNameList": []any{}} }},
	{"ssm.amazonaws.com", "GetParameter", func(*core.Ctx) map[string]any {
		return map[string]any{"name": "/app/feature-flags", "withDecryption": true}
	}},
	{"logs.amazonaws.com", "DescribeLogGroups", func(*core.Ctx) map[string]any { return map[string]any{"limit": 50} }},
	{"kms.amazonaws.com", "Decrypt", func(*core.Ctx) map[string]any { return map[string]any{"encryptionAlgorithm": "SYMMETRIC_DEFAULT"} }},
}

var services = []string{"lambda.amazonaws.com", "autoscaling.amazonaws.com", "ecs-tasks.amazonaws.com", "cloudformation.amazonaws.com", "config.amazonaws.com"}

var writableKinds = []string{"aws_s3_bucket", "aws_security_group", "aws_iam_role", "aws_lambda_function", "aws_lambda_function", "aws_ssm_parameter", "aws_instance"}

// Baseline is one everyday CloudTrail event, shaped by aws.baseline in the configuration.
func (source) Baseline(c *core.Ctx, ts float64) core.Ev {
	w := c.World
	b := w.AWSBaseline
	account := prod(c)
	if c.Float() >= b.ProdShare {
		account = staging(c)
	}
	e := b.Events
	switch core.Choose(c, e.Reads, e.CIChanges, e.CLIChanges, e.ConsoleLogins, e.AutoScaling) {
	case 0: // reads
		var actor *Actor
		rd := b.Readers
		switch core.Choose(c, rd.Services, rd.People, rd.CI, rd.IAMUsers) {
		case 0:
			actor = serviceActor(c, core.Pick(c, services), account)
		case 1:
			actor = baselineSSO(c, ts, core.PersonAt(c, ts), account, core.Pick(c, []string{"ReadOnlyAccess", "PowerUserAccess"}), false)
		case 2:
			a, assume := ciActor(c, ts, account)
			if assume != nil {
				return *assume
			}
			actor = a
		default:
			actor = baselineIAMUser(c, w.OwnedIamUser(), account)
		}
		r := core.Pick(c, reads)
		region := "us-east-1"
		if r.source != "iam.amazonaws.com" && r.source != "sts.amazonaws.com" {
			region = core.Pick(c, w.AWSRegions)
		}
		var errInfo *ErrInfo
		if c.Float() < b.AccessDenied {
			errInfo = &ErrInfo{"AccessDenied", "User is not authorized to perform: " + hostPrefix(r.source) + ":" + r.name}
		}
		return Event(c, ts, actor, Call{Source: r.source, Name: r.name, Region: region, Account: account, Params: r.params(c), ReadOnly: true, Err: errInfo})
	case 1: // planned change from CI on a Terraform-managed resource
		a, assume := ciActor(c, ts, account)
		if assume != nil {
			return *assume
		}
		kind := core.Pick(c, writableKinds)
		return change(c, ts, a, core.Pick(c, w.Res(kind, world.Query{Account: account, Managed: world.Managed(true)})), scn{})
	case 2: // an engineer changes an unmanaged resource from the CLI
		a := baselineSSO(c, ts, core.PersonAt(c, ts), account, "PowerUserAccess", false)
		var pool []world.Resource
		for _, r := range w.Resources {
			if _, ok := resType[r.Kind]; ok && r.Account == account && !r.Managed {
				pool = append(pool, r)
			}
		}
		return change(c, ts, a, core.Pick(c, pool), scn{})
	case 3:
		return consoleLogin(c, ts, baselineSSO(c, ts, core.PersonAt(c, ts), account, "AdministratorAccess", true), account, "", "")
	}
	return scaleOut(c, ts, account)
}

// scaleOut is an Auto Scaling group launching one instance: RunInstances by the service-linked role. AWS
// documents the request parameters of RunInstances (ImageId, MinCount, MaxCount, InstanceType, SubnetId,
// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html); the launch template an ASG
// really sends is not documented as a CloudTrail shape, so none is claimed. The new instance is not in the
// fictional world, so no resource is listed; the label is a write by a service, hence planned_in_code false.
func scaleOut(c *core.Ctx, ts float64, account string) core.Ev {
	id := "i-" + c.Hex(17)
	itype := core.Pick(c, []string{"m7g.large", "c7g.xlarge", "t4g.medium"})
	image := "ami-" + c.Hex(17)
	return Event(c, ts, AutoScaling(c, account), Call{Source: "ec2.amazonaws.com", Name: "RunInstances", Region: core.Pick(c, c.World.AWSRegions), Account: account,
		Params: map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"imageId": image, "minCount": 1, "maxCount": 1}}},
			"instanceType": itype, "subnetId": "subnet-" + c.Hex(17)},
		Response: map[string]any{"reservationId": "r-" + c.Hex(17), "ownerId": account,
			"instancesSet": map[string]any{"items": []any{map[string]any{"instanceId": id, "imageId": image, "instanceType": itype}}}}})
}

// liveSession is a baseline CI session that is still valid.
type liveSession struct {
	account string
	actor   *Actor
	expires float64
}

// ciPool lives in Ctx.Sessions. A slice, not a map, so reuse is deterministic.
type ciPool struct{ sessions []liveSession }

func pool(c *core.Ctx) *ciPool {
	p, ok := c.Sessions["aws.ci"].(*ciPool)
	if !ok {
		p = &ciPool{}
		c.Sessions["aws.ci"] = p
	}
	return p
}

// ciActor reuses a live CI session, or starts one. Starting one is itself the event (AssumeRoleWithWebIdentity),
// returned as the second value.
func ciActor(c *core.Ctx, ts float64, account string) (*Actor, *core.Ev) {
	p := pool(c)
	var live []*Actor
	for _, s := range p.sessions {
		if s.account == account && s.expires > ts {
			live = append(live, s.actor)
		}
	}
	if len(live) > 0 && c.Float() < c.World.AWSBaseline.CISessionReuse {
		return core.Pick(c, live), nil
	}
	rec, actor := ciSession(c, ts, account, core.Pick(c, c.World.CIRepos))
	p.sessions = append(p.sessions, liveSession{account, actor, ts + 3600})
	if len(p.sessions) > 64 {
		keep := p.sessions[:0]
		for _, s := range p.sessions {
			if s.expires > ts {
				keep = append(keep, s)
			}
		}
		p.sessions = keep
		// Stream windows are seconds of event time wide, so nothing expires mid-run; keep the newest 64 anyway so
		// the pool stays flat in a long stream. Backfill prunes by expiry, but a 7-day window also crosses 64
		// live sessions above roughly 1M events, where this cap evicts live sessions too.
		if len(p.sessions) > 64 {
			p.sessions = p.sessions[len(p.sessions)-64:]
		}
	}
	e := wrapAssume(rec, actor, ts, account, scn{})
	return actor, &e
}

func wrapAssume(rec map[string]any, a *Actor, ts float64, account string, s scn) core.Ev {
	lab := core.NewLabel(rec["eventID"].(string), Kind, core.LabelOpts{Scenario: s.scenario, Incident: s.incident, Attribution: a.Attribution, CI: true})
	return core.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: account, Region: "us-east-1"}
}

// serviceActor is the identity of baseline traffic attributed to an AWS service principal. Auto Scaling acts as
// an AssumedRole through its service-linked role (see AutoScaling), for reads as for writes, so one service never
// carries two identity types. The other services keep the AWSService type: the AWS documentation says that type
// appears when "an AWS account owned by an AWS service assumes" a role in the customer's account, and no cited
// public record shows another shape for them. See the pull request that introduced this function for the audit.
func serviceActor(c *core.Ctx, svc, account string) *Actor {
	if svc == "autoscaling.amazonaws.com" {
		return AutoScaling(c, account)
	}
	return Service(svc)
}

// ciRepo is the i-th configured CI repository, wrapping around when fewer are configured.
func ciRepo(c *core.Ctx, i int) world.CIRepo { return c.World.CIRepos[i%len(c.World.CIRepos)] }
