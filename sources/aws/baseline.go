package aws

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// prod and staging are the account ids of the fictional company's prod and staging accounts.
func prod(c *sdk.Ctx) string    { return c.World.AWSProd }
func staging(c *sdk.Ctx) string { return c.World.AWSStaging }

// op is a plausible change to a resource.
type op struct {
	source, name     string
	params, response map[string]any
}

func opFor(c *sdk.Ctx, r sdk.Resource) op {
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
		port := sdk.Pick(c, []int{443, 5432, 6379, 8080})
		perm := map[string]any{"items": []any{map[string]any{"ipProtocol": "tcp", "fromPort": port, "toPort": port,
			"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": "10.0.0.0/8"}}}}}}
		name := sdk.Pick(c, []string{"AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"})
		resp := map[string]any{"_return": true}
		if name == "AuthorizeSecurityGroupIngress" {
			resp = authorizeIngressResponse(c, r.Account, r.Name, port, "10.0.0.0/8", "")
		}
		return op{"ec2.amazonaws.com", name, map[string]any{"groupId": r.Name, "ipPermissions": perm}, resp}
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
			map[string]any{"functionName": r.Name, "memorySize": sdk.Pick(c, []int{256, 512, 1024})}, map[string]any{"functionArn": r.ARN}}
	case "aws_ssm_parameter":
		return op{"ssm.amazonaws.com", "PutParameter", map[string]any{"name": r.Name, "type": "SecureString", "overwrite": true},
			map[string]any{"version": c.Range(2, 89), "tier": "Standard"}}
	case "aws_instance":
		if c.Intn(2) == 0 {
			return op{"ec2.amazonaws.com", "CreateTags", map[string]any{"resourcesSet": map[string]any{"items": []any{map[string]any{"resourceId": r.Name}}},
				"tagSet": map[string]any{"items": []any{map[string]any{"key": "owner", "value": "platform"}}}}, map[string]any{"_return": true}}
		}
		return op{"ec2.amazonaws.com", "ModifyInstanceAttribute", map[string]any{"instanceId": r.Name,
			"instanceType": map[string]any{"value": sdk.Pick(c, []string{"m7g.large", "m7g.xlarge"})}}, map[string]any{"_return": true}}
	}
	return op{"cloudtrail.amazonaws.com", "UpdateTrail", map[string]any{"name": r.Name, "isMultiRegionTrail": true}, map[string]any{}}
}

// scn names the scenario and incident an event belongs to; the zero value is baseline traffic.
type scn struct{ scenario, incident string }

// change is a write to r by actor a. IAM and S3 calls are recorded in us-east-1 (global endpoints).
func change(c *sdk.Ctx, ts float64, a *Actor, r sdk.Resource, s scn) sdk.Ev {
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
	params       func(c *sdk.Ctx, account, region string) map[string]any
}

func fixed(m map[string]any) func(*sdk.Ctx, string, string) map[string]any {
	return func(*sdk.Ctx, string, string) map[string]any { return m }
}

func pickRes(c *sdk.Ctx, kind, account string) (sdk.Resource, bool) {
	rs := c.World.ResShared(kind, sdk.Query{Account: account})
	if len(rs) == 0 {
		return sdk.Resource{}, false
	}
	return rs[skewIndex(c, len(rs))], true
}

func resName(c *sdk.Ctx, kind, account, fallback string) string {
	if r, ok := pickRes(c, kind, account); ok {
		return r.Name
	}
	return fallback
}

// readParams is the requestParameters the baseline read catalog builds for source's name, so a planted read of
// the same API carries the same shape as a benign one. It panics on a name the catalog does not have: a
// programming error caught by the tests.
func readParams(c *sdk.Ctx, source, name, account, region string) map[string]any { //nolint:unparam // reads in other regions take the same shape
	for _, r := range reads {
		if r.source == source && r.name == name {
			return r.params(c, account, region)
		}
	}
	panic("aws: no baseline read " + source + " " + name)
}

// bucketRead is the requestParameters of an S3 bucket read: the bucket, its virtual-hosted Host and the empty
// sub-resource key that names the call (acl, encryption, location, ...), as real records log them.
func bucketRead(sub string) func(*sdk.Ctx, string, string) map[string]any {
	return func(c *sdk.Ctx, account, _ string) map[string]any {
		b := resName(c, "aws_s3_bucket", account, "example-bucket")
		return map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", sub: ""}
	}
}

// emptySet is the empty item set EC2 logs for a list parameter the caller left out.
func emptySet() map[string]any { return map[string]any{} }

// reads is the catalog of baseline reads: how to build each call's parameters. How often each is made is
// aws.baseline.reads in the configuration (service:Name and a weight). Every name here has a real record in
// corpus/ or an API model, and a row in the event catalog.
var reads = []read{
	{"ec2.amazonaws.com", "DescribeInstances", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"instancesSet": emptySet(), "filterSet": emptySet()}
	}},
	{"ec2.amazonaws.com", "DescribeInstanceStatus", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"instanceId": resName(c, "aws_instance", account, "i-0"+c.Hex(16))}}},
			"filterSet": emptySet(), "includeAllInstances": false}
	}},
	{"ec2.amazonaws.com", "DescribeSecurityGroups", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"securityGroupSet": emptySet(), "filterSet": emptySet()}
	}},
	{"ec2.amazonaws.com", "DescribeVpcs", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"vpcSet": emptySet(), "filterSet": emptySet()}
	}},
	{"ec2.amazonaws.com", "DescribeSubnets", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"subnetSet": emptySet(), "filterSet": emptySet()}
	}},
	{"ec2.amazonaws.com", "DescribeVolumes", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"volumeSet": emptySet(), "filterSet": emptySet()}
	}},
	{"ec2.amazonaws.com", "DescribeNetworkInterfaces", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"networkInterfaceIdSet": emptySet(), "filterSet": emptySet()}
	}},
	{"ec2.amazonaws.com", "DescribeImages", func(*sdk.Ctx, string, string) map[string]any {
		return map[string]any{"executableBySet": emptySet(), "imagesSet": emptySet(), "ownersSet": emptySet(), "filterSet": emptySet()}
	}},
	// The reads below follow real CloudTrail shapes (corpus/real_test_account_shapes.json for EC2 and S3, whose
	// requestParameters do not follow the API models; corpus/aws_cloudtrail_shapes.json for KMS, SSM and Secrets
	// Manager). EC2 keeps its legacy query names: an empty <member>Set for a list the caller left out.
	{"ec2.amazonaws.com", "DescribeRegions", fixed(map[string]any{"regionSet": emptySet(), "allRegions": false})},
	{"ec2.amazonaws.com", "DescribeRouteTables", fixed(map[string]any{"routeTableIdSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeInternetGateways", fixed(map[string]any{"internetGatewayIdSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeNetworkAcls", fixed(map[string]any{"networkAclIdSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeDhcpOptions", fixed(map[string]any{"dhcpOptionsSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeAddresses", fixed(map[string]any{"publicIpsSet": emptySet(), "allocationIdsSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeKeyPairs", fixed(map[string]any{"keySet": emptySet(), "keyPairIdSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeSnapshots", fixed(map[string]any{"snapshotSet": emptySet(), "ownersSet": emptySet(),
		"sharedUsersSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeVpcPeeringConnections", fixed(map[string]any{"vpcPeeringConnectionIdSet": emptySet(), "filterSet": emptySet()})},
	{"ec2.amazonaws.com", "DescribeVpnGateways", fixed(map[string]any{"vpnGatewaySet": emptySet(), "filterSet": emptySet()})},
	{"s3.amazonaws.com", "ListBuckets", fixed(map[string]any{"Host": "s3.amazonaws.com"})},
	// S3 bucket reads name the bucket, the virtual-hosted Host and the empty sub-resource key of the call.
	{"s3.amazonaws.com", "GetBucketAcl", bucketRead("acl")},
	{"s3.amazonaws.com", "GetBucketEncryption", bucketRead("encryption")},
	{"s3.amazonaws.com", "GetBucketLocation", bucketRead("location")},
	{"s3.amazonaws.com", "GetBucketLogging", bucketRead("logging")},
	{"s3.amazonaws.com", "GetBucketVersioning", bucketRead("versioning")},
	{"s3.amazonaws.com", "GetBucketLifecycle", bucketRead("lifecycle")},
	{"s3.amazonaws.com", "GetBucketPolicy", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"bucketName": resName(c, "aws_s3_bucket", account, "example-bucket"), "policy": ""}
	}},
	{"iam.amazonaws.com", "ListRoles", fixed(nil)},
	{"iam.amazonaws.com", "GetRole", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"roleName": managedRoleName(c, account)}
	}},
	{"iam.amazonaws.com", "ListAttachedRolePolicies", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"roleName": managedRoleName(c, account)}
	}},
	{"iam.amazonaws.com", "GetRolePolicy", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"roleName": managedRoleName(c, account), "policyName": inlinePolicy}
	}},
	{"sts.amazonaws.com", "GetCallerIdentity", fixed(nil)},
	{"lambda.amazonaws.com", "ListFunctions20150331", fixed(nil)},
	{"lambda.amazonaws.com", "GetFunction20150331v2", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"functionName": resName(c, "aws_lambda_function", account, "app")}
	}},
	{"lambda.amazonaws.com", "GetFunctionConfiguration20150331v2", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"functionName": resName(c, "aws_lambda_function", account, "app")}
	}},
	{"cloudtrail.amazonaws.com", "DescribeTrails", fixed(map[string]any{"trailNameList": []any{}})},
	{"cloudtrail.amazonaws.com", "GetTrailStatus", func(c *sdk.Ctx, account, _ string) map[string]any {
		if r, ok := pickRes(c, "aws_cloudtrail", account); ok {
			return map[string]any{"name": r.ARN}
		}
		return map[string]any{"name": "org-trail"}
	}},
	{"ssm.amazonaws.com", "GetParameter", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"name": resName(c, "aws_ssm_parameter", account, "/app/config"), "withDecryption": true}
	}},
	{"ssm.amazonaws.com", "GetParameters", func(c *sdk.Ctx, account, _ string) map[string]any {
		var names []any
		for _, r := range c.World.Res("aws_ssm_parameter", sdk.Query{Account: account}) {
			names = append(names, r.Name)
		}
		if len(names) == 0 {
			names = []any{"/app/config"}
		}
		return map[string]any{"names": names, "withDecryption": true}
	}},
	{"ssm.amazonaws.com", "DescribeParameters", fixed(map[string]any{"maxResults": 50})},
	{"logs.amazonaws.com", "DescribeLogGroups", fixed(map[string]any{"limit": 50})},
	{"logs.amazonaws.com", "DescribeLogStreams", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"logGroupName": "/aws/lambda/" + resName(c, "aws_lambda_function", account, "app"),
			"orderBy": "LastEventTime", "descending": true, "limit": 5}
	}},
	{"logs.amazonaws.com", "FilterLogEvents", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"logGroupName": "/aws/lambda/" + resName(c, "aws_lambda_function", account, "app"),
			"filterPattern": sdk.Pick(c, []string{"ERROR", "Exception", "timeout"}), "interleaved": true}
	}},
	{"kms.amazonaws.com", "Decrypt", fixed(map[string]any{"encryptionAlgorithm": "SYMMETRIC_DEFAULT"})},
	{"kms.amazonaws.com", "GenerateDataKey", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"keySpec": "AES_256", "keyId": kmsKeyARN(c, account, region),
			"encryptionContext": map[string]any{"aws:s3:arn": "arn:aws:s3:::" + resName(c, "aws_s3_bucket", account, "example-bucket")}}
	}},
	{"kms.amazonaws.com", "DescribeKey", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"keyId": kmsKeyARN(c, account, region)}
	}},
	{"kms.amazonaws.com", "ListAliases", fixed(map[string]any{"limit": 100})},
	{"kms.amazonaws.com", "ListKeys", fixed(nil)},
	{"kms.amazonaws.com", "GetKeyPolicy", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"keyId": kmsKeyARN(c, account, region), "policyName": "default"}
	}},
	{"kms.amazonaws.com", "GetKeyRotationStatus", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"keyId": kmsKeyARN(c, account, region)}
	}},
	{"kms.amazonaws.com", "ListResourceTags", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"keyId": kmsKeyARN(c, account, region)}
	}},
	{"ssm.amazonaws.com", "DescribeInstanceInformation", fixed(map[string]any{"filters": []any{
		map[string]any{"key": "PingStatus", "values": []any{"Online"}}}})},
	{"secretsmanager.amazonaws.com", "ListSecrets", fixed(map[string]any{"maxResults": 100})},
	{"secretsmanager.amazonaws.com", "GetSecretValue", func(c *sdk.Ctx, account, region string) map[string]any {
		env := c.World.AWSAccounts[account]
		return map[string]any{"secretId": "arn:aws:secretsmanager:" + region + ":" + account + ":secret:" + env + "/app/db-" + c.StableB32(6, "secret", account, region)}
	}},
	// Package, tag and coverage reads (none in the default mix; aws.baseline.reads weighs them). ReadFromRepository
	// is a package manager fetching a package from CodeArtifact, in the shape of the record in the CodeArtifact user
	// guide's CloudTrail page (the package and version in requestParameters, the request's method and URI in
	// additionalEventData: readExtra). ListPackageVersions, GetResources and ListCoverage follow the request members
	// of their API models (botocore codeartifact/2018-09-22, resourcegroupstaggingapi/2017-01-26 and
	// inspector2/2020-06-08), as CloudTrail logs JSON requests: the member names with a lower-case first letter.
	// Their values are synthetic: one npm repository per account, the env tag, the Inspector page size.
	{"codeartifact.amazonaws.com", "ReadFromRepository", func(c *sdk.Ctx, account, _ string) map[string]any {
		p := sdk.Pick(c, npmPackages)
		return map[string]any{"domainName": codeArtifactDomain, "domainOwner": account, "repositoryName": codeArtifactRepo,
			"packageName": p[0], "packageFormat": "npm", "packageVersion": p[1]}
	}},
	{"codeartifact.amazonaws.com", "ListPackageVersions", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"domain": codeArtifactDomain, "domainOwner": account, "repository": codeArtifactRepo,
			"format": "npm", "package": sdk.Pick(c, npmPackages)[0]}
	}},
	{"tagging.amazonaws.com", "GetResources", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"resourcesPerPage": 100, "tagFilters": []any{
			map[string]any{"key": "env", "values": []any{c.World.AWSAccounts[account]}}}}
	}},
	{"inspector2.amazonaws.com", "ListCoverage", fixed(map[string]any{"maxResults": 200})},
	{"inspector2.amazonaws.com", "ListFindings", fixed(map[string]any{"maxResults": 100})},
	{"states.amazonaws.com", "ListExecutions", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"stateMachineArn": stateMachineARN(c, account, region)}
	}},
	{"states.amazonaws.com", "DescribeStateMachine", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"stateMachineArn": stateMachineARN(c, account, region)}
	}},
	{"states.amazonaws.com", "ListTagsForResource", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"resourceArn": stateMachineARN(c, account, region)}
	}},
	{"kinesis.amazonaws.com", "ListShards", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"streamName": resName(c, "aws_kinesis_stream", account, "events"), "maxResults": 100}
	}},
	{"ssm.amazonaws.com", "ListInstanceAssociations", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"InstanceId": resName(c, "aws_instance", account, "i-0"+c.Hex(16))}
	}},
	{"codeartifact.amazonaws.com", "GetAuthorizationToken", func(c *sdk.Ctx, account, _ string) map[string]any {
		return map[string]any{"domain": codeArtifactDomain, "domainOwner": account}
	}},
	{"backup.amazonaws.com", "ListTags", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"ResourceArn": backupVaultARN(c, account, region)}
	}},
	{"elasticloadbalancing.amazonaws.com", "DescribeTargetHealth", func(c *sdk.Ctx, account, region string) map[string]any {
		return map[string]any{"targetGroupArn": targetGroupARN(c, account, region)}
	}},
}

func stateMachineARN(c *sdk.Ctx, account, region string) string {
	return "arn:aws:states:" + region + ":" + account + ":stateMachine:" + resName(c, "aws_sfn_state_machine", account, "app-workflow")
}

func backupVaultARN(c *sdk.Ctx, account, region string) string {
	return "arn:aws:backup:" + region + ":" + account + ":backup-vault:daily"
}

func targetGroupARN(c *sdk.Ctx, account, region string) string {
	id := c.StableB32(12, "target-group", account, region)
	return "arn:aws:elasticloadbalancing:" + region + ":" + account + ":targetgroup/app/" + id
}

// The CodeArtifact domain and repository the package reads name (synthetic): the domain is owned by the account
// the record is in, as an account that hosts its own packages has it.
const (
	codeArtifactDomain = "packages"
	codeArtifactRepo   = "npm-store"
)

// npmUA is the user agent of npm fetching a package (synthetic versions, in the form npm logs).
const npmUA = "npm/10.8.2 node/v20.17.0 linux x64 workspaces/false ci/github-actions"

// npmPackages are the npm packages and versions a package manager fetches from the repository (synthetic).
var npmPackages = [][2]string{{"lodash", "4.17.21"}, {"express", "4.19.2"}, {"react", "18.3.1"}, {"typescript", "5.4.5"}, {"axios", "1.7.2"}}

// readExtra is the record's keys besides requestParameters a catalog read logs, from its request: a package
// fetch names the HTTP method and the request URI of the package's tarball. nil for every other read.
func readExtra(source, name string, params map[string]any) map[string]any {
	if source != "codeartifact.amazonaws.com" || name != "ReadFromRepository" {
		return nil
	}
	pkg, _ := params["packageName"].(string)
	ver, _ := params["packageVersion"].(string)
	return map[string]any{"additionalEventData": map[string]any{"httpMethod": "GET",
		"requestUri": "/npm/" + pkg + "/-/" + pkg + "-" + ver + ".tgz"}}
}

// readName is a read's name in aws.baseline.reads: the service's host prefix, a colon and the API name.
func readName(r read) string { return hostPrefix(r.source) + ":" + r.name }

func init() {
	var names []string
	for _, r := range reads {
		names = append(names, readName(r))
	}
	cfg.RegisterCatalog("aws.baseline.reads", names)
}

// readMix is the configured read mix resolved against the catalog, built once per run.
type readMix struct {
	reads    []read
	weights  []float64
	captured []cfg.AWSCaptured // aws.baseline.captured, after the reads in weights
}

func mix(c *sdk.Ctx) *readMix {
	if m, ok := c.Sessions["aws.reads"].(*readMix); ok {
		return m
	}
	m := &readMix{}
	for _, w := range c.World.AWS.Baseline.Reads {
		for _, r := range reads {
			if readName(r) == w.Call {
				m.reads, m.weights = append(m.reads, r), append(m.weights, w.Weight)
			}
		}
	}
	for _, x := range c.World.AWS.Baseline.Captured {
		if _, ok := capturedSteps()[x.Call]; ok {
			m.captured, m.weights = append(m.captured, x), append(m.weights, x.Weight)
		}
	}
	c.Sessions["aws.reads"] = m
	return m
}

// pickRead draws a read of the mix: a catalog read, or a captured call (ok true) when one is configured.
func pickRead(c *sdk.Ctx) (r read, captured cfg.AWSCaptured, ok bool) {
	m := mix(c)
	i := cfg.ChooseWeighted(c.Float(), m.weights...)
	if i >= len(m.reads) {
		return read{}, m.captured[i-len(m.reads)], true
	}
	return m.reads[i], cfg.AWSCaptured{}, false
}

// kmsKeyARN is the account's application key in region: one stable key per account and region.
func kmsKeyARN(c *sdk.Ctx, account, region string) string {
	id := c.Stable("kms-key", account, region)
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%08x-%04x-4%03x-8%03x-%012x", region, account, uint32(id>>32), uint16(id>>16),
		uint16(id)&0xfff, uint16(id>>48)&0xfff, id&0xffffffffffff)
}

// managedRoleName is a Terraform-managed role of the account (never the break-glass role), for reads.
func managedRoleName(c *sdk.Ctx, account string) string {
	rs := c.World.ResShared("aws_iam_role", sdk.Query{Account: account, Managed: sdk.Managed(true)})
	if len(rs) == 0 {
		return "app-role"
	}
	return rs[skewIndex(c, len(rs))].Name
}

// Baseline is one everyday CloudTrail event, shaped by aws.baseline in the configuration. A planned change (a
// deploy step, a hand-made change, a lookalike) takes the slot when one is due; otherwise it is a read, a console
// sign-in or an Auto Scaling launch.
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	if e, ok := queue(c).Next(c, ts); ok {
		return e
	}
	if e, ok := podPending(c, ts); ok {
		return e
	}
	w := c.World
	b := w.AWSBaseline
	account := prod(c)
	if c.Float() >= b.ProdShare {
		account = staging(c)
	}
	e := b.Events
	// The optional share comes first: at 0 it takes nothing, so the draw picks what it did before the key existed.
	switch sdk.Choose(c, e.EKS, e.Reads, e.ConsoleLogins) {
	case 0:
		return podCall(c, ts, account)
	case 1:
		return baselineRead(c, ts, account)
	}
	return plannedConsoleLogin(c, ts, sdk.PersonAt(c, ts), account)
}

// plannedConsoleLogin is a routine console sign-in through IAM Identity Center by person.
func plannedConsoleLogin(c *sdk.Ctx, ts float64, person sdk.Person, account string) sdk.Ev {
	return consoleLogin(c, ts, baselineSSO(c, ts, person, account, c.World.AWSBaseline.PermissionSet.Console, true), account, "", "")
}

// baselineRead is one read by a service, a person, a running deploy or a script's IAM user. A person reads with
// a permission set (aws.baseline.permission_sets.reads) that grants the call; when none does, the call is denied.
func baselineRead(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	w := c.World
	b := w.AWSBaseline
	r, cr, captured := pickRead(c)
	if captured {
		return capturedRead(c, ts, account, cr.Call, cr.Caller)
	}
	var actor *Actor
	notGranted := false
	rd := b.Readers
	switch sdk.Choose(c, rd.Services, rd.People, rd.CI, rd.IAMUsers, rd.ServiceCalls, rd.OnBehalf, rd.CrossAccount,
		rd.ServiceEvents, rd.S3UserOnBehalf, rd.S3RoleOnBehalf) {
	case 4:
		return serviceCall(c, ts, account)
	case 5:
		return onBehalfDecrypt(c, ts, account)
	case 6:
		return crossAccountAssume(c, ts)
	case 7:
		return ec2ServiceEvent(c, ts, account)
	case 8:
		return s3OnBehalfDecrypt(c, ts, account, false)
	case 9:
		return s3OnBehalfDecrypt(c, ts, account, true)
	case 0:
		actor = serviceActor(c, ts, account)
	case 1:
		var set string
		set, notGranted = readPermissionSet(c, readName(r))
		actor = baselineSSO(c, ts, sdk.PersonAt(c, ts), account, set, false)
	case 2:
		if actor = liveCI(c, ts, account); actor == nil {
			if b.CIReadsInDeploy { // no deploy running: CI makes no calls
				actor = serviceActor(c, ts, account)
			} else { // a CI job outside a deploy, with a session of its own
				_, actor = ciSession(c, ts, account, sdk.Pick(c, w.CIRepos), w.AWS.Events.Deploy.SessionMinutes*60)
			}
		}
	default:
		actor = baselineIAMUser(c, ts, w.OwnedIamUser(), account)
		if actor.dead != credValid {
			return deadUse(c, ts, actor, account, r.source, readName(r))
		}
	}
	if r.name == "ReadFromRepository" && actor.Kind != "service" {
		// a package fetch is the package manager's request, not the SDK's: its own user agent, as the
		// CodeArtifact user guide's example record shows (npm, here)
		b := *actor
		b.UA = npmUA
		actor = &b
	}
	region := "us-east-1"
	if r.source != "iam.amazonaws.com" && r.source != "sts.amazonaws.com" {
		region = sdk.Pick(c, w.AWSRegions)
	}
	params := r.params(c, account, region)
	return Event(c, ts, actor, Call{Source: r.source, Name: r.name, Region: region, Account: account, Params: params, ReadOnly: true,
		Extra: readExtra(r.source, r.name, params), Err: readError(c, actor, r, params, notGranted)})
}

// readPermissionSet picks the permission set of a person's read of call: one of aws.baseline.permission_sets.reads
// whose policy grants it (aws.sso_permission_sets not_granted, and the AWS managed ReadOnlyAccess and
// PowerUserAccess policies: permissionSetGrants). When none grants it, any of them, and denied true.
func readPermissionSet(c *sdk.Ctx, call string) (set string, denied bool) {
	reads := c.World.AWSBaseline.PermissionSet.Reads
	var ok []string
	for _, n := range reads {
		if permissionSetGrants(c, n, call) {
			ok = append(ok, n)
		}
	}
	if len(ok) == 0 {
		return sdk.Pick(c, reads), true
	}
	return sdk.Pick(c, ok), false
}

// errorRows are the configured error codes (aws.baseline.errors.codes) by call and by service, built once per run.
type errorRows map[string][]cfg.AWSErrorCode

func errorTable(c *sdk.Ctx) errorRows {
	if t, ok := c.Sessions["aws.errors"].(errorRows); ok {
		return t
	}
	t := errorRows{}
	for _, e := range c.World.AWSBaseline.Errors.Codes {
		t[e.Call] = append(t[e.Call], e)
	}
	c.Sessions["aws.errors"] = t
	return t
}

// readError is the error of a read, or nil when it succeeds. A read the caller's permission set does not grant
// fails with a denied code of its call or service; any other read fails at aws.baseline.errors.share with a code
// drawn among its call's and service's rows. sts:GetCallerIdentity is never denied: "No permissions are required
// to perform this operation" (https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).
func readError(c *sdk.Ctx, a *Actor, r read, params map[string]any, notGranted bool) *ErrInfo {
	t := errorTable(c)
	never := r.source == "sts.amazonaws.com" && r.name == "GetCallerIdentity"
	callRows, serviceRows := t[readName(r)], t[hostPrefix(r.source)]
	var rows []cfg.AWSErrorCode
	for _, e := range append(append([]cfg.AWSErrorCode(nil), callRows...), serviceRows...) {
		if (notGranted && !e.Denied) || (never && e.Denied) || !(e.Weight > 0) {
			continue
		}
		rows = append(rows, e)
	}
	if len(rows) == 0 {
		if notGranted && !never { // validation requires a denied row; this keeps a hand-built world safe
			return &ErrInfo{"AccessDenied", "Access Denied"}
		}
		return nil
	}
	if !notGranted && !(c.Float() < effectiveErrorShare(callRows, serviceRows, c.World.AWSBaseline.Errors.Share)) {
		return nil
	}
	ws := make([]float64, len(rows))
	for i, e := range rows {
		ws[i] = e.Weight
	}
	e := rows[cfg.ChooseWeighted(c.Float(), ws...)]
	return &ErrInfo{e.Code, errorMessage(e.Message, a, hostPrefix(r.source)+":"+apiName(r.name), params)}
}

// effectiveErrorShare lets a call-specific row override its service row, which in turn overrides the global rate.
func effectiveErrorShare(callRows, serviceRows []cfg.AWSErrorCode, fallback float64) float64 {
	for _, rows := range [][]cfg.AWSErrorCode{callRows, serviceRows} {
		for _, e := range rows {
			if e.Share != nil {
				return *e.Share
			}
		}
	}
	return fallback
}

// errorMessage fills a configured message: {caller} is the caller's ARN (an AWS service's name when it has none),
// {action} the IAM action and {p.<key>} a request parameter.
func errorMessage(msg string, a *Actor, action string, params map[string]any) string {
	caller, _ := a.Identity["arn"].(string)
	if caller == "" {
		caller, _ = a.Identity["invokedBy"].(string)
	}
	msg = strings.ReplaceAll(msg, "{caller}", caller)
	msg = strings.ReplaceAll(msg, "{action}", action)
	for k, v := range params {
		if strings.Contains(msg, "{p."+k+"}") {
			msg = strings.ReplaceAll(msg, "{p."+k+"}", fmt.Sprint(v))
		}
	}
	return msg
}

// scaleOut is an Auto Scaling group launching one instance: RunInstances by the service-linked role. AWS
// documents the request parameters of RunInstances (ImageId, MinCount, MaxCount, InstanceType, SubnetId,
// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RunInstances.html); the launch template an ASG
// really sends is not documented as a CloudTrail shape, so none is claimed. The new instance is not in the
// fictional world, so no resource is listed; the label is a write by a service, hence planned_in_code false.
func scaleOut(c *sdk.Ctx, ts float64, account string) sdk.Ev {
	id := "i-" + c.Hex(17)
	itype := sdk.Pick(c, []string{"m7g.large", "c7g.xlarge", "t4g.medium"})
	image := "ami-" + c.Hex(17)
	return Event(c, ts, AutoScaling(c, account), Call{Source: "ec2.amazonaws.com", Name: "RunInstances", Region: sdk.Pick(c, c.World.AWSRegions), Account: account,
		Params: map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"imageId": image, "minCount": 1, "maxCount": 1}}},
			"instanceType": itype, "subnetId": "subnet-" + c.Hex(17)},
		Response: map[string]any{"reservationId": "r-" + c.Hex(17), "ownerId": account,
			"instancesSet": map[string]any{"items": []any{map[string]any{"instanceId": id, "imageId": image, "instanceType": itype}}}}})
}

// stateMachines are the world's state machines per account, in world order: the ones aws.generate_resources
// added (aws.resources has no state_machines key, so generated ones are all there are).
func stateMachines(w *sdk.World) map[string][]sdk.Resource {
	out := map[string][]sdk.Resource{}
	for _, r := range w.Resources {
		if r.Kind == "aws_states_state_machine" {
			out[r.Account] = append(out[r.Account], r)
		}
	}
	return out
}

// executionStarter draws the workload of a planned execution (aws.events.start_execution): a Lambda function or an
// ECS task, in the proportions aws.baseline.services gives them.
func executionStarter(c *sdk.Ctx, ts float64, account string) *Actor {
	s := c.World.AWS.Baseline.Services
	svc := "lambda"
	if cfg.ChooseWeighted(c.Float(), s.Lambda, s.ECSTask) == 1 {
		svc = "ecs_task"
	}
	return workload(c, ts, svc, account)
}

// startExecution is a workload (caller draws it) starting one execution of one of the account's state machines:
// the machine drawn with aws.resource_skew, about a quarter of the requests naming a version or
// alias of the machine. The response's executionArn is the execution the truth row's After carries; it names
// the machine, never the qualifier.
func startExecution(c *sdk.Ctx, ts float64, account string, machines []sdk.Resource, caller func() *Actor) sdk.Ev {
	m := machines[skewIndex(c, len(machines))]
	arn := m.ARN
	if c.Float() < 0.25 {
		arn += ":" + sdk.Pick(c, []string{"prod", "live", "1", "2"})
	}
	name := c.Hex(8)
	a := caller()
	return Event(c, ts, a, Call{Source: "states.amazonaws.com", Name: "StartExecution", Region: m.Region, Account: account,
		Params: map[string]any{"stateMachineArn": arn, "name": name, "input": fmt.Sprintf(`{"batch": "%s"}`, c.Hex(8))},
		Response: map[string]any{"executionArn": "arn:aws:states:" + m.Region + ":" + account + ":execution:" + m.Name + ":" + name,
			"startDate": sdk.ISO(ts, false)}})
}

func wrapAssume(rec map[string]any, a *Actor, ts float64, account string, s scn) sdk.Ev {
	lab := sdk.NewLabel(rec["eventID"].(string), Kind, sdk.LabelOpts{Scenario: s.scenario, Incident: s.incident, Attribution: a.Attribution, CI: true})
	return sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: account, Region: "us-east-1"}
}

// serviceActor is the identity of a services read, picked by aws.baseline.services. Lambda functions and ECS tasks
// call as their role (see workload). Auto Scaling acts as an AssumedRole through its service-linked role (see
// AutoScaling), for reads as for writes, so one service never carries two identity types. CloudFormation and
// Config keep the AWSService type: the AWS documentation says that type appears when "an AWS account owned by an
// AWS service assumes" a role in the customer's account, and no cited public record shows another shape for them.
func serviceActor(c *sdk.Ctx, ts float64, account string) *Actor {
	s := c.World.AWS.Baseline.Services
	switch cfg.ChooseWeighted(c.Float(), s.Lambda, s.ECSTask, s.AutoScaling, s.CloudFormation, s.Config) {
	case 0:
		return workload(c, ts, "lambda", account)
	case 1:
		return workload(c, ts, "ecs_task", account)
	case 2:
		return AutoScaling(c, account)
	case 3:
		return Service("cloudformation.amazonaws.com")
	}
	return Service("config.amazonaws.com")
}

// ciRepo is the i-th configured CI repository, wrapping around when fewer are configured.
func ciRepo(c *sdk.Ctx, i int) sdk.CIRepo { return c.World.CIRepos[i%len(c.World.CIRepos)] }
