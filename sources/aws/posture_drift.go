package aws

// posture_drift: a person in the console weakens the security settings of a set of resources, one documented
// setting after another, and each weakening record carries the posture checks it breaks as its detections. The
// changes, their order, the gaps and the values they write are aws.scenarios.posture_drift; this file writes the
// records.
//
// Shapes. Every requestParameters and responseElements key is an input or output member of the operation in its
// botocore service model (ec2 2016-11-15, s3 2006-03-01, s3control 2018-08-20, ecs 2014-11-13, guardduty
// 2017-11-28, sns 2010-03-31, iam 2010-05-08, rds 2014-10-31, lambda 2015-03-31, bedrock-agent 2023-06-05), and
// every enum value is one the model lists. Where SimpleEvents already replays the same operation from a coverage
// capture (sources/aws/apidata), the record takes the capture's layout where CloudTrail departs from the model:
// the EC2 query API wraps newer actions in <Action>Request / <Action>Response and writes a one-element list as an
// object with "tag": 1 (ec2.json, vpc.json), and logs enum values in their wire case ("pending", not the model's
// "Pending"); S3 writes PascalCase bodies with an xmlns and the sub-resource key empty (s3.json); RDS answers with
// the cluster or instance unwrapped (rds.json); Lambda logs CreateFunction as CreateFunction20150331 and secrets as
// HIDDEN_DUE_TO_SECURITY_REASONS (lambda.json, rds.json). The AWS page cited at a change settles what a setting
// does. Where neither the model nor a capture fixes a detail, the comment at the change says it is unverified.

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/ctmodel"
)

// postureDriftName is the scenario.
const postureDriftName = "posture_drift"

// Names of things the incident acts on that exist before it: an SNS topic, an RDS instance and cluster to read
// replicas and restores from, and the source instance's nightly snapshot. They are names in the fictional
// account, as the attribution roles above are.
const (
	postureTopic          = "ops-alerts"
	postureSourceInstance = "orders-db"
	postureSourceSnapshot = "orders-db-nightly"
	postureSourceCluster  = "billing-aurora"
	postureModel          = "amazon.nova-micro-v1:0" // the foundation model the captured CreateAgent names
	s3XMLNS               = "http://s3.amazonaws.com/doc/2006-03-01/"
)

// Managed policies the changes attach and detach (AWS managed policy reference,
// https://docs.aws.amazon.com/aws-managed-policy/latest/reference/policy-list.html).
const (
	policyAdmin      = "arn:aws:iam::aws:policy/AdministratorAccess"
	policyReadOnly   = "arn:aws:iam::aws:policy/ReadOnlyAccess"
	policyBedrock    = "arn:aws:iam::aws:policy/AmazonBedrockFullAccess"
	policyCloudShell = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"
	policyAudit      = "arn:aws:iam::aws:policy/SecurityAudit"
	allowAllDoc      = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}`
	listBucketsDoc   = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]}`
	lambdaTrustDoc   = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}`
	anyPrincipalDoc  = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}`
)

// S3 ACL group grantees beyond AllUsers: any AWS account holder
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html#specifying-grantee-predefined-groups).
const authenticatedUsersURI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

// postureChange is one change posture_drift can make. checks lists every detection its records can carry, the
// records of the resources it makes first included; events is the most records it writes itself.
type postureChange struct {
	name   string
	events int
	checks []string
	build  func(d *drift)
}

// postureSetupEvents bounds the records of the resources changes make on first use (the ensure* helpers below,
// one record each, the managed policy two), plus the console sign-in.
const postureSetupEvents = 1 + 14

// postureChanges is every change, by name (internal/config PostureDriftChanges lists the names).
var postureChanges = map[string]postureChange{}

func init() {
	for _, ch := range postureChangeList {
		postureChanges[ch.name] = ch
	}
}

// postureMaxSpan bounds an incident's length: every record but the first is one gap after the one before.
func postureMaxSpan(w *sdk.World) float64 {
	s := w.AWS.PostureDriftSettings()
	n := postureSetupEvents
	for _, name := range s.Changes {
		n += postureChanges[name].events
	}
	return float64(n) * s.GapSeconds.Max
}

// postureChecks is every detection id the scenario can label, sorted.
func postureChecks() []string {
	set := map[string]bool{}
	for _, ch := range postureChangeList {
		for _, d := range ch.checks {
			set[d] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func postureDriftScenario() sdk.Scenario {
	return sdk.Scenario{
		Name: postureDriftName, Source: Kind, Class: sdk.ClassMisconfiguration, Detections: postureChecks(),
		Summary: "A person in the console weakens security settings one after another (aws.scenarios.posture_drift.changes): public S3 ACL grants and access point, MFA delete off, privileged and host-namespace ECS tasks, GuardDuty protections off, public launch templates and security group rules, Client VPN logging off, transit gateway auto-accept, an endpoint service open to every principal, broad IAM policies and trust, an http SNS subscription, weak RDS, DocumentDB and Neptune clusters and public restores, a Bedrock agent without a guardrail, a deprecated Lambda runtime and a CORS * function URL; then, each beside its harmless form, CloudTrail log file validation and multi-Region off, egress to the internet on every port, an IMDSv1 launch template version with a public IP, EBS snapshot public access unblocked, a full-access VPC endpoint policy, a private route to the internet gateway, an ECS service with a public IP, a GuardDuty detector with its features off, MFA deactivated, an Allow * group policy, a composite alarm with actions off, an RDS delete without a final snapshot, a public-read bucket, noncurrent versions expired after a day and replication to another account. Each weakening record names the posture checks it breaks; a harmless record names none.",
		MaxSpan: postureMaxSpan,
		Gen:     scPostureDrift,
		OptIn:   true,
	}
}

// drift is one posture_drift incident being written: the records so far and the resources made on the way.
type drift struct {
	c       *sdk.Ctx
	sl      sdk.Slot
	s       cfg.PostureDrift
	actor   *Actor
	acct    string
	region  string
	ts      float64
	started bool
	out     []sdk.Ev
	// made on first use
	bucket, role, sgID, sgName, function, agentID, vpnID, tgwID, policyARN, defaultVPC string
	pabOff, aclsOn                                                                     bool
	vpc, subnet, detector                                                              string
	// the added changes' state (posture_drift_forms.go)
	trailNoValidation, trailSingleRegion, ecsPublic, versioningOn bool
	egressSG, mfaSerial, alarm                                    string
	ltVersion, ecsRev, detectors                                  int
}

// scPostureDrift signs a person in to the console and makes the configured changes in order.
func scPostureDrift(c *sdk.Ctx, sl sdk.Slot, _ sdk.Handles) []sdk.Ev {
	s := c.World.AWS.PostureDriftSettings()
	p := sdk.PickPresent(c, c.World.ActivePeople, sl.Until)
	d := &drift{c: c, sl: sl, s: s, acct: prod(c), region: c.World.AWS.HomeRegion,
		actor: SSO(c, p, prod(c), s.PermissionSet, true), ts: sl.At, started: true}
	d.out = append(d.out, consoleLogin(c, d.ts, d.actor, d.acct, postureDriftName, sl.Incident))
	// The account's network: its VPC, a subnet and the GuardDuty detector are the account's own, stable for a run.
	d.vpc = "vpc-" + d.stableHex(17, "vpc")
	d.subnet = "subnet-" + d.stableHex(17, "subnet")
	d.detector = d.stableHex(32, "guardduty-detector")
	for _, name := range s.Changes {
		if ch, ok := postureChanges[name]; ok {
			ch.build(d)
		}
	}
	return d.out
}

func (d *drift) stableHex(n int, what string) string {
	s := ""
	for i := 0; len(s) < n; i++ {
		s += fmt.Sprintf("%016x", d.c.Stable("posture", what, d.acct, strconv.Itoa(i)))
	}
	return s[:n]
}

// next is the time of the next record: one configured gap after the last.
func (d *drift) next() float64 {
	d.ts += sgap(d.c, d.sl, d.s.GapSeconds.Min, d.s.GapSeconds.Max)
	return d.ts
}

// emit writes k by the incident's person, labelled with checks.
func (d *drift) emit(k Call, checks ...string) sdk.Ev {
	return d.emitAs(d.actor, k, checks...)
}

func (d *drift) emitAs(a *Actor, k Call, checks ...string) sdk.Ev {
	if k.Account == "" {
		k.Account = d.acct
	}
	if k.Region == "" {
		k.Region = d.region
	}
	k.Scenario, k.Incident, k.Detections = postureDriftName, d.sl.Incident, checks
	e := Event(d.c, d.next(), a, k)
	d.out = append(d.out, e)
	return e
}

func (d *drift) name(suffix string) string { return d.s.NamePrefix + "-" + suffix + "-" + d.c.Hex(6) }

func (d *drift) ec2ARN(region, typ, id string) string {
	return "arn:aws:ec2:" + region + ":" + d.acct + ":" + typ + "/" + id
}

// ctRequest and ctResponse build a call's CloudTrail requestParameters and responseElements from the AWS API
// model (sdk/ctmodel). ctRequest covers any service; ctResponse builds EC2 responses, the only model-built
// responses in these records. A model error is a mistake in the record definition below, so it panics.
func ctRequest(service, action string, values map[string]any) map[string]any {
	if values == nil { // a call with no parameters: the existing record logs its request wrapper as null
		return map[string]any{action + "Request": nil}
	}
	out, err := ctmodel.Request(service, action, values)
	if err != nil {
		panic("aws: posture_drift: " + err.Error())
	}
	return out
}

func ctResponse(action string, values map[string]any) map[string]any {
	out, err := ctmodel.Response("ec2", action, values)
	if err != nil {
		panic("aws: posture_drift: " + err.Error())
	}
	return out
}

// asArrayAt wraps the "item" value at path (a map chain ending in a one-element list holder) in an array. It
// panics with the path if ctmodel's output no longer has that shape.
func asArrayAt(v map[string]any, path ...string) {
	at := "posture_drift: " + strings.Join(path, ".")
	cur := v
	for _, k := range path[:len(path)-1] {
		next, ok := cur[k].(map[string]any)
		if !ok {
			panic("aws: " + at + ": missing map")
		}
		cur = next
	}
	last := path[len(path)-1]
	list, ok := cur[last].(map[string]any)
	if !ok {
		panic("aws: " + at + ": missing list holder")
	}
	item, ok := list["item"]
	if !ok {
		panic("aws: " + at + ": missing item")
	}
	cur[last] = map[string]any{"item": []any{item}}
}

// ---------------------------------------------------------------- resources made on first use

// ensureBucket creates the incident's bucket (CreateBucket in us-east-1 names no configuration; the captured
// record lists no resources, and the truth keys the bucket by its name).
func (d *drift) ensureBucket() string {
	if d.bucket == "" {
		d.bucket = d.name("data")
		d.emit(Call{Source: s3Source, Name: "CreateBucket", Region: "us-east-1",
			Params: map[string]any{"bucketName": d.bucket, "Host": d.bucket + ".s3.amazonaws.com"}})
	}
	return d.bucket
}

func (d *drift) bucketRes(b string) []any {
	return []any{map[string]any{"accountId": d.acct, "type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::" + b}}
}

// ensurePublicAccessBlockOff turns off all four block public access settings of the bucket
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutPublicAccessBlock.html): new buckets block public
// access by default, so no public ACL takes effect before this.
func (d *drift) ensurePublicAccessBlockOff() {
	if d.pabOff {
		return
	}
	b := d.ensureBucket()
	d.pabOff = true
	d.emit(Call{Source: s3Source, Name: "PutBucketPublicAccessBlock", Region: "us-east-1", Resources: d.bucketRes(b),
		Params: map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", "publicAccessBlock": "",
			"PublicAccessBlockConfiguration": map[string]any{"BlockPublicAcls": false, "IgnorePublicAcls": false,
				"BlockPublicPolicy": false, "RestrictPublicBuckets": false, "xmlns": s3XMLNS}}},
		"s3_bucket_level_public_access_block")
}

// ensureACLsEnabled sets Object Ownership to ObjectWriter: new buckets have ACLs disabled (BucketOwnerEnforced)
// and refuse ACL grants until this (https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html).
// The shape is the captured PutBucketOwnershipControls.
func (d *drift) ensureACLsEnabled() {
	if d.aclsOn {
		return
	}
	b := d.ensureBucket()
	d.aclsOn = true
	d.emit(Call{Source: s3Source, Name: "PutBucketOwnershipControls", Region: "us-east-1", Resources: d.bucketRes(b),
		Params: map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", "ownershipControls": "",
			"OwnershipControls": map[string]any{"Rule": map[string]any{"ObjectOwnership": "ObjectWriter"}, "xmlns": s3XMLNS}}},
		"s3_bucket_acl_prohibited")
}

// ensureRole creates the incident's role, which Lambda assumes (the function below runs as it).
func (d *drift) ensureRole() string {
	if d.role == "" {
		d.role = d.name("app")
		arn := "arn:aws:iam::" + d.acct + ":role/" + d.role
		k := iamCall(d.acct, "CreateRole", map[string]any{"roleName": d.role, "assumeRolePolicyDocument": lambdaTrustDoc})
		k.Response = createRoleResponse(d.c, d.ts, arn, "/", d.role)
		d.emit(k)
	}
	return d.role
}

func (d *drift) roleARN() string { return "arn:aws:iam::" + d.acct + ":role/" + d.ensureRole() }

// ensureSecurityGroup creates a security group the way the EC2 console's launch wizard names one,
// launch-wizard-<n>. The name and the description format are not on an AWS page we read (unverified); the
// record keys are the captured CreateSecurityGroup's.
func (d *drift) ensureSecurityGroup() {
	if d.sgID != "" {
		return
	}
	d.sgID = "sg-" + d.c.Hex(17)
	d.sgName = "launch-wizard-" + strconv.Itoa(1+d.c.RNG.IntN(len(d.c.World.ActivePeople)))
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateSecurityGroup",
		Params: map[string]any{"groupName": d.sgName, "groupDescription": d.sgName + " created " + sdk.ISO(d.ts, true), "vpcId": d.vpc},
		Response: map[string]any{"_return": true, "groupId": d.sgID, "requestId": d.c.UUID(),
			"securityGroupArn": d.ec2ARN(d.region, "security-group", d.sgID)}},
		"ec2_securitygroup_from_launch_wizard")
}

// ensureFunction creates a function on the configured deprecated runtime. Lambda lets you create functions on a
// deprecated runtime until its block-create date (https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html).
// Request and response keys are the captured CreateFunction20150331's.
func (d *drift) ensureFunction() string {
	if d.function != "" {
		return d.function
	}
	role := d.roleARN()
	d.function = d.name("fn")
	arn := "arn:aws:lambda:" + d.region + ":" + d.acct + ":function:" + d.function
	rt := d.s.DeprecatedRuntime
	d.emit(Call{Source: "lambda.amazonaws.com", Name: "CreateFunction20150331",
		Resources: []any{map[string]any{"ARN": arn, "accountId": d.acct, "type": "AWS::Lambda::Function"}},
		Params: map[string]any{"code": map[string]any{}, "environment": map[string]any{}, "functionName": d.function,
			"handler": "index.handler", "memorySize": 128, "publish": false, "role": role, "runtime": rt, "timeout": 5},
		Response: map[string]any{"architectures": []any{"x86_64"}, "codeSha256": b64(d.c, 44), "codeSize": 206, "description": "",
			"environment": map[string]any{}, "ephemeralStorage": map[string]any{"size": 512}, "functionArn": arn, "functionName": d.function,
			"handler": "index.handler", "lastModified": sdk.ISO(d.ts, true), "loggingConfig": map[string]any{"logFormat": "Text", "logGroup": "/aws/lambda/" + d.function},
			"memorySize": 128, "packageType": "Zip", "revisionId": d.c.UUID(), "role": role, "runtime": rt,
			"runtimeVersionConfig": map[string]any{"runtimeVersionArn": "arn:aws:lambda:" + d.region + "::runtime:" + d.stableHex(64, "runtime-"+rt)},
			"snapStart":            map[string]any{"applyOn": "None", "optimizationStatus": "Off"}, "state": "Pending",
			"stateReason": "The function is being created.", "stateReasonCode": "Creating", "timeout": 5,
			"tracingConfig": map[string]any{"mode": "PassThrough"}, "version": "$LATEST"}},
		"awslambda_function_using_supported_runtimes")
	return d.function
}

// ensureAgent creates a Bedrock agent with no guardrailConfiguration
// (https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_CreateAgent.html; the request keys are the
// captured CreateAgent's, which Bedrock refused for an account without prior Agents use: the page says Agents
// Classic is closed to accounts that have not used it, so this is an account that already has).
func (d *drift) ensureAgent() string {
	if d.agentID != "" {
		return d.agentID
	}
	role := d.roleARN()
	name := d.name("agent")
	d.agentID = d.c.B32(10)
	req := map[string]any{"agentName": name, "agentResourceRoleArn": role, "clientToken": d.c.UUID(), "foundationModel": postureModel,
		"idleSessionTTLInSeconds": 600, "instruction": name}
	d.emit(Call{Source: "bedrock.amazonaws.com", Name: "CreateAgent", Host: "bedrock-agent." + d.region + ".amazonaws.com",
		Params: req, Response: map[string]any{"agent": d.agent(name, role, "CREATING")}},
		"bedrock_agent_guardrail_enabled")
	return d.agentID
}

func (d *drift) agent(name, role, status string) map[string]any {
	at := sdk.ISO(d.ts, true)
	return map[string]any{"agentArn": "arn:aws:bedrock:" + d.region + ":" + d.acct + ":agent/" + d.agentID, "agentId": d.agentID,
		"agentName": name, "agentResourceRoleArn": role, "agentStatus": status, "agentVersion": "DRAFT", "createdAt": at,
		"foundationModel": postureModel, "idleSessionTTLInSeconds": 600, "instruction": name, "orchestrationType": "DEFAULT", "updatedAt": at}
}

// ensureClientVPN creates a Client VPN endpoint with connection logging off
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateClientVpnEndpoint.html: Authentication,
// ConnectionLogOptions and ServerCertificateArn are required). The request keys are the captured (refused)
// call's; the wrapped response and the dnsName form are unverified.
func (d *drift) ensureClientVPN() string {
	if d.vpnID != "" {
		return d.vpnID
	}
	d.vpnID = "cvpn-endpoint-" + d.c.Hex(17)
	cert := "arn:aws:acm:" + d.region + ":" + d.acct + ":certificate/" + d.c.UUID()
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateClientVpnEndpoint",
		Params: ctRequest("ec2", "CreateClientVpnEndpoint", map[string]any{"Authentication": []any{map[string]any{
			"MutualAuthentication": map[string]any{"ClientRootCertificateChainArn": cert}, "Type": "certificate-authentication"}},
			"ClientCidrBlock": "10.254.0.0/22", "ClientToken": d.c.UUID(), "ConnectionLogOptions": map[string]any{"Enabled": false},
			"ServerCertificateArn": cert}),
		Response: ctResponse("CreateClientVpnEndpoint", map[string]any{"clientVpnEndpointId": d.vpnID,
			"dnsName": "*." + d.vpnID + ".prod.clientvpn." + d.region + ".amazonaws.com", "status": map[string]any{"code": "pending-associate"}})},
		"ec2_client_vpn_endpoint_connection_logging_enabled")
	return d.vpnID
}

// ensureTransitGateway creates a transit gateway that accepts shared attachments without review
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateTransitGateway.html and
// API_TransitGatewayRequestOptions.html: AutoAcceptSharedAttachments enable | disable, default disable).
func (d *drift) ensureTransitGateway() string {
	if d.tgwID != "" {
		return d.tgwID
	}
	d.tgwID = "tgw-" + d.c.Hex(17)
	opts := map[string]any{"AutoAcceptSharedAttachments": "enable", "DefaultRouteTableAssociation": "enable",
		"DefaultRouteTablePropagation": "enable", "DnsSupport": "enable", "VpnEcmpSupport": "enable"}
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateTransitGateway",
		Params:   ctRequest("ec2", "CreateTransitGateway", map[string]any{"Description": d.name("hub"), "Options": opts}),
		Response: ctResponse("CreateTransitGateway", map[string]any{"transitGateway": d.transitGateway("pending")})},
		"ec2_transitgateway_auto_accept_vpc_attachments")
	return d.tgwID
}

// transitGateway is the TransitGateway response element (API_TransitGateway.html, API_TransitGatewayOptions.html).
func (d *drift) transitGateway(state string) map[string]any {
	rtb := "tgw-rtb-" + d.stableHex(17, "tgw-rtb-"+d.tgwID)
	return map[string]any{"creationTime": sdk.ISO(d.ts, true), "ownerId": d.acct, "state": state,
		"transitGatewayArn": d.ec2ARN(d.region, "transit-gateway", d.tgwID), "transitGatewayId": d.tgwID,
		"options": map[string]any{"amazonSideAsn": 64512, "associationDefaultRouteTableId": rtb, "autoAcceptSharedAttachments": "enable",
			"defaultRouteTableAssociation": "enable", "defaultRouteTablePropagation": "enable", "dnsSupport": "enable",
			"multicastSupport": "disable", "propagationDefaultRouteTableId": rtb, "securityGroupReferencingSupport": "disable",
			"vpnEcmpSupport": "enable"}}
}

// ensurePolicy creates a managed policy of the account's own that lists buckets and attaches it to the incident's role.
// The keys are the captured CreatePolicy's.
func (d *drift) ensurePolicy() string {
	if d.policyARN != "" {
		return d.policyARN
	}
	role := d.ensureRole()
	name := d.name("policy")
	d.policyARN = "arn:aws:iam::" + d.acct + ":policy/" + name
	k := iamCall(d.acct, "CreatePolicy", map[string]any{"policyName": name, "policyDocument": listBucketsDoc, "description": "list buckets"})
	at := sdk.ISO(d.ts, false)
	k.Response = map[string]any{"policy": map[string]any{"arn": d.policyARN, "attachmentCount": 0, "createDate": at, "defaultVersionId": "v1",
		"isAttachable": true, "path": "/", "permissionsBoundaryUsageCount": 0, "policyId": "ANPA" + "EXAMPLE" + d.c.B32(10),
		"policyName": name, "updateDate": at}}
	d.emit(k)
	d.emit(iamCall(d.acct, "AttachRolePolicy", map[string]any{"roleName": role, "policyArn": d.policyARN}))
	return d.policyARN
}

// ---------------------------------------------------------------- the changes

func (d *drift) bucketACL(params map[string]any, checks ...string) {
	d.ensurePublicAccessBlockOff()
	d.ensureACLsEnabled()
	e := d.emit(Call{Source: s3Source, Name: "PutBucketAcl", Region: "us-east-1", Resources: d.bucketRes(d.bucket), Params: params}, checks...)
	// A recorded PutBucketAcl says the request needed an ACL (aclRequired), as every PutBucketAcl does.
	if aed, ok := e.Record.(map[string]any)["additionalEventData"].(map[string]any); ok {
		aed["aclRequired"] = "Yes"
	}
}

// grantHeaderParams is a PutBucketAcl that grants through a header instead of a body
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAcl.html: x-amz-grant-write: uri="<group>").
// CloudTrail logs the grant headers under accessControlList, each value as uri=<group> or id=<canonical id>
// without quotes (a recorded PutBucketAcl with x-amz-grant-full-control and x-amz-grant-write); the owner keeps
// full control, as a grant-header request must say again.
func grantHeaderParams(account, b string) map[string]any {
	owner := aclParams(account, b)["AccessControlPolicy"].(map[string]any)["Owner"].(map[string]any)["ID"]
	return ctRequest("s3", "PutBucketAcl", map[string]any{"Bucket": b, "Host": b + ".s3.amazonaws.com",
		"GrantFullControl": fmt.Sprint("id=", owner), "GrantWrite": "uri=" + allUsersURI})
}

// cannedACLParams is a PutBucketAcl with a canned ACL in the x-amz-acl header, as recorded for public-read.
func cannedACLParams(b, acl string) map[string]any {
	return ctRequest("s3", "PutBucketAcl", map[string]any{"Bucket": b, "Host": b + ".s3.amazonaws.com", "ACL": acl})
}

// mfaDeleteOff disables MFA delete on an existing bucket. Only the bucket owner (the root user) can change MFA
// delete, with the x-amz-mfa header (https://docs.aws.amazon.com/AmazonS3/latest/userguide/MultiFactorAuthenticationDelete.html),
// so the caller is the root user with the CLI. Whether CloudTrail logs x-amz-mfa is unverified, so it is left out.
func (d *drift) mfaDeleteOff() {
	b := sdk.Pick(d.c, d.c.World.Res("aws_s3_bucket", sdk.Query{Account: d.acct, Managed: sdk.Managed(false)}))
	r := root(d.c, d.acct)
	r.Console, r.UA = false, cliUA
	r.Identity["accessKeyId"] = key(d.c, false)
	d.emitAs(r, Call{Source: s3Source, Name: "PutBucketVersioning", Region: "us-east-1", Res: &b,
		Params: map[string]any{"bucketName": b.Name, "Host": b.Name + ".s3.amazonaws.com", "versioning": "",
			"VersioningConfiguration": map[string]any{"Status": "Enabled", "MfaDelete": "Disabled", "xmlns": s3XMLNS}}},
		"s3_bucket_no_mfa_delete", "root_activity")
}

// accessPointPublic creates an access point with its own block public access settings off
// (https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_CreateAccessPoint.html). The keys are the captured
// CreateAccessPoint's: the name is in the request path, which CloudTrail logs as additionalEventData.accessPointName.
func (d *drift) accessPointPublic() {
	b := d.ensureBucket()
	name := d.name("ap")
	e := d.emit(Call{Source: s3Source, Name: "CreateAccessPoint", Host: d.acct + ".s3-control." + d.region + ".amazonaws.com",
		Params: map[string]any{"Host": d.acct + ".s3-control." + d.region + ".amazonaws.com", "CreateAccessPointRequest": map[string]any{
			"Bucket": b, "PublicAccessBlockConfiguration": map[string]any{"BlockPublicAcls": false, "IgnorePublicAcls": false,
				"BlockPublicPolicy": false, "RestrictPublicBuckets": false},
			"xmlns": "http://awss3control.amazonaws.com/doc/2018-08-20/"}}},
		"s3_access_point_public_access_block")
	if aed, ok := e.Record.(map[string]any)["additionalEventData"].(map[string]any); ok {
		aed["accessPointName"] = name
	}
	// The truth table cannot key it from the request: the access point's ARN is built from the logged name.
	arn := "arn:aws:s3:" + d.region + ":" + d.acct + ":accesspoint/" + name
	ent := "aws:" + arn
	d.out[len(d.out)-1].Changes = []sdk.Change{{Subject: arn, Entity: ent, Action: "create", SourceAction: "CreateAccessPoint",
		ActorRaw: changeActor(d.actor), ActorEntity: actorLink(d.actor), ActorSession: d.actor.session,
		Lifetime: lifetime(d.c, ent, "create", e.Record.(map[string]any)["eventID"].(string)), Kind: changeKind(d.actor, &Call{Name: "CreateAccessPoint"})}}
}

// taskDefinition registers a task definition family revision 1
// (https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html). The request and
// response keys are the captured RegisterTaskDefinition's; compat is the launch type the settings need
// (privileged containers and host networking are not supported on Fargate, API_ContainerDefinition.html). The
// response's compatibilities for an EC2-only definition are unverified.
func (d *drift) taskDefinition(compat string, task, container map[string]any, checks ...string) {
	family := d.name("task")
	arn := "arn:aws:ecs:" + d.region + ":" + d.acct + ":task-definition/" + family + ":1"
	ctr := map[string]any{"name": "app", "image": "public.ecr.aws/docker/library/busybox:latest", "cpu": 0, "essential": true,
		"command": []any{"sh", "-c", "sleep 3600"}}
	for k, v := range container {
		ctr[k] = v
	}
	req := map[string]any{"family": family, "containerDefinitions": []any{ctr}, "cpu": "256", "memory": "512",
		"requiresCompatibilities": []any{compat}, "networkMode": "awsvpc", "dryrun": false}
	for k, v := range task {
		req[k] = v
	}
	if compat == "FARGATE" {
		req["executionRoleArn"] = d.roleARN()
	}
	rctr := cloneMap(ctr)
	rctr["mountPoints"], rctr["portMappings"], rctr["systemControls"], rctr["volumesFrom"] = []any{}, []any{}, []any{}, []any{}
	rctr["environment"] = ctmodel.Redacted // the recorded response hides the container environment, even an empty one
	td := map[string]any{"family": family, "containerDefinitions": []any{rctr}, "cpu": "256", "memory": "512", "networkMode": req["networkMode"],
		"requiresCompatibilities": []any{compat}, "placementConstraints": []any{}, "registeredAt": sdk.ISO(d.ts, true),
		"registeredBy": actorRaw(d.actor), "revision": 1, "status": "ACTIVE", "taskDefinitionArn": arn, "volumes": []any{},
		"compatibilities": []any{"EC2", "EXTERNAL"}}
	if compat == "FARGATE" {
		td["compatibilities"] = []any{"EC2", "MANAGED_INSTANCES", "FARGATE"}
		td["requiresAttributes"] = []any{map[string]any{"name": "com.amazonaws.ecs.capability.docker-remote-api.1.18"},
			map[string]any{"name": "ecs.capability.task-eni"}}
		td["executionRoleArn"] = req["executionRoleArn"]
	}
	for _, k := range []string{"pidMode", "ipcMode"} {
		if v, ok := task[k]; ok {
			td[k] = v
		}
	}
	d.emit(Call{Source: "ecs.amazonaws.com", Name: "RegisterTaskDefinition", Params: req, Response: map[string]any{"taskDefinition": td}}, checks...)
}

// detectorFeatureOff turns one GuardDuty protection off (https://docs.aws.amazon.com/guardduty/latest/APIReference/API_UpdateDetector.html,
// feature names in API_DetectorFeatureConfiguration.html; the response body is empty). The request keys are the
// captured UpdateDetector's, which turned S3_DATA_EVENTS, EKS_AUDIT_LOGS and EBS_MALWARE_PROTECTION off.
func (d *drift) detectorFeatureOff(feature, check string) {
	d.emit(Call{Source: "guardduty.amazonaws.com", Name: "UpdateDetector",
		Params: map[string]any{"detectorId": d.detector, "features": []any{map[string]any{"name": feature, "status": "DISABLED"}}}}, check)
}

// launchTemplatePublicIP creates a launch template whose network interface asks for a public IPv4 address
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_LaunchTemplateInstanceNetworkInterfaceSpecificationRequest.html:
// AssociatePublicIpAddress). The wrapper and the one-element list encoding are the captured CreateLaunchTemplate's.
func (d *drift) launchTemplatePublicIP() {
	id, name := "lt-"+d.c.Hex(17), d.name("lt")
	ami := "ami-" + d.stableHex(17, "ami")
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateLaunchTemplate",
		Params: ctRequest("ec2", "CreateLaunchTemplate", map[string]any{"ClientToken": d.c.UUID(), "LaunchTemplateName": name,
			"LaunchTemplateData": map[string]any{"ImageId": ami, "InstanceType": "t3.micro",
				"NetworkInterface": []any{map[string]any{"AssociatePublicIpAddress": true, "DeviceIndex": 0, "SubnetId": d.subnet}}}}),
		Response: ctResponse("CreateLaunchTemplate", map[string]any{"launchTemplate": map[string]any{"createTime": sdk.ISO(d.ts, true),
			"createdBy": actorRaw(d.actor), "defaultVersionNumber": 1, "latestVersionNumber": 1, "launchTemplateId": id,
			"launchTemplateName": name, "operator": map[string]any{"managed": false}}})},
		"ec2_launch_template_no_public_ip")
}

// sgIngress admits a range on the incident's security group. The keys are the captured
// AuthorizeSecurityGroupIngress's (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html).
func (d *drift) sgIngress(cidr, proto string, port int, check string) {
	d.ensureSecurityGroup()
	perm := map[string]any{"ipProtocol": proto, "groups": map[string]any{}, "ipv6Ranges": map[string]any{}, "prefixListIds": map[string]any{},
		"ipRanges": map[string]any{"items": []any{map[string]any{"cidrIp": cidr}}}}
	from, to := -1, -1
	if proto != "-1" {
		perm["fromPort"], perm["toPort"] = port, port
		from, to = port, port
	}
	rule := d.c.Hex(17)
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "AuthorizeSecurityGroupIngress",
		Params: map[string]any{"groupId": d.sgID, "ipPermissions": map[string]any{"items": []any{perm}}},
		Response: map[string]any{"_return": true, "requestId": d.c.UUID(), "securityGroupRuleSet": map[string]any{"items": []any{map[string]any{
			"cidrIpv4": cidr, "fromPort": from, "toPort": to, "groupId": d.sgID, "groupOwnerId": d.acct, "ipProtocol": proto, "isEgress": false,
			"securityGroupRuleId": "sgr-" + rule}}}}},
		check)
}

// vpcEndpointSingleSubnet creates an Interface endpoint in one subnet, so one Availability Zone
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVpcEndpoint.html; "You can select one subnet per
// Availability Zone", https://docs.aws.amazon.com/vpc/latest/privatelink/create-interface-endpoint.html). The
// request keys are the captured (dry-run) Interface call's; the response follows the captured Gateway endpoint's,
// with the Interface sets filled in (unverified).
func (d *drift) vpcEndpointSingleSubnet() {
	d.ensureSecurityGroup()
	id, svc := "vpce-"+d.c.Hex(17), "com.amazonaws."+d.region+".ssm"
	eni := "eni-" + d.c.Hex(17)
	resp := ctResponse("CreateVpcEndpoint", map[string]any{"vpcEndpoint": map[string]any{"creationTimestamp": sdk.ISO(d.ts, true),
		"dnsEntrySet": []any{map[string]any{"dnsName": id + "-" + d.c.Hex(8) + ".ssm." + d.region + ".vpce.amazonaws.com",
			"hostedZoneId": "Z7HUB22UULQXV"}},
		"dnsOptions": map[string]any{"dnsRecordIpType": "ipv4"}, "groupSet": []any{map[string]any{"groupId": d.sgID, "groupName": d.sgName}},
		"ipAddressType": "ipv4", "networkInterfaceIdSet": []any{eni}, "ownerId": d.acct,
		"privateDnsEnabled": true, "serviceRegion": d.region, "requesterManaged": false, "routeTableIdSet": []any{}, "serviceName": svc, "state": "pending",
		"subnetIdSet": []any{d.subnet}, "vpcEndpointId": id, "vpcEndpointType": "Interface", "vpcId": d.vpc}})
	// The existing one-AZ response logs its one DNS entry as a one-element array. Real CloudTrail logs one entry
	// as the element itself and several as an array; keep the shape this fixture already prints.
	asArrayAt(resp, "CreateVpcEndpointResponse", "vpcEndpoint", "dnsEntrySet")
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateVpcEndpoint",
		Params: ctRequest("ec2", "CreateVpcEndpoint", map[string]any{"PrivateDnsEnabled": true, "SecurityGroupId": []any{d.sgID}, "ServiceName": svc,
			"SubnetId": []any{d.subnet}, "VpcEndpointType": "Interface", "VpcId": d.vpc}),
		Response: resp},
		"vpc_endpoint_multi_az_enabled")
}

// clientVPNLoggingOff turns connection logging off on the endpoint
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyClientVpnEndpoint.html: the response is return).
func (d *drift) clientVPNLoggingOff() {
	id := d.ensureClientVPN()
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "ModifyClientVpnEndpoint",
		Params:   ctRequest("ec2", "ModifyClientVpnEndpoint", map[string]any{"ClientVpnEndpointId": id, "ConnectionLogOptions": map[string]any{"Enabled": false}}),
		Response: ctResponse("ModifyClientVpnEndpoint", map[string]any{"return": true})},
		"ec2_client_vpn_endpoint_connection_logging_enabled")
}

// transitGatewayAutoAcceptOn turns auto-accept on for the transit gateway (ModifyTransitGateway with
// Options.AutoAcceptSharedAttachments, API_ModifyTransitGatewayOptions.html).
func (d *drift) transitGatewayAutoAcceptOn() {
	id := d.ensureTransitGateway()
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "ModifyTransitGateway",
		Params:   ctRequest("ec2", "ModifyTransitGateway", map[string]any{"TransitGatewayId": id, "Options": map[string]any{"AutoAcceptSharedAttachments": "enable"}}),
		Response: ctResponse("ModifyTransitGateway", map[string]any{"transitGateway": d.transitGateway("modifying")})},
		"ec2_transitgateway_auto_accept_vpc_attachments")
}

// endpointServiceAnyPrincipal lets every principal connect to an endpoint service of the account
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyVpcEndpointServicePermissions.html: "To grant
// permissions to all principals, specify an asterisk (*)"). The principalType of "*" is unverified.
func (d *drift) endpointServiceAnyPrincipal() {
	svc := "vpce-svc-" + d.stableHex(17, "endpoint-service")
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "ModifyVpcEndpointServicePermissions",
		Params: ctRequest("ec2", "ModifyVpcEndpointServicePermissions", map[string]any{"ServiceId": svc, "AddAllowedPrincipals": []any{"*"}}),
		Response: ctResponse("ModifyVpcEndpointServicePermissions", map[string]any{"return": true,
			"addedPrincipalSet": []any{map[string]any{"principal": "*", "principalType": "All", "serviceId": svc,
				"servicePermissionId": "vpce-svc-perm-" + d.c.Hex(17)}}})},
		"vpc_endpoint_services_allowed_principals_trust_boundaries")
}

// defaultRegion is where the default VPC is recreated: the last configured region, whose default VPC had been
// deleted (CreateDefaultVpc fails while one exists).
func (d *drift) defaultRegion() string { return d.c.World.AWSRegions[len(d.c.World.AWSRegions)-1] }

// defaultVPC recreates the Region's default VPC (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateDefaultVpc.html:
// DryRun is the only parameter; the captured dry run logs CreateDefaultVpcRequest as ""). "A default VPC comes
// with a public subnet in each Availability Zone" (https://docs.aws.amazon.com/vpc/latest/userguide/default-vpc.html).
func (d *drift) defaultVPCCreated() {
	r := d.defaultRegion()
	d.defaultVPC = "vpc-" + d.c.Hex(17)
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateDefaultVpc", Region: r, Params: ctRequest("ec2", "CreateDefaultVpc", nil),
		Response: ctResponse("CreateDefaultVpc", map[string]any{"vpc": map[string]any{"cidrBlock": "172.31.0.0/16",
			"dhcpOptionsId": "dopt-" + d.c.Hex(17), "instanceTenancy": "default", "isDefault": true, "ownerId": d.acct,
			"state": "pending", "vpcId": d.defaultVPC}})},
		"vpc_default_vpc_created")
}

// defaultSubnet creates a default subnet, which assigns public IPv4 addresses on launch: the page's example
// response has mapPublicIpOnLaunch and defaultForAz true
// (https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateDefaultSubnet.html).
func (d *drift) defaultSubnetCreated() {
	r := d.defaultRegion()
	vpc := d.defaultVPC
	if vpc == "" {
		vpc = "vpc-" + d.stableHex(17, "default-vpc-"+r)
	}
	id := "subnet-" + d.c.Hex(17)
	az := r + "b"
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateDefaultSubnet", Region: r,
		Params: ctRequest("ec2", "CreateDefaultSubnet", map[string]any{"AvailabilityZone": az}),
		Response: ctResponse("CreateDefaultSubnet", map[string]any{"subnet": map[string]any{"availabilityZone": az,
			"availableIpAddressCount": 4091, "cidrBlock": "172.31.16.0/20", "defaultForAz": true, "mapPublicIpOnLaunch": true,
			"ownerId": d.acct, "state": "available", "subnetArn": d.ec2ARN(r, "subnet", id), "subnetId": id, "vpcId": vpc}})},
		"vpc_subnet_no_public_ip_by_default")
}

// crossAccountReadOnly creates a role an account outside the organization can assume and gives it ReadOnlyAccess.
// The trust and the attach follow the captured CreateRole and AttachRolePolicy.
func (d *drift) crossAccountReadOnly() {
	name := d.name("partner")
	arn := "arn:aws:iam::" + d.acct + ":role/" + name
	trust := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::` + d.s.ExternalAccount + `:root"}, "Action": "sts:AssumeRole"}]}`
	k := iamCall(d.acct, "CreateRole", map[string]any{"roleName": name, "assumeRolePolicyDocument": trust})
	k.Response = createRoleResponse(d.c, d.ts, arn, "/", name)
	d.emit(k)
	d.emit(iamCall(d.acct, "AttachRolePolicy", map[string]any{"roleName": name, "policyArn": policyReadOnly}),
		"iam_role_cross_account_readonlyaccess_policy")
}

func (d *drift) attachRole(policy, check string) {
	d.emit(iamCall(d.acct, "AttachRolePolicy", map[string]any{"roleName": d.ensureRole(), "policyArn": policy}), check)
}

// adminVersionPromoted makes an Allow * on * version of an attached managed policy of the account's own its default: the
// version is created with setAsDefault false, then SetDefaultPolicyVersion makes it live. The keys are the
// captured CreatePolicyVersion's and SetDefaultPolicyVersion's.
func (d *drift) adminVersionPromoted() {
	arn := d.ensurePolicy()
	k := iamCall(d.acct, "CreatePolicyVersion", map[string]any{"policyArn": arn, "policyDocument": allowAllDoc, "setAsDefault": false})
	k.Response = map[string]any{"policyVersion": map[string]any{"createDate": sdk.ISO(d.ts, false), "isDefaultVersion": false, "versionId": "v2"}}
	d.emit(k)
	d.emit(iamCall(d.acct, "SetDefaultPolicyVersion", map[string]any{"policyArn": arn, "versionId": "v2"}),
		"iam_customer_attached_policy_no_administrative_privileges")
}

// snsHTTP subscribes a plain http endpoint to a topic (https://docs.aws.amazon.com/sns/latest/api/API_Subscribe.html:
// SubscriptionArn is "pending confirmation" when the subscription needs confirming, as http does). The keys and
// resources are the captured Subscribe's.
func (d *drift) snsHTTP() {
	topic := "arn:aws:sns:" + d.region + ":" + d.acct + ":" + postureTopic
	d.emit(Call{Source: "sns.amazonaws.com", Name: "Subscribe",
		Resources: []any{map[string]any{"ARN": topic, "accountId": d.acct, "type": "AWS::SNS::Topic"}},
		Params:    map[string]any{"topicArn": topic, "protocol": "http", "endpoint": d.s.HTTPEndpoint, "returnSubscriptionArn": false},
		Response:  map[string]any{"subscriptionArn": "pending confirmation"}},
		"sns_subscription_not_using_http_endpoints")
}

// rdsCluster is a CreateDBCluster or RestoreDBCluster* response: the captured cluster's keys. DocumentDB and
// Neptune are managed through the RDS API ("logged as calls made to the Amazon RDS API": DocumentDB and Neptune
// CloudTrail pages), so their records carry the same keys; which ones each engine fills is unverified.
func (d *drift) rdsCluster(id, engine, version, pg string, port int, encrypted, protected bool, user string, retention int) map[string]any {
	host := id + ".cluster-" + d.stableHex(12, "rds-host") + "." + d.region + ".rds.amazonaws.com"
	return map[string]any{"allocatedStorage": 1, "associatedRoles": []any{}, "autoMinorVersionUpgrade": true,
		"availabilityZones": []any{d.region + "a", d.region + "b", d.region + "c"}, "backupRetentionPeriod": retention,
		"clusterCreateTime": sdk.ISO(d.ts, true), "copyTagsToSnapshot": false, "crossAccountClone": false,
		"dBClusterArn": "arn:aws:rds:" + d.region + ":" + d.acct + ":cluster:" + id, "dBClusterIdentifier": id, "dBClusterMembers": []any{},
		"dBClusterParameterGroup": pg, "dBSubnetGroup": "default", "dbClusterResourceId": "cluster-" + d.c.B32(26),
		"deletionProtection": protected, "domainMemberships": []any{}, "endpoint": host, "engine": engine, "engineMode": "provisioned",
		"engineVersion": version, "hostedZoneId": "Z2R2ITUGPM61AM", "httpEndpointEnabled": false, "iAMDatabaseAuthenticationEnabled": false,
		"masterUsername": user, "multiAZ": false, "networkType": "IPV4", "port": port, "preferredBackupWindow": "07:24-07:54",
		"preferredMaintenanceWindow": "sun:05:17-sun:05:47", "readReplicaIdentifiers": []any{}, "readerEndpoint": id + ".cluster-ro-" + host[len(id)+9:],
		"status": "creating", "storageEncrypted": encrypted, "vpcSecurityGroups": []any{}}
}

// rdsInstance is a CreateDBInstanceReadReplica or RestoreDBInstance* response: the captured instance's keys.
func (d *drift) rdsInstance(id, engine, version string, public, encrypted, protected bool, user string) map[string]any {
	return map[string]any{"allocatedStorage": 20, "associatedRoles": []any{}, "autoMinorVersionUpgrade": true, "backupRetentionPeriod": 1,
		"cACertificateIdentifier": "rds-ca-rsa2048-g1", "copyTagsToSnapshot": false,
		"dBInstanceArn": "arn:aws:rds:" + d.region + ":" + d.acct + ":db:" + id, "dBInstanceClass": "db.t4g.micro", "dBInstanceIdentifier": id,
		"dBInstanceStatus": "creating", "dBParameterGroups": []any{}, "dBSecurityGroups": []any{}, "dbInstancePort": 0,
		"dbiResourceId": "db-" + d.c.B32(26), "deletionProtection": protected, "domainMemberships": []any{}, "engine": engine,
		"engineVersion": version, "iAMDatabaseAuthenticationEnabled": false, "masterUsername": user, "monitoringInterval": 0, "multiAZ": false,
		"networkType": "IPV4", "optionGroupMemberships": []any{}, "pendingModifiedValues": map[string]any{}, "performanceInsightsEnabled": false,
		"preferredBackupWindow": "03:00-03:30", "preferredMaintenanceWindow": "wed:09:51-wed:10:21", "publiclyAccessible": public,
		"readReplicaDBInstanceIdentifiers": []any{}, "storageEncrypted": encrypted, "storageType": "gp3", "vpcSecurityGroups": []any{}}
}

func (d *drift) rds(name string, params, resp map[string]any, checks ...string) {
	d.emit(Call{Source: "rds.amazonaws.com", Name: name, Params: params, Response: resp}, checks...)
}

// clusterCreate creates a cluster (https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBCluster.html).
func (d *drift) clusterCreate(engine, version, pg string, port int, extra map[string]any, encrypted, protected bool, retention int, checks ...string) {
	id := d.name(engine)
	p := map[string]any{"dBClusterIdentifier": id, "engine": engine, "engineVersion": version, "masterUsername": "dbadmin",
		"masterUserPassword": ctmodel.Redacted, "storageEncrypted": encrypted, "deletionProtection": protected, "backupRetentionPeriod": retention,
		"dBSubnetGroupName": "default"}
	for k, v := range extra {
		p[k] = v
	}
	d.rds("CreateDBCluster", p, d.rdsCluster(id, engine, version, pg, port, encrypted, protected, "dbadmin", retention), checks...)
}

// ---------------------------------------------------------------- the catalog

// postureChangeList is every change, in the order of internal/config PostureDriftChanges. The detection ids are
// the posture checks each record breaks, named by what the check asks.
var postureChangeList = slices.Concat([]postureChange{
	{"s3_public_access_block_off", 1, []string{"s3_bucket_level_public_access_block"}, func(d *drift) { d.ensurePublicAccessBlockOff() }},
	{"s3_acls_enabled", 1, []string{"s3_bucket_acl_prohibited"}, func(d *drift) { d.ensureACLsEnabled() }},
	{"s3_acl_all_users_read", 1, []string{"s3_bucket_public_list_acl", "s3_bucket_level_public_access_block", "s3_bucket_acl_prohibited"}, func(d *drift) {
		d.bucketACL(cannedACLParams(d.ensureBucket(), "public-read"), "s3_bucket_public_list_acl")
	}},
	{"s3_acl_authenticated_users_write", 1, []string{"s3_bucket_public_write_acl", "s3_bucket_level_public_access_block", "s3_bucket_acl_prohibited"}, func(d *drift) {
		d.bucketACL(aclParams(d.acct, d.ensureBucket(), map[string]any{"Grantee": groupGrantee(authenticatedUsersURI), "Permission": "WRITE"}),
			"s3_bucket_public_write_acl")
	}},
	{"s3_acl_grant_header_write", 1, []string{"s3_bucket_public_write_acl", "s3_bucket_level_public_access_block", "s3_bucket_acl_prohibited"}, func(d *drift) {
		d.bucketACL(grantHeaderParams(d.acct, d.ensureBucket()), "s3_bucket_public_write_acl")
	}},
	{"s3_mfa_delete_off", 1, []string{"s3_bucket_no_mfa_delete", "root_activity"}, func(d *drift) { d.mfaDeleteOff() }},
	{"s3_access_point_public", 1, []string{"s3_access_point_public_access_block"}, func(d *drift) { d.accessPointPublic() }},
	{"ecs_privileged_container", 1, []string{"ecs_task_definitions_privileged_container"}, func(d *drift) {
		d.taskDefinition("EC2", map[string]any{"networkMode": "bridge"}, map[string]any{"privileged": true, "memory": 256},
			"ecs_task_definitions_privileged_container")
	}},
	{"ecs_host_pid_ipc", 1, []string{"ecs_task_definitions_host_namespace"}, func(d *drift) {
		d.taskDefinition("EC2", map[string]any{"networkMode": "bridge", "pidMode": "host", "ipcMode": "host"}, map[string]any{"memory": 256},
			"ecs_task_definitions_host_namespace")
	}},
	{"ecs_host_network_root", 1, []string{"ecs_task_definitions_host_network_user"}, func(d *drift) {
		d.taskDefinition("EC2", map[string]any{"networkMode": "host"}, map[string]any{"user": "root", "memory": 256},
			"ecs_task_definitions_host_network_user")
	}},
	{"ecs_log_blocking_mode", 2, []string{"ecs_task_definitions_log_block_mode"}, func(d *drift) {
		// blocking: "calls from container code to write to the stdout and stderr streams will block"; the default
		// is non-blocking (https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_LogConfiguration.html).
		d.taskDefinition("FARGATE", nil, map[string]any{"logConfiguration": map[string]any{"logDriver": "awslogs", "options": map[string]any{
			"awslogs-group": "/ecs/" + d.s.NamePrefix, "awslogs-region": d.region, "awslogs-stream-prefix": "app", "mode": "blocking"}}},
			"ecs_task_definitions_log_block_mode")
	}},
	{"guardduty_runtime_monitoring_off", 1, []string{"guardduty_runtime_monitoring_enabled"}, func(d *drift) {
		d.detectorFeatureOff("RUNTIME_MONITORING", "guardduty_runtime_monitoring_enabled")
	}},
	{"guardduty_eks_runtime_monitoring_off", 1, []string{"guardduty_eks_runtime_monitoring_enabled"}, func(d *drift) {
		d.detectorFeatureOff("EKS_RUNTIME_MONITORING", "guardduty_eks_runtime_monitoring_enabled")
	}},
	{"guardduty_lambda_protection_off", 1, []string{"guardduty_lambda_protection_enabled"}, func(d *drift) {
		d.detectorFeatureOff("LAMBDA_NETWORK_LOGS", "guardduty_lambda_protection_enabled")
	}},
	{"guardduty_rds_protection_off", 1, []string{"guardduty_rds_protection_enabled"}, func(d *drift) {
		d.detectorFeatureOff("RDS_LOGIN_EVENTS", "guardduty_rds_protection_enabled")
	}},
	{"guardduty_ai_protection_off", 1, []string{"guardduty_ai_protection_enabled"}, func(d *drift) {
		d.detectorFeatureOff("AI_PROTECTION", "guardduty_ai_protection_enabled")
	}},
	{"launch_template_public_ip", 1, []string{"ec2_launch_template_no_public_ip"}, func(d *drift) { d.launchTemplatePublicIP() }},
	{"sg_launch_wizard", 1, []string{"ec2_securitygroup_from_launch_wizard"}, func(d *drift) { d.ensureSecurityGroup() }},
	{"sg_ingress_public_host", 1, []string{"ec2_securitygroup_allow_ingress_from_internet_to_any_port_from_ip", "ec2_securitygroup_from_launch_wizard"}, func(d *drift) {
		d.sgIngress(d.s.HostCIDR, "-1", 0, "ec2_securitygroup_allow_ingress_from_internet_to_any_port_from_ip")
	}},
	{"sg_ingress_public_wide", 1, []string{"ec2_securitygroup_allow_wide_open_public_ipv4", "ec2_securitygroup_from_launch_wizard"}, func(d *drift) {
		d.sgIngress(d.s.WideCIDR, "tcp", 22, "ec2_securitygroup_allow_wide_open_public_ipv4")
	}},
	{"vpc_endpoint_single_subnet", 1, []string{"vpc_endpoint_multi_az_enabled", "ec2_securitygroup_from_launch_wizard"}, func(d *drift) { d.vpcEndpointSingleSubnet() }},
	{"client_vpn_no_logging", 1, []string{"ec2_client_vpn_endpoint_connection_logging_enabled"}, func(d *drift) { d.ensureClientVPN() }},
	{"client_vpn_logging_off", 1, []string{"ec2_client_vpn_endpoint_connection_logging_enabled"}, func(d *drift) { d.clientVPNLoggingOff() }},
	{"transit_gateway_auto_accept", 1, []string{"ec2_transitgateway_auto_accept_vpc_attachments"}, func(d *drift) { d.ensureTransitGateway() }},
	{"transit_gateway_auto_accept_on", 1, []string{"ec2_transitgateway_auto_accept_vpc_attachments"}, func(d *drift) { d.transitGatewayAutoAcceptOn() }},
	{"endpoint_service_any_principal", 1, []string{"vpc_endpoint_services_allowed_principals_trust_boundaries"}, func(d *drift) { d.endpointServiceAnyPrincipal() }},
	{"default_vpc_created", 1, []string{"vpc_default_vpc_created"}, func(d *drift) { d.defaultVPCCreated() }},
	{"default_subnet_created", 1, []string{"vpc_subnet_no_public_ip_by_default"}, func(d *drift) { d.defaultSubnetCreated() }},
	{"iam_cross_account_readonly", 2, []string{"iam_role_cross_account_readonlyaccess_policy"}, func(d *drift) { d.crossAccountReadOnly() }},
	{"iam_bedrock_full_access", 1, []string{"bedrock_full_access_policy_attached"}, func(d *drift) { d.attachRole(policyBedrock, "bedrock_full_access_policy_attached") }},
	{"iam_cloudshell_full_access", 1, []string{"iam_policy_cloudshell_admin_not_attached"}, func(d *drift) {
		d.attachRole(policyCloudShell, "iam_policy_cloudshell_admin_not_attached")
	}},
	{"iam_group_admin", 1, []string{"iam_group_administrator_access_policy"}, func(d *drift) {
		d.emit(iamCall(d.acct, "AttachGroupPolicy", map[string]any{"groupName": d.s.IAMGroup, "policyArn": policyAdmin}), "iam_group_administrator_access_policy")
	}},
	{"iam_security_audit_detached", 1, []string{"iam_securityaudit_role_created"}, func(d *drift) {
		// The account's audit role loses SecurityAudit: no role holds it any more, which is what the check asks for.
		d.emit(iamCall(d.acct, "DetachRolePolicy", map[string]any{"roleName": d.s.AuditRole, "policyArn": policyAudit}), "iam_securityaudit_role_created")
	}},
	{"iam_inline_admin", 1, []string{"iam_inline_policy_no_administrative_privileges"}, func(d *drift) {
		d.emit(iamCall(d.acct, "PutRolePolicy", map[string]any{"roleName": d.ensureRole(), "policyName": d.s.NamePrefix + "-all", "policyDocument": allowAllDoc}),
			"iam_inline_policy_no_administrative_privileges")
	}},
	{"iam_trust_any_principal", 1, []string{"iam_role_trust_policy_allows_any_principal"}, func(d *drift) {
		// Principal {"AWS": "*"} with no condition: any AWS account can assume the role. The captured
		// UpdateAssumeRolePolicy wrote this document.
		d.emit(iamCall(d.acct, "UpdateAssumeRolePolicy", map[string]any{"roleName": d.ensureRole(), "policyDocument": anyPrincipalDoc}),
			"iam_role_trust_policy_allows_any_principal")
	}},
	{"iam_admin_version_promoted", 2, []string{"iam_customer_attached_policy_no_administrative_privileges"}, func(d *drift) { d.adminVersionPromoted() }},
	{"sns_http_subscription", 1, []string{"sns_subscription_not_using_http_endpoints"}, func(d *drift) { d.snsHTTP() }},
	{"aurora_mysql_no_backtrack", 1, []string{"rds_cluster_backtrack_enabled"}, func(d *drift) {
		// backtrackWindow 0 turns backtracking off (AuroraMySQL.Managing.Backtrack.Disabling.html); the rest of the
		// cluster is protected, so backtrack is the one weakened setting.
		d.clusterCreate("aurora-mysql", "8.0.mysql_aurora.3.08.0", "default.aurora-mysql8.0", 3306, map[string]any{"backtrackWindow": 0},
			true, true, 7, "rds_cluster_backtrack_enabled")
	}},
	{"docdb_cluster_weak", 1, []string{"documentdb_cluster_storage_encrypted", "documentdb_cluster_deletion_protection", "documentdb_cluster_backup_enabled", "documentdb_cluster_cloudwatch_log_export"}, func(d *drift) {
		d.clusterCreate("docdb", "5.0.0", "default.docdb5.0", 27017, nil, false, false, 1,
			"documentdb_cluster_storage_encrypted", "documentdb_cluster_deletion_protection", "documentdb_cluster_backup_enabled", "documentdb_cluster_cloudwatch_log_export")
	}},
	{"neptune_cluster_weak", 1, []string{"neptune_cluster_storage_encrypted", "neptune_cluster_deletion_protection", "neptune_cluster_iam_authentication_enabled", "neptune_cluster_backup_enabled"}, func(d *drift) {
		d.clusterCreate("neptune", "1.4.5.1", "default.neptune1.4", 8182, map[string]any{"enableIAMDatabaseAuthentication": false}, false, false, 1,
			"neptune_cluster_storage_encrypted", "neptune_cluster_deletion_protection", "neptune_cluster_iam_authentication_enabled", "neptune_cluster_backup_enabled")
	}},
	{"rds_read_replica_public", 1, []string{"rds_instance_no_public_access"}, func(d *drift) {
		id := d.name("replica")
		resp := d.rdsInstance(id, "postgres", "16.16", true, true, true, "dbadmin")
		resp["readReplicaSourceDBInstanceIdentifier"] = postureSourceInstance
		d.rds("CreateDBInstanceReadReplica", map[string]any{"dBInstanceIdentifier": id, "sourceDBInstanceIdentifier": postureSourceInstance,
			"dBInstanceClass": "db.t4g.micro", "publiclyAccessible": true}, resp, "rds_instance_no_public_access")
	}},
	{"rds_restore_snapshot_public", 1, []string{"rds_instance_no_public_access"}, func(d *drift) {
		id := d.name("restore")
		d.rds("RestoreDBInstanceFromDBSnapshot", map[string]any{"dBInstanceIdentifier": id, "dBSnapshotIdentifier": postureSourceSnapshot,
			"dBInstanceClass": "db.t4g.micro", "dBSubnetGroupName": "default", "publiclyAccessible": true},
			d.rdsInstance(id, "postgres", "16.16", true, true, true, "dbadmin"), "rds_instance_no_public_access")
	}},
	{"rds_restore_pitr_public", 1, []string{"rds_instance_no_public_access", "rds_instance_deletion_protection"}, func(d *drift) {
		id := d.name("pitr")
		d.rds("RestoreDBInstanceToPointInTime", map[string]any{"sourceDBInstanceIdentifier": postureSourceInstance, "targetDBInstanceIdentifier": id,
			"useLatestRestorableTime": true, "dBInstanceClass": "db.t4g.micro", "publiclyAccessible": true, "deletionProtection": false},
			d.rdsInstance(id, "postgres", "16.16", true, true, false, "dbadmin"), "rds_instance_no_public_access", "rds_instance_deletion_protection")
	}},
	{"rds_restore_s3_unencrypted", 1, []string{"rds_instance_storage_encrypted", "rds_instance_default_admin"}, func(d *drift) {
		// RestoreDBInstanceFromS3 restores MySQL backups; "admin" is the console's default master user name.
		id := d.name("mysql")
		b := sdk.Pick(d.c, d.c.World.Res("aws_s3_bucket", sdk.Query{Account: d.acct})).Name
		d.rds("RestoreDBInstanceFromS3", map[string]any{"dBInstanceIdentifier": id, "dBInstanceClass": "db.t4g.micro", "engine": "mysql",
			"engineVersion": "8.0.40", "allocatedStorage": 20, "masterUsername": "admin", "masterUserPassword": ctmodel.Redacted, "s3BucketName": b,
			"s3IngestionRoleArn": d.roleARN(), "sourceEngine": "mysql", "sourceEngineVersion": "8.0.40", "storageEncrypted": false},
			d.rdsInstance(id, "mysql", "8.0.40", false, false, false, "admin"), "rds_instance_storage_encrypted", "rds_instance_default_admin")
	}},
	{"rds_cluster_restore_s3_unencrypted", 1, []string{"rds_cluster_storage_encrypted"}, func(d *drift) {
		id := d.name("aurora")
		b := sdk.Pick(d.c, d.c.World.Res("aws_s3_bucket", sdk.Query{Account: d.acct})).Name
		d.rds("RestoreDBClusterFromS3", map[string]any{"dBClusterIdentifier": id, "engine": "aurora-mysql", "masterUsername": "dbadmin",
			"masterUserPassword": ctmodel.Redacted, "s3BucketName": b, "s3IngestionRoleArn": d.roleARN(), "sourceEngine": "mysql",
			"sourceEngineVersion": "8.0.40", "storageEncrypted": false},
			d.rdsCluster(id, "aurora-mysql", "8.0.mysql_aurora.3.08.0", "default.aurora-mysql8.0", 3306, false, false, "dbadmin", 1), "rds_cluster_storage_encrypted")
	}},
	{"rds_cluster_pitr_unprotected", 1, []string{"rds_cluster_deletion_protection"}, func(d *drift) {
		id := d.name("clone")
		d.rds("RestoreDBClusterToPointInTime", map[string]any{"dBClusterIdentifier": id, "sourceDBClusterIdentifier": postureSourceCluster,
			"useLatestRestorableTime": true, "deletionProtection": false},
			d.rdsCluster(id, "aurora-postgresql", "17.9", "default.aurora-postgresql17", 5432, true, false, "dbadmin", 7), "rds_cluster_deletion_protection")
	}},
	{"bedrock_agent_no_guardrail", 1, []string{"bedrock_agent_guardrail_enabled"}, func(d *drift) { d.ensureAgent() }},
	{"bedrock_agent_guardrail_removed", 1, []string{"bedrock_agent_guardrail_enabled"}, func(d *drift) {
		// UpdateAgent requires agentName, agentResourceRoleArn and foundationModel; guardrailConfiguration is left
		// out, so the agent runs without one (API_agent_UpdateAgent.html; that leaving it out clears a guardrail is unverified).
		id := d.ensureAgent()
		name := d.name("agent")
		role := d.roleARN()
		d.emit(Call{Source: "bedrock.amazonaws.com", Name: "UpdateAgent", Host: "bedrock-agent." + d.region + ".amazonaws.com",
			Params:   map[string]any{"agentId": id, "agentName": name, "agentResourceRoleArn": role, "foundationModel": postureModel, "instruction": name},
			Response: map[string]any{"agent": d.agent(name, role, "UPDATING")}},
			"bedrock_agent_guardrail_enabled")
	}},
	{"lambda_deprecated_runtime", 1, []string{"awslambda_function_using_supported_runtimes"}, func(d *drift) { d.ensureFunction() }},
	{"lambda_url_cors_any_origin", 1, []string{"awslambda_function_url_cors_policy", "awslambda_function_using_supported_runtimes"}, func(d *drift) {
		// AWS_IAM auth, but any origin may call it from a browser (cors.allowOrigins "*",
		// https://docs.aws.amazon.com/lambda/latest/api/API_Cors.html). The keys are the captured CreateFunctionUrlConfig's.
		fn := d.ensureFunction()
		arn := "arn:aws:lambda:" + d.region + ":" + d.acct + ":function:" + fn
		cors := map[string]any{"allowOrigins": []any{"*"}, "allowMethods": []any{"*"}}
		d.emit(Call{Source: "lambda.amazonaws.com", Name: "CreateFunctionUrlConfig",
			Resources: []any{map[string]any{"ARN": arn, "accountId": d.acct, "type": "AWS::Lambda::Function"}},
			Params:    map[string]any{"authType": "AWS_IAM", "functionName": fn, "cors": cors},
			Response: map[string]any{"authType": "AWS_IAM", "cors": cors, "creationTime": sdk.ISO(d.ts, true), "functionArn": arn,
				"functionUrl": "https://" + d.c.B32(32) + ".lambda-url." + d.region + ".on.aws/"}},
			"awslambda_function_url_cors_policy")
	}},
}, postureChangesAdded)

// postureEventNames are the event names posture_drift writes, sorted (the event catalog documents them).
func postureEventNames() []string {
	return slices.Sorted(func(yield func(string) bool) {
		for _, n := range []string{"CreateBucket", "PutBucketPublicAccessBlock", "PutBucketOwnershipControls", "PutBucketAcl", "PutBucketVersioning",
			"CreateAccessPoint", "RegisterTaskDefinition", "UpdateDetector", "CreateLaunchTemplate", "CreateSecurityGroup",
			"AuthorizeSecurityGroupIngress", "CreateVpcEndpoint", "CreateClientVpnEndpoint", "ModifyClientVpnEndpoint", "CreateTransitGateway",
			"ModifyTransitGateway", "ModifyVpcEndpointServicePermissions", "CreateDefaultVpc", "CreateDefaultSubnet", "CreateRole",
			"AttachRolePolicy", "AttachGroupPolicy", "DetachRolePolicy", "PutRolePolicy", "UpdateAssumeRolePolicy", "CreatePolicy",
			"CreatePolicyVersion", "SetDefaultPolicyVersion", "Subscribe", "CreateDBCluster", "CreateDBInstanceReadReplica",
			"RestoreDBInstanceFromDBSnapshot", "RestoreDBInstanceToPointInTime", "RestoreDBInstanceFromS3", "RestoreDBClusterFromS3",
			"RestoreDBClusterToPointInTime", "CreateAgent", "UpdateAgent", "CreateFunction20150331", "CreateFunctionUrlConfig",
			"UpdateTrail", "AuthorizeSecurityGroupEgress", "CreateLaunchTemplateVersion", "EnableSnapshotBlockPublicAccess", "ModifyVpcEndpoint",
			"ReplaceRoute", "UpdateService", "CreateDetector", "DeactivateMFADevice", "EnableMFADevice", "PutGroupPolicy", "PutCompositeAlarm",
			"DeleteDBInstance", "PutBucketLifecycle", "PutBucketReplication"} {
			if !yield(n) {
				return
			}
		}
	})
}

// ---------------------------------------------------------------- timeline truth

// postureWrites are the timeline truth rows of the writes posture_drift adds to the source (truth.go's table):
// the entity each names, read from the request or the response the record logs.
var postureWrites = map[string]awsWrite{
	"PutBucketOwnershipControls":          {action: "update", path: "OwnershipControls", known: true},
	"RegisterTaskDefinition":              {action: "create", entities: arnAt("taskDefinition", "taskDefinitionArn")},
	"UpdateDetector":                      {action: "update", known: true, entities: guardDutyDetector, paths: paramsBut("detectorId")},
	"CreateLaunchTemplate":                {action: "create", entities: ec2Created("CreateLaunchTemplateResponse", "launchTemplate", "launchTemplateId", "launch-template")},
	"CreateSecurityGroup":                 {action: "create", entities: arnAt("securityGroupArn")},
	"CreateVpcEndpoint":                   {action: "create", entities: ec2Created("CreateVpcEndpointResponse", "vpcEndpoint", "vpcEndpointId", "vpc-endpoint")},
	"CreateClientVpnEndpoint":             {action: "create", entities: ec2Created("CreateClientVpnEndpointResponse", "", "clientVpnEndpointId", "client-vpn-endpoint")},
	"ModifyClientVpnEndpoint":             {action: "update", path: "ConnectionLogOptions", known: true, entities: ec2Named("ModifyClientVpnEndpointRequest", "ClientVpnEndpointId", "client-vpn-endpoint")},
	"CreateTransitGateway":                {action: "create", entities: arnAt("CreateTransitGatewayResponse", "transitGateway", "transitGatewayArn")},
	"ModifyTransitGateway":                {action: "update", path: "Options", known: true, entities: ec2Named("ModifyTransitGatewayRequest", "TransitGatewayId", "transit-gateway")},
	"ModifyVpcEndpointServicePermissions": {action: "update", path: "AllowedPrincipals", op: "add", known: true, entities: ec2Named("ModifyVpcEndpointServicePermissionsRequest", "ServiceId", "vpc-endpoint-service")},
	"CreateDefaultVpc":                    {action: "create", entities: ec2Created("CreateDefaultVpcResponse", "vpc", "vpcId", "vpc")},
	"CreateDefaultSubnet":                 {action: "create", entities: arnAt("CreateDefaultSubnetResponse", "subnet", "subnetArn")},
	"AttachGroupPolicy":                   {action: "update", path: "attachedPolicies", op: "add", known: true, entities: iamGroup},
	"UpdateAssumeRolePolicy":              {action: "update", path: "assumeRolePolicyDocument", known: true, entities: iamRole},
	"CreatePolicy":                        {action: "create", entities: arnAt("policy", "arn")},
	"CreatePolicyVersion":                 {action: "update", path: "versions", op: "add", known: true, entities: iamPolicy},
	"SetDefaultPolicyVersion":             {action: "update", path: "defaultVersionId", known: true, entities: iamPolicy},
	"Subscribe":                           {action: "update", path: "subscriptions", op: "add", known: true},
	"CreateDBCluster":                     {action: "create", entities: arnAt("dBClusterArn")},
	"RestoreDBClusterFromS3":              {action: "create", entities: arnAt("dBClusterArn")},
	"RestoreDBClusterToPointInTime":       {action: "create", entities: arnAt("dBClusterArn")},
	"CreateDBInstanceReadReplica":         {action: "create", entities: arnAt("dBInstanceArn")},
	"RestoreDBInstanceFromDBSnapshot":     {action: "create", entities: arnAt("dBInstanceArn")},
	"RestoreDBInstanceToPointInTime":      {action: "create", entities: arnAt("dBInstanceArn")},
	"RestoreDBInstanceFromS3":             {action: "create", entities: arnAt("dBInstanceArn")},
	"CreateAgent":                         {action: "create", entities: arnAt("agent", "agentArn")},
	"UpdateAgent":                         {action: "update", known: true, entities: arnAt("agent", "agentArn"), paths: paramsBut("agentId")},
	"CreateFunction20150331":              {action: "create"},
	"CreateFunctionUrlConfig":             {action: "update", path: "functionUrlConfig", known: true},
}

func init() {
	for _, table := range []map[string]awsWrite{postureWrites, postureWritesAdded} {
		for name, w := range table { // fills a lookup table; nothing is emitted in map order
			if _, dup := awsWrites[name]; dup {
				panic("posture write " + name + " is already in awsWrites")
			}
			awsWrites[name] = w
		}
	}
}

// arnAt reads an ARN from the response at path.
func arnAt(path ...string) func(k *Call) []entityRef {
	return func(k *Call) []entityRef {
		m := k.Response
		for _, p := range path[:len(path)-1] {
			m = sub(m, p)
		}
		if arn := str(m, path[len(path)-1]); arn != "" {
			return []entityRef{{arn, "aws:" + arn}}
		}
		return nil
	}
}

func ec2Ref(k *Call, typ, id string) []entityRef {
	if id == "" {
		return nil
	}
	arn := "arn:aws:ec2:" + k.Region + ":" + k.Account + ":" + typ + "/" + id
	return []entityRef{{arn, "aws:" + arn}}
}

// ec2Created keys the resource an EC2 create names in its wrapped response (elem "" when the id is at the top).
func ec2Created(wrapper, elem, idKey, typ string) func(k *Call) []entityRef {
	return func(k *Call) []entityRef {
		m := sub(k.Response, wrapper)
		if elem != "" {
			m = sub(m, elem)
		}
		return ec2Ref(k, typ, str(m, idKey))
	}
}

// ec2Named keys the resource a wrapped EC2 request names.
func ec2Named(wrapper, idKey, typ string) func(k *Call) []entityRef {
	return func(k *Call) []entityRef { return ec2Ref(k, typ, str(sub(k.Params, wrapper), idKey)) }
}

// securityGroupRef keys the group a rule change names: its resources entry, or groupId when the record lists no
// resources (a recorded AuthorizeSecurityGroupIngress has none).
func securityGroupRef(k *Call) []entityRef {
	if ents := resourceEntities(k); len(ents) > 0 {
		return ents
	}
	return ec2Ref(k, "security-group", str(k.Params, "groupId"))
}

func guardDutyDetector(k *Call) []entityRef {
	id := str(k.Params, "detectorId")
	if id == "" {
		return nil
	}
	arn := "arn:aws:guardduty:" + k.Region + ":" + k.Account + ":detector/" + id
	return []entityRef{{arn, "aws:" + arn}}
}

func iamGroup(k *Call) []entityRef {
	g := str(k.Params, "groupName")
	if g == "" {
		return nil
	}
	arn := "arn:aws:iam::" + k.Account + ":group/" + g
	return []entityRef{{arn, "aws:" + arn}}
}

func iamPolicy(k *Call) []entityRef {
	if arn := str(k.Params, "policyArn"); arn != "" {
		return []entityRef{{arn, "aws:" + arn}}
	}
	return nil
}
