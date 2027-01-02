package aws

// posture_drift, continued: changes for fifteen more calls, each in its harmless form (the same call a team makes
// every day, labelled with no detection) beside its weakening form (labelled with the posture checks it breaks),
// so a check that fires on the call alone, whatever its parameters, shows up as a false positive on the harmless
// record.
//
// Shapes, in this order of authority: the botocore service model (cloudtrail 2013-11-01, ec2 2016-11-15, ecs
// 2014-11-13, guardduty 2017-11-28, iam 2010-05-08, rds 2014-10-31, s3 2006-03-01; monitoring 2010-08-01 for
// PutCompositeAlarm) for which members exist and their enum values; then SimpleEvents' captured coverage runs
// (sources/aws/apidata: cloudtrail.json, ec2.json, vpc.json, ecs.json, guardduty.json, iam.json, cloudwatch.json,
// rds.json, s3.json) for how CloudTrail lays the call out; then a test-account capture of UpdateTrail,
// CreateLaunchTemplateVersion, CreateDetector, CreateBucket and PutBucketAcl. Where they disagree the comment at the
// change says which one the record follows. Values that make an incident realistic (names, ports, days, features)
// are aws.scenarios.posture_drift settings; this file holds only how each call is written.

import (
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Names of things the added changes act on that exist before the incident, in the fictional account, as the
// constants at the top of posture_drift.go are.
const (
	postureReplicationRole = "s3-replication" // the role S3 replication runs as
	fullAccessEndpointDoc  = `{"Version": "2008-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]}`
	ecsServiceLinkedRole   = "aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"
)

// guardDutyFeatureChecks names the posture check each GuardDuty detector feature turned off breaks
// (feature names: API_DetectorFeatureConfiguration.html).
var guardDutyFeatureChecks = map[string]string{
	"S3_DATA_EVENTS":         "guardduty_s3_protection_enabled",
	"EKS_AUDIT_LOGS":         "guardduty_eks_audit_log_enabled",
	"EBS_MALWARE_PROTECTION": "guardduty_ec2_malware_protection_enabled",
	"RDS_LOGIN_EVENTS":       "guardduty_rds_protection_enabled",
	"LAMBDA_NETWORK_LOGS":    "guardduty_lambda_protection_enabled",
	"EKS_RUNTIME_MONITORING": "guardduty_eks_runtime_monitoring_enabled",
	"RUNTIME_MONITORING":     "guardduty_runtime_monitoring_enabled",
	"AI_PROTECTION":          "guardduty_ai_protection_enabled",
}

// guardDutyFeatureOrder lists the features in the order of the API page.
var guardDutyFeatureOrder = []string{"S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS",
	"LAMBDA_NETWORK_LOGS", "EKS_RUNTIME_MONITORING", "RUNTIME_MONITORING", "AI_PROTECTION"}

// guardDutyAllChecks is every check the features-off change can label, in the order of guardDutyFeatureOrder.
func guardDutyAllChecks() []string {
	out := make([]string, 0, len(guardDutyFeatureOrder))
	for _, f := range guardDutyFeatureOrder {
		out = append(out, guardDutyFeatureChecks[f])
	}
	return out
}

// ---------------------------------------------------------------- CloudTrail

// trail is the account's trail (aws.resources trails), or org-trail when the configuration lists none.
func (d *drift) trail() sdk.Resource {
	if rs := d.c.World.Res("aws_cloudtrail", sdk.Query{Account: d.acct}); len(rs) > 0 {
		return rs[0]
	}
	return sdk.Resource{Kind: "aws_cloudtrail", Name: "org-trail", Region: "us-east-1", Account: d.acct,
		ARN: "arn:aws:cloudtrail:us-east-1:" + d.acct + ":trail/org-trail"}
}

// updateTrail changes one setting of the account's trail. The account's trail starts multi-Region with log file
// validation on; the response is the trail after the change. Request and response keys are the captured
// UpdateTrail's (cloudtrail.json and the test-account capture, which both log the trail by name and answer with
// recursiveLogging, a key the model's UpdateTrailResponse does not list: the record follows the captures).
// Log file validation: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html.
func (d *drift) updateTrail(setting string, on bool, checks ...string) {
	t := d.trail()
	switch setting {
	case "enableLogFileValidation":
		d.trailNoValidation = !on
	case "isMultiRegionTrail":
		d.trailSingleRegion = !on
	}
	region := firstNonEmpty(t.Region, "us-east-1")
	d.emit(Call{Source: "cloudtrail.amazonaws.com", Name: "UpdateTrail", Region: region, Res: &t,
		Params: map[string]any{"name": t.Name, setting: on},
		Response: map[string]any{"includeGlobalServiceEvents": true, "isMultiRegionTrail": !d.trailSingleRegion, "isOrganizationTrail": false,
			"logFileValidationEnabled": !d.trailNoValidation, "name": t.Name, "recursiveLogging": true, "s3BucketName": d.s.TrailBucket,
			"trailARN": t.ARN}},
		checks...)
}

// ---------------------------------------------------------------- EC2 and VPC

// egressGroup is the account's own security group in the incident's Region that the egress changes write to, or
// the incident's launch-wizard group when the account has none. A new group starts with an allow-all egress rule
// (https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html), which AWS refuses to add twice
// (InvalidPermission.Duplicate); the account's group has had that rule removed.
func (d *drift) egressGroup() string {
	if d.egressSG != "" {
		return d.egressSG
	}
	if rs := d.c.World.Res("aws_security_group", sdk.Query{Account: d.acct, Region: d.region}); len(rs) > 0 {
		d.egressSG = rs[0].Name
		return d.egressSG
	}
	d.ensureSecurityGroup()
	d.egressSG = d.sgID
	return d.egressSG
}

// sgEgress adds an outbound rule, built by sdk/ctmodel from the model. The result is the captured
// AuthorizeSecurityGroupEgress's layout (vpc.json): the original EC2 API's, which lists no resources and answers
// with the rule it made.
func (d *drift) sgEgress(cidr, proto string, port int, checks ...string) {
	sg := d.egressGroup()
	perm := map[string]any{"IpProtocol": proto, "UserIdGroupPairs": []any{}, "Ipv6Ranges": []any{}, "PrefixListIds": []any{},
		"IpRanges": []any{map[string]any{"CidrIp": cidr}}}
	from, to := -1, -1
	if proto != "-1" {
		perm["FromPort"], perm["ToPort"] = port, port
		from, to = port, port
	}
	rule := "sgr-" + d.c.Hex(17)
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "AuthorizeSecurityGroupEgress",
		Params: ctRequest("ec2", "AuthorizeSecurityGroupEgress", map[string]any{"GroupId": sg, "IpPermissions": []any{perm}}),
		Response: ctResponse("AuthorizeSecurityGroupEgress", map[string]any{"return": true, "SecurityGroupRules": []any{map[string]any{
			"CidrIpv4": cidr, "FromPort": from, "ToPort": to, "GroupId": sg, "GroupOwnerId": d.acct, "IpProtocol": proto, "IsEgress": true,
			"SecurityGroupRuleArn": d.ec2ARN(d.region, "security-group-rule", rule), "SecurityGroupRuleId": rule}}})},
		checks...)
}

// launchTemplateVersion adds a version to the account's launch template, built from its latest version. tokens is
// MetadataOptions.HttpTokens (required: IMDSv2 only; optional: IMDSv1 allowed,
// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_LaunchTemplateInstanceMetadataOptionsRequest.html).
// sdk/ctmodel builds both from the model; the result has the test-account capture's layout: wrapped, the one
// network interface as an object with "tag": 1, and the response's launchTemplateData in lower case with the
// interface under networkInterfaceSet.item.
func (d *drift) launchTemplateVersion(tokens string, public bool, desc string, checks ...string) {
	id := "lt-" + d.stableHex(17, "launch-template")
	if d.ltVersion == 0 {
		d.ltVersion = 1
	}
	source := d.ltVersion
	d.ltVersion++
	req := ctRequest("ec2", "CreateLaunchTemplateVersion", map[string]any{"ClientToken": d.c.UUID(), "LaunchTemplateId": id,
		"SourceVersion": strconv.Itoa(source), "VersionDescription": desc, "LaunchTemplateData": map[string]any{
			"MetadataOptions":   map[string]any{"HttpTokens": tokens},
			"NetworkInterfaces": []any{map[string]any{"AssociatePublicIpAddress": public, "DeviceIndex": 0}}}})
	// The model types SourceVersion as a string; both captures log it as a number ("SourceVersion": 1).
	body, ok := req["CreateLaunchTemplateVersionRequest"].(map[string]any)
	if !ok {
		panic("aws: posture_drift: CreateLaunchTemplateVersionRequest: missing request wrapper")
	}
	body["SourceVersion"] = source
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "CreateLaunchTemplateVersion",
		Params: req,
		Response: ctResponse("CreateLaunchTemplateVersion", map[string]any{"launchTemplateVersion": map[string]any{
			"createTime": sdk.ISO(d.ts, true), "createdBy": actorRaw(d.actor), "defaultVersion": false,
			"launchTemplateData": map[string]any{"metadataOptions": map[string]any{"httpTokens": tokens},
				"networkInterfaceSet": []any{map[string]any{"associatePublicIpAddress": public, "deviceIndex": 0}}},
			"launchTemplateId": id, "launchTemplateName": d.s.LaunchTemplate, "operator": map[string]any{"managed": false},
			"versionDescription": desc, "versionNumber": d.ltVersion}})},
		checks...)
}

// snapshotBlockPublicAccess sets the Region's block public access for EBS snapshots (State block-all-sharing,
// block-new-sharing or unblocked, https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_EnableSnapshotBlockPublicAccess.html).
// The layout is the captured call's (ec2.json).
func (d *drift) snapshotBlockPublicAccess(state string, checks ...string) {
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "EnableSnapshotBlockPublicAccess",
		Params:   ctRequest("ec2", "EnableSnapshotBlockPublicAccess", map[string]any{"State": state}),
		Response: ctResponse("EnableSnapshotBlockPublicAccess", map[string]any{"state": state})},
		checks...)
}

// modifyEndpoint changes the account's S3 gateway endpoint, body keyed by the model's member names. sdk/ctmodel
// gives the captured ModifyVpcEndpoint's layout (vpc.json: one route table id as {"content": id, "tag": 1}, a
// policy document as a string, a bare return).
func (d *drift) modifyEndpoint(body map[string]any, checks ...string) {
	body["VpcEndpointId"] = "vpce-" + d.stableHex(17, "s3-gateway-endpoint")
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "ModifyVpcEndpoint",
		Params:   ctRequest("ec2", "ModifyVpcEndpoint", body),
		Response: ctResponse("ModifyVpcEndpoint", map[string]any{"return": true})},
		checks...)
}

// replaceDefaultRoute points the default route of the account's private route table at target (natGatewayId or
// gatewayId). The layout is the captured ReplaceRoute's (vpc.json). An internet gateway route makes the subnet
// public (https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html#subnet-types).
func (d *drift) replaceDefaultRoute(target, id string, checks ...string) {
	d.emit(Call{Source: "ec2.amazonaws.com", Name: "ReplaceRoute",
		Params:   ctRequest("ec2", "ReplaceRoute", map[string]any{"destinationCidrBlock": "0.0.0.0/0", target: id, "routeTableId": "rtb-" + d.stableHex(17, "private-route-table")}),
		Response: ctResponse("ReplaceRoute", map[string]any{"_return": true})}, // the model has no output: _return is EC2's own
		checks...)
}

// ---------------------------------------------------------------- ECS

// updateService updates the account's Fargate service. The request and response keys are the captured
// UpdateService's (ecs.json); the response is trimmed to one deployment and no events. The capture logs keys the
// model does not list (the request's dryrun, five counters of a deployment): the record follows the capture.
// assignPublicIp: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_AwsVpcConfiguration.html.
func (d *drift) updateService(params map[string]any, checks ...string) {
	if d.ecsRev == 0 {
		d.ecsRev = 1 + int(d.c.Stable("posture", "ecs-revision", d.acct)%40)
	}
	cluster, svc := d.s.ECSCluster, d.s.ECSService
	clusterARN := "arn:aws:ecs:" + d.region + ":" + d.acct + ":cluster/" + cluster
	td := "arn:aws:ecs:" + d.region + ":" + d.acct + ":task-definition/" + svc + ":" + strconv.Itoa(d.ecsRev)
	req := map[string]any{"cluster": cluster, "service": svc, "dryrun": false}
	for k, v := range params {
		req[k] = v
	}
	if _, ok := req["taskDefinition"]; ok {
		d.ecsRev++
		td = "arn:aws:ecs:" + d.region + ":" + d.acct + ":task-definition/" + svc + ":" + strconv.Itoa(d.ecsRev)
		req["taskDefinition"] = td
	}
	public := "DISABLED"
	if nc, ok := params["networkConfiguration"].(map[string]any); ok {
		public, _ = sub(nc, "awsvpcConfiguration")["assignPublicIp"].(string)
		d.ecsPublic = public == "ENABLED"
	} else if d.ecsPublic {
		public = "ENABLED"
	}
	net := map[string]any{"awsvpcConfiguration": map[string]any{"assignPublicIp": public, "securityGroups": []any{"sg-" + d.stableHex(17, "ecs-sg")},
		"subnets": []any{d.subnet}}}
	at := sdk.ISO(d.ts, true)
	dep := "ecs-svc/" + d.stableHex(19, "ecs-deployment-"+strconv.Itoa(d.ecsRev)+public)
	d.emit(Call{Source: "ecs.amazonaws.com", Name: "UpdateService", Params: req, Response: map[string]any{"service": map[string]any{
		"availabilityZoneRebalancing": "ENABLED", "clusterArn": clusterARN, "createdAt": sdk.ISO(d.sl.At-86400*float64(30+d.ecsRev), true),
		"deploymentConfiguration": map[string]any{"bakeTimeInMinutes": 0, "deploymentCircuitBreaker": map[string]any{"enable": false,
			"resetOnHealthyTask": true, "rollback": false, "thresholdConfiguration": map[string]any{"type": "BOUNDED_PERCENT", "value": 50}},
			"maximumPercent": 200, "minimumHealthyPercent": 100, "strategy": "ROLLING"},
		"deploymentController": map[string]any{"type": "ECS"},
		// The captured deployment also logs failedLaunchTaskCount, healthyTaskCount, replacedTaskCount,
		// stabilityStatus and totalFailedTasks, which the model's Deployment does not list: CloudTrail logs them, so
		// the record keeps them, as it keeps dryrun.
		"deployments": []any{map[string]any{"createdAt": at, "desiredCount": 0, "failedLaunchTaskCount": 0, "failedTasks": 0, "healthyTaskCount": 0,
			"id": dep, "launchType": "FARGATE", "networkConfiguration": net, "pendingCount": 0, "platformFamily": "Linux", "platformVersion": "1.4.0",
			"replacedTaskCount": 0, "rolloutState": "IN_PROGRESS", "rolloutStateReason": "ECS deployment " + dep + " in progress.", "runningCount": 0,
			"stabilityStatus": "STABILIZING", "status": "PRIMARY", "taskDefinition": td, "totalFailedTasks": 0, "updatedAt": at}},
		"desiredCount": 2, "enableECSManagedTags": false, "enableExecuteCommand": false, "events": []any{}, "healthCheckGracePeriodSeconds": 0,
		"launchType": "FARGATE", "loadBalancers": []any{}, "networkConfiguration": net, "pendingCount": 0, "placementConstraints": []any{},
		"placementStrategy": []any{}, "platformFamily": "Linux", "platformVersion": "LATEST", "propagateTags": "NONE",
		"roleArn": "arn:aws:iam::" + d.acct + ":role/" + ecsServiceLinkedRole, "runningCount": 2, "schedulingStrategy": "REPLICA",
		"serviceArn": "arn:aws:ecs:" + d.region + ":" + d.acct + ":service/" + cluster + "/" + svc, "serviceName": svc, "serviceRegistries": []any{},
		"status": "ACTIVE", "taskDefinition": td}}},
		checks...)
}

// ---------------------------------------------------------------- GuardDuty

// detectorRegion is where the next new detector is made: a configured Region other than the home Region, whose
// detector the incident already has (d.detector). A detector is per Region, and CreateDetector fails where one
// exists, so each new detector takes the next such Region.
func (d *drift) detectorRegion() string {
	var others []string
	for _, r := range d.c.World.AWSRegions {
		if r != d.region {
			others = append(others, r)
		}
	}
	if len(others) == 0 {
		return d.region
	}
	r := others[d.detectors%len(others)]
	d.detectors++
	return r
}

// createDetector turns GuardDuty on in a new Region with the configured features set to status. The keys are the
// captured CreateDetector's (guardduty.json and the test-account capture, which answer with the detectorId only);
// features follow the model (Features, API_CreateDetector.html).
func (d *drift) createDetector(status string, checks ...string) {
	features := make([]any, 0, len(d.s.GuardDutyFeaturesOff))
	for _, f := range d.s.GuardDutyFeaturesOff {
		features = append(features, map[string]any{"name": f, "status": status})
	}
	d.emit(Call{Source: "guardduty.amazonaws.com", Name: "CreateDetector", Region: d.detectorRegion(),
		Params:   map[string]any{"clientToken": d.c.UUID(), "enable": true, "findingPublishingFrequency": "FIFTEEN_MINUTES", "features": features},
		Response: map[string]any{"detectorId": d.c.Hex(32)}},
		checks...)
}

// featureChecks are the checks the configured features-off detector breaks.
func (d *drift) featureChecks() []string {
	var out []string
	for _, f := range d.s.GuardDutyFeaturesOff {
		if c, ok := guardDutyFeatureChecks[f]; ok {
			out = append(out, c)
		}
	}
	return out
}

// ---------------------------------------------------------------- IAM

// mfaUser is the IAM user whose MFA device the MFA changes act on: the user an active person owns.
func (d *drift) mfaUser() string {
	if u := d.c.World.OwnedIamUser().Name; u != "" {
		return u
	}
	return d.s.NamePrefix + "-user"
}

// deactivateMFA deactivates the user's current MFA device. The keys are the captured DeactivateMFADevice's
// (iam.json); the response is empty.
func (d *drift) deactivateMFA(checks ...string) {
	u := d.mfaUser()
	if d.mfaSerial == "" {
		d.mfaSerial = "arn:aws:iam::" + d.acct + ":mfa/" + u
	}
	d.emit(iamCall(d.acct, "DeactivateMFADevice", map[string]any{"serialNumber": d.mfaSerial, "userName": u}), checks...)
}

// replaceMFA deactivates the user's device and enables a new one, so the user keeps MFA. EnableMFADevice logs the
// serial number and user name only: the captured record (iam.json) has no authentication codes, although the model
// lists AuthenticationCode1 and AuthenticationCode2 as required and not sensitive; the record follows the capture.
func (d *drift) replaceMFA() {
	d.deactivateMFA()
	u := d.mfaUser()
	d.mfaSerial = "arn:aws:iam::" + d.acct + ":mfa/" + u + "-" + d.c.Hex(4)
	d.emit(iamCall(d.acct, "EnableMFADevice", map[string]any{"serialNumber": d.mfaSerial, "userName": u}))
}

// putGroupPolicy writes an inline policy on the configured group. The keys are the captured PutGroupPolicy's.
func (d *drift) putGroupPolicy(suffix, doc string, checks ...string) {
	d.emit(iamCall(d.acct, "PutGroupPolicy", map[string]any{"groupName": d.s.IAMGroup, "policyName": d.s.NamePrefix + "-" + suffix,
		"policyDocument": doc}), checks...)
}

// ---------------------------------------------------------------- CloudWatch

// compositeAlarm creates or updates the incident's composite alarm over the configured alarms, notifying the ops
// topic. actionsEnabled false keeps the alarm from acting on a state change
// (https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutCompositeAlarm.html). botocore's
// monitoring model is not among sdk/ctmodel's; the keys are the captured PutCompositeAlarm's (cloudwatch.json,
// the query protocol's lower-case members, no response) and the API page's ActionsEnabled.
func (d *drift) compositeAlarm(actions bool, checks ...string) {
	if d.alarm == "" {
		d.alarm = d.name("api-health")
	}
	rules := make([]string, 0, len(d.s.Alarms))
	for _, a := range d.s.Alarms {
		rules = append(rules, `ALARM("`+a+`")`)
	}
	d.emit(Call{Source: "monitoring.amazonaws.com", Name: "PutCompositeAlarm",
		Params: map[string]any{"alarmName": d.alarm, "alarmRule": strings.Join(rules, " OR "), "actionsEnabled": actions,
			"alarmActions": []any{"arn:aws:sns:" + d.region + ":" + d.acct + ":" + postureTopic}, "alarmDescription": "API health"}},
		checks...)
}

// ---------------------------------------------------------------- RDS

// deleteInstance deletes a retired instance. The request keys and the response (the instance, unwrapped, status
// deleting) are the captured DeleteDBInstance's (rds.json); skipFinalSnapshot, finalDBSnapshotIdentifier and
// deleteAutomatedBackups: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DeleteDBInstance.html.
func (d *drift) deleteInstance(id string, params map[string]any, checks ...string) {
	params["dBInstanceIdentifier"] = id
	resp := d.rdsInstance(id, "postgres", "16.16", false, true, false, "dbadmin")
	resp["dBInstanceStatus"], resp["backupRetentionPeriod"] = "deleting", 7
	d.rds("DeleteDBInstance", params, resp, checks...)
}

// ---------------------------------------------------------------- S3

// createBucket creates a bucket named name with the extra request headers (model member names), built by
// sdk/ctmodel. The layout is the captured
// CreateBucket's (s3.json and the test-account capture: bucketName and Host, no response, no resources); the
// canned ACL and object ownership headers are logged under their header names, as the captured PutBucketAcl logs
// x-amz-acl. A public-read ACL needs ACLs enabled (ObjectWriter ownership,
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html); whether S3 then accepts it
// also depends on the account's block public access settings (unverified).
func (d *drift) createBucket(name string, headers map[string]any, checks ...string) {
	values := map[string]any{"Bucket": name, "Host": name + ".s3.amazonaws.com"}
	for k, v := range headers {
		values[k] = v
	}
	d.emit(Call{Source: s3Source, Name: "CreateBucket", Region: "us-east-1", Params: ctRequest("s3", "CreateBucket", values)}, checks...)
}

// ensureVersioning turns versioning on for the incident's bucket: replication needs it on the source
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html).
func (d *drift) ensureVersioning() string {
	b := d.ensureBucket()
	if !d.versioningOn {
		d.versioningOn = true
		d.emit(Call{Source: s3Source, Name: "PutBucketVersioning", Region: "us-east-1", Resources: d.bucketRes(b),
			Params: map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", "versioning": "",
				"VersioningConfiguration": map[string]any{"Status": "Enabled", "xmlns": s3XMLNS}}})
	}
	return b
}

// noncurrentLifecycle expires the bucket's noncurrent object versions after days. S3 logs it as
// PutBucketLifecycle with the PutBucketLifecycleConfiguration body; the layout is the captured call's (s3.json: one
// Rule as an object, the xmlns, lifecycle ""). A Filter with an empty Prefix applies the rule to every object, as
// the source's routine lifecycle changes write it.
func (d *drift) noncurrentLifecycle(days int, checks ...string) {
	b := d.ensureBucket()
	d.emit(Call{Source: s3Source, Name: "PutBucketLifecycle", Region: "us-east-1", Resources: d.bucketRes(b),
		Params: map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", "lifecycle": "",
			"LifecycleConfiguration": map[string]any{"Rule": map[string]any{"ID": "noncurrent-versions", "Filter": map[string]any{"Prefix": ""}, "Status": "Enabled",
				"NoncurrentVersionExpiration": map[string]any{"NoncurrentDays": days}}, "xmlns": s3XMLNS}}},
		checks...)
}

// replicate replicates the incident's bucket to dest. The layout is the captured PutBucketReplication's (s3.json);
// a destination in another account names that Account and hands the replicas to it (AccessControlTranslation
// Owner Destination), members the model has and the capture, same-account, does not use
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-walkthrough-2.html).
func (d *drift) replicate(dest map[string]any, checks ...string) {
	b := d.ensureVersioning()
	d.emit(Call{Source: s3Source, Name: "PutBucketReplication", Region: "us-east-1", Resources: d.bucketRes(b),
		Params: map[string]any{"bucketName": b, "Host": b + ".s3.amazonaws.com", "replication": "",
			"ReplicationConfiguration": map[string]any{"Role": "arn:aws:iam::" + d.acct + ":role/" + postureReplicationRole,
				"Rule": map[string]any{"DeleteMarkerReplication": map[string]any{"Status": "Disabled"}, "Destination": dest, "Filter": "",
					"ID": "replicate-all", "Priority": 1, "Status": "Enabled"}, "xmlns": s3XMLNS}}},
		checks...)
}

// sameAccountReplica is a bucket of the account that replicas go to: one the account already has.
func (d *drift) sameAccountReplica() string {
	if rs := d.c.World.Res("aws_s3_bucket", sdk.Query{Account: d.acct}); len(rs) > 0 {
		return rs[len(rs)-1].Name
	}
	return d.s.NamePrefix + "-replica"
}

// ---------------------------------------------------------------- the added changes

// postureChangesAdded follow postureChangeList's own entries, in the order of internal/config PostureDriftChanges.
// A harmless form lists no checks, except the launch-wizard group the egress changes make when the account has no
// group of its own.
var postureChangesAdded = []postureChange{
	{"cloudtrail_log_validation_on", 1, nil, func(d *drift) { d.updateTrail("enableLogFileValidation", true) }},
	{"cloudtrail_log_validation_off", 1, []string{"cloudtrail_log_file_validation_enabled"}, func(d *drift) {
		d.updateTrail("enableLogFileValidation", false, "cloudtrail_log_file_validation_enabled")
	}},
	{"cloudtrail_multi_region_off", 1, []string{"cloudtrail_multi_region_enabled"}, func(d *drift) {
		d.updateTrail("isMultiRegionTrail", false, "cloudtrail_multi_region_enabled")
	}},
	{"sg_egress_internal", 1, []string{"ec2_securitygroup_from_launch_wizard"}, func(d *drift) { d.sgEgress(d.s.EgressCIDR, "tcp", d.s.EgressPort) }},
	{"sg_egress_internet_all", 1, []string{"ec2_securitygroup_allow_egress_to_internet_all_ports", "ec2_securitygroup_from_launch_wizard"}, func(d *drift) {
		d.sgEgress("0.0.0.0/0", "-1", 0, "ec2_securitygroup_allow_egress_to_internet_all_ports")
	}},
	{"launch_template_version_hardened", 1, nil, func(d *drift) { d.launchTemplateVersion("required", false, "imdsv2-only") }},
	{"launch_template_version_imdsv1_public_ip", 1, []string{"ec2_launch_template_imdsv2_required", "ec2_launch_template_no_public_ip"}, func(d *drift) {
		d.launchTemplateVersion("optional", true, "debug-access", "ec2_launch_template_imdsv2_required", "ec2_launch_template_no_public_ip")
	}},
	{"snapshot_block_public_access_on", 1, nil, func(d *drift) { d.snapshotBlockPublicAccess("block-all-sharing") }},
	{"snapshot_block_public_access_off", 1, []string{"ec2_ebs_snapshot_account_block_public_access"}, func(d *drift) {
		d.snapshotBlockPublicAccess("unblocked", "ec2_ebs_snapshot_account_block_public_access")
	}},
	{"vpc_endpoint_route_table_added", 1, nil, func(d *drift) {
		d.modifyEndpoint(map[string]any{"AddRouteTableIds": []any{"rtb-" + d.stableHex(17, "private-route-table-b")}})
	}},
	{"vpc_endpoint_policy_full_access", 1, []string{"vpc_endpoint_connections_trust_boundaries"}, func(d *drift) {
		d.modifyEndpoint(map[string]any{"PolicyDocument": fullAccessEndpointDoc}, "vpc_endpoint_connections_trust_boundaries")
	}},
	{"route_private_to_nat", 1, nil, func(d *drift) { d.replaceDefaultRoute("natGatewayId", "nat-"+d.stableHex(17, "nat-gateway")) }},
	{"route_private_to_internet_gateway", 1, []string{"vpc_private_subnet_no_internet_gateway_route"}, func(d *drift) {
		d.replaceDefaultRoute("gatewayId", "igw-"+d.stableHex(17, "internet-gateway"), "vpc_private_subnet_no_internet_gateway_route")
	}},
	{"ecs_service_deploy", 1, nil, func(d *drift) {
		d.updateService(map[string]any{"taskDefinition": "", "forceNewDeployment": true})
	}},
	{"ecs_service_public_ip", 1, []string{"ecs_service_no_assign_public_ip"}, func(d *drift) {
		d.updateService(map[string]any{"forceNewDeployment": false, "networkConfiguration": map[string]any{"awsvpcConfiguration": map[string]any{
			"assignPublicIp": "ENABLED", "securityGroups": []any{"sg-" + d.stableHex(17, "ecs-sg")}, "subnets": []any{d.subnet}}}},
			"ecs_service_no_assign_public_ip")
	}},
	{"guardduty_detector_created", 1, nil, func(d *drift) { d.createDetector("ENABLED") }},
	{"guardduty_detector_features_off", 1, guardDutyAllChecks(), func(d *drift) { d.createDetector("DISABLED", d.featureChecks()...) }},
	{"iam_mfa_device_replaced", 2, nil, func(d *drift) { d.replaceMFA() }},
	{"iam_mfa_deactivated", 1, []string{"iam_user_mfa_enabled"}, func(d *drift) { d.deactivateMFA("iam_user_mfa_enabled") }},
	{"iam_group_inline_scoped", 1, nil, func(d *drift) { d.putGroupPolicy("list-buckets", listBucketsDoc) }},
	{"iam_group_inline_admin", 1, []string{"iam_inline_policy_no_administrative_privileges"}, func(d *drift) {
		d.putGroupPolicy("all", allowAllDoc, "iam_inline_policy_no_administrative_privileges")
	}},
	{"cloudwatch_composite_alarm", 1, nil, func(d *drift) { d.compositeAlarm(true) }},
	{"cloudwatch_composite_alarm_actions_off", 1, []string{"cloudwatch_alarm_actions_enabled"}, func(d *drift) {
		d.compositeAlarm(false, "cloudwatch_alarm_actions_enabled")
	}},
	{"rds_delete_final_snapshot", 1, nil, func(d *drift) {
		id := d.s.RetiredInstances[0]
		d.deleteInstance(id, map[string]any{"skipFinalSnapshot": false, "finalDBSnapshotIdentifier": id + "-final", "deleteAutomatedBackups": false})
	}},
	{"rds_delete_no_final_snapshot", 1, []string{"rds_instance_final_snapshot_on_delete", "rds_instance_automated_backups_retained"}, func(d *drift) {
		d.deleteInstance(d.s.RetiredInstances[1], map[string]any{"skipFinalSnapshot": true, "deleteAutomatedBackups": true},
			"rds_instance_final_snapshot_on_delete", "rds_instance_automated_backups_retained")
	}},
	{"s3_bucket_created", 1, nil, func(d *drift) { d.createBucket(d.name("archive"), nil) }},
	{"s3_bucket_created_public_read", 1, []string{"s3_bucket_public_list_acl", "s3_bucket_acl_prohibited"}, func(d *drift) {
		d.createBucket(d.name("share"), map[string]any{"ACL": "public-read", "ObjectOwnership": "ObjectWriter"},
			"s3_bucket_public_list_acl", "s3_bucket_acl_prohibited")
	}},
	{"s3_lifecycle_noncurrent_kept", 1, nil, func(d *drift) { d.noncurrentLifecycle(d.s.NoncurrentDays) }},
	{"s3_lifecycle_noncurrent_short", 1, []string{"s3_bucket_noncurrent_versions_retained"}, func(d *drift) {
		d.noncurrentLifecycle(d.s.WeakNoncurrentDays, "s3_bucket_noncurrent_versions_retained")
	}},
	{"s3_replication_same_account", 1, nil, func(d *drift) {
		d.replicate(map[string]any{"Bucket": "arn:aws:s3:::" + d.sameAccountReplica()})
	}},
	{"s3_replication_cross_account", 1, []string{"s3_bucket_cross_account_replication"}, func(d *drift) {
		d.replicate(map[string]any{"Bucket": "arn:aws:s3:::" + d.s.ExternalBucket, "Account": d.s.ExternalAccount,
			"AccessControlTranslation": map[string]any{"Owner": "Destination"}}, "s3_bucket_cross_account_replication")
	}},
}

// ---------------------------------------------------------------- timeline truth of the added calls

// postureWritesAdded are the timeline truth rows of the added calls that the source's table lacked (UpdateTrail,
// EnableSnapshotBlockPublicAccess, CreateBucket, PutBucketLifecycle and PutBucketVersioning already have theirs).
var postureWritesAdded = map[string]awsWrite{
	"AuthorizeSecurityGroupEgress": {action: "update", path: "ipPermissionsEgress", op: "add", known: true, entities: securityGroupRef},
	"CreateLaunchTemplateVersion":  {action: "update", path: "versions", op: "add", known: true, entities: ec2Named("CreateLaunchTemplateVersionRequest", "LaunchTemplateId", "launch-template")},
	"ModifyVpcEndpoint":            {action: "update", known: true, entities: ec2Named("ModifyVpcEndpointRequest", "VpcEndpointId", "vpc-endpoint"), paths: wrappedParamsBut("ModifyVpcEndpointRequest", "VpcEndpointId")},
	"ReplaceRoute":                 {action: "update", known: true, entities: routeTableRef, paths: routePath},
	"UpdateService":                {action: "update", known: true, entities: arnAt("service", "serviceArn"), paths: paramsExcept("cluster", "service", "dryrun")},
	"CreateDetector":               {action: "create", entities: guardDutyCreated},
	"DeactivateMFADevice":          {action: "update", path: "mfaDevices", op: "remove", known: true, entities: iamUser},
	"EnableMFADevice":              {action: "update", path: "mfaDevices", op: "add", known: true, entities: iamUser},
	"PutGroupPolicy":               {action: "update", path: "inlinePolicies", known: true, entities: iamGroup, paths: inlinePolicyPath},
	"PutCompositeAlarm":            {action: "update", known: true, entities: cloudWatchAlarm, paths: paramsBut("alarmName")},
	"DeleteDBInstance":             {action: "delete", entities: arnAt("dBInstanceArn")},
	"PutBucketReplication":         {action: "update", path: "ReplicationConfiguration", known: true},
}

// wrappedParamsBut reads the changed paths from a wrapped EC2 request: every member but the entity's id.
func wrappedParamsBut(wrapper, skip string) func(k *Call) []string {
	return func(k *Call) []string {
		inner := &Call{Params: sub(k.Params, wrapper)}
		return paramsBut(skip)(inner)
	}
}

// paramsExcept is paramsBut for several names.
func paramsExcept(skip ...string) func(k *Call) []string {
	return func(k *Call) []string {
		var out []string
		for _, p := range paramsBut("")(k) {
			if !containsStr(skip, p) {
				out = append(out, p)
			}
		}
		return out
	}
}

func containsStr(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

func routeTableRef(k *Call) []entityRef {
	return ec2Ref(k, "route-table", str(k.Params, "routeTableId"))
}

// routePath is the route a ReplaceRoute changes: routes/<destination>.
func routePath(k *Call) []string {
	return []string{"routes/" + firstNonEmpty(str(k.Params, "destinationCidrBlock"), str(k.Params, "destinationIpv6CidrBlock"))}
}

func guardDutyCreated(k *Call) []entityRef {
	id := str(k.Response, "detectorId")
	if id == "" {
		return nil
	}
	arn := "arn:aws:guardduty:" + k.Region + ":" + k.Account + ":detector/" + id
	return []entityRef{{arn, "aws:" + arn}}
}

func cloudWatchAlarm(k *Call) []entityRef {
	n := str(k.Params, "alarmName")
	if n == "" {
		return nil
	}
	arn := "arn:aws:cloudwatch:" + k.Region + ":" + k.Account + ":alarm:" + n
	return []entityRef{{arn, "aws:" + arn}}
}
