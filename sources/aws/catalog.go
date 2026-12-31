package aws

// The aws.cloudtrail section of docs/events.md. It registers through sdk.RegisterEventCatalog;
// nothing else in the documentation generator names the source.

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:       "aws.cloudtrail",
		Title:      "AWS CloudTrail (management events)",
		VendorRefs: "[Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) · [SAML console federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-saml.html) · [userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)",
		Notes:      "Console-side sign-in events (`ConsoleLogin`, `CheckMfa`, `GetSigninToken`) come from `signin.amazonaws.com`. Which console page or CLI form backs a given read call is inferred from console behaviour, because Amazon does not document console→API mappings. Inferred and not modelled: the AWS Management Console's role switch also results in an `AssumeRole` by the user; the console-side events of that switch are not named on any AWS page we checked. The rows of the API runs are the captured calls of a service as a CI job replays them (`aws.events.api_run`): the record shapes are the captured ones with synthetic names, ids, accounts and times, and the UI column names the coverage run rather than a console page, which the services do not document per call.", EventName: awsEventID,
		Rows: awsEventRows,
	})
}

// awsEventID extracts the aws.cloudtrail event discriminator from a record.
func awsEventID(rec map[string]any) (string, bool) {
	return fmt.Sprintf("%s/%s", rec["eventType"], rec["eventName"]), true
}

// awsBaseRows documents the aws.cloudtrail events the baseline, the lookalikes and the scenarios emit. The id is
// "eventType/eventName". The rows of the API runs are appended (apiRunRows).
var awsBaseRows = []sdk.EventRow{
	{ID: "AwsConsoleSignIn/ConsoleLogin", Doc: sdk.EventDoc{
		When:       "A person signs in to the AWS console (baseline daily traffic; every scenario with a human at a browser). The root user signs in with MFA from the VPN egress for the break-glass check (`aws.lookalikes.root_account_check`), and from a home address in `root_account_used`.",
		UI:         "Console sign-in page (or the IdP's AWS app tile redirecting in).",
		Transitive: "Later API calls from that session carry `sessionCredentialFromConsole: true` and omit `tlsDetails`; both shown in the documented root `EnableMFADevice` example. MFA sign-ins show a `CheckMfa` and federation a `GetSigninToken` before `ConsoleLogin`; both are documented on the sign-in events page and neither is modelled. A SAML-federated sign-in is preceded by `AssumeRoleWithSAML`.",
	}},
	{ID: "AwsApiCall/AssumeRoleWithWebIdentity", Doc: sdk.EventDoc{
		When:       "A CI workflow starts: GitHub Actions exchanges its OIDC token for role credentials (baseline), or a GitLab CI job its ID token (`ci_gitlab_oidc_deploy`). A deploy already running when the window opens (`aws.events.deploy.in_flight_at_start`) has this record before the window, so it is not in the output while its writes are.",
		UI:         "None: a workflow step, not a person.",
		Transitive: "`responseElements.credentials` is the session: every later Terraform call carries that `accessKeyId`, so sessions correlate by key id.",
	}},
	{ID: "AwsApiCall/AssumeRoleWithSAML", Doc: sdk.EventDoc{
		When:       "A federated user opens the AWS app tile in the org's SAML IdP (classic IAM SAML federation, not IAM Identity Center).",
		UI:         "The IdP's AWS app tile (SAML 2.0 federation against an IAM identity provider).",
		Transitive: "In a real console flow the IdP redirect lands on a `ConsoleLogin` for the federated identity. Our generator emits the prod change instead, so no `ConsoleLogin` follows this event in our stream.",
	}},
	{ID: "AwsServiceEvent/AutomatedDefaultVpcCreation", Doc: sdk.EventDoc{
		When:       "EC2 creates the default VPC of a Region the account just enabled (baseline). userIdentity has accountId and invokedBy and no type.",
		UI:         "None: AWS does it.",
		Transitive: "None.",
	}},
	{ID: "AwsServiceEvent/SharedSnapshotVolumeCreated", Doc: sdk.EventDoc{
		When:       "EC2 records that a volume was created from a snapshot this account shared (baseline). No requestID; userIdentity has no type.",
		UI:         "None: AWS records it.",
		Transitive: "None.",
	}},
	{ID: "AwsApiCall/AssumeRole", Doc: sdk.EventDoc{
		When:       "A principal takes a role via CLI/SDK (`aws sts assume-role`): CI runners, automation, admins; in `break_glass_used`, a person taking the break-glass role.",
		UI:         "None: API/CLI.",
		Transitive: "The returned credentials are what the following calls authenticate with.",
	}},
	{ID: "AwsApiCall/GetSessionToken", Doc: sdk.EventDoc{
		When:       "An IAM user with MFA asks for temporary credentials (baseline).",
		UI:         "None: CLI/SDK.",
		Transitive: "The temporary credentials are used by later calls.",
	}},
	{ID: "AwsApiCall/GetFederationToken", Doc: sdk.EventDoc{
		When:       "A federated identity is minted without SAML (baseline).",
		UI:         "None: API.",
		Transitive: "The federated credentials are used by later calls.",
	}},
	{ID: "AwsApiCall/GetCallerIdentity", Doc: sdk.EventDoc{
		When:       "A principal checks who it is (`aws sts get-caller-identity`), common right after assuming a role. In `revoked_key_used` the stolen key's first call, and the backup key's first call after the pivot.",
		UI:         "None: CLI.",
		Transitive: "None.",
	}},
	{ID: "AwsApiCall/CreateTags", Doc: sdk.EventDoc{
		When:       "Baseline Terraform tags EC2 resources (planned-in-code signal).",
		UI:         "EC2 console → resource → Tags → Add tag.",
		Transitive: "None.",
	}},
	{ID: "AwsApiCall/ModifyInstanceAttribute", Doc: sdk.EventDoc{
		When:       "Baseline ops change an instance attribute (type, security groups, termination protection).",
		UI:         "EC2 console → Instances → instance → Actions → Instance settings (a type change needs the instance stopped first).",
		Transitive: "Security-group and termination-protection changes take effect immediately.",
	}},
	{ID: "AwsApiCall/RunInstances", Doc: sdk.EventDoc{
		When:       "An Auto Scaling group scales out: the service-linked role launches one instance (baseline, the last slice of AWS traffic; a scale-in is not modelled in the baseline, although the API coverage run replays a captured `TerminateInstances`).",
		UI:         "None directly: the EC2 Auto Scaling service calls EC2 on the customer's behalf; the human action upstream is editing the group's desired capacity (or a scaling policy firing), and the ASG API calls themselves are not in this stream.",
		Transitive: "The caller is `AssumedRole` under `AWSServiceRoleForAutoScaling` with `invokedBy: autoscaling.amazonaws.com` and no `tlsDetails` (AWS service caller). The launched instance is not in Terraform state, so nothing is `planned_in_code`, and it stays invisible until someone touches it.",
	}},
	{ID: "AwsApiCall/DescribeSecurityGroups", Doc: readDoc("EC2 console → Security Groups, or `aws ec2 describe-security-groups`.")},
	{ID: "AwsApiCall/DescribeInstances", Doc: readDoc("EC2 console → Instances, or `aws ec2 describe-instances`.")},
	{ID: "AwsApiCall/DescribeVpcs", Doc: readDoc("EC2 console → Your VPCs, or `aws ec2 describe-vpcs`.")},
	{ID: "AwsApiCall/DescribeLogGroups", Doc: readDoc("CloudWatch console → Logs → Log groups, or CLI.")},
	{ID: "AwsApiCall/DescribeTrails", Doc: readDoc("CloudTrail console → Trails, or CLI.")},
	{ID: "AwsApiCall/ListBuckets", Doc: readDoc("S3 console → the bucket list page, or `aws s3 ls` (API-only).")},
	{ID: "AwsApiCall/ListRoles", Doc: readDoc("IAM console → Roles, or CLI.")},
	{ID: "AwsApiCall/ListFunctions20150331", Doc: readDoc("Lambda console → Functions, or CLI.")},
	{ID: "AwsApiCall/GetRole", Doc: readDoc("IAM console → the role's detail page, or CLI.")},
	{ID: "AwsApiCall/GetBucketPolicy", Doc: readDoc("S3 console → bucket → Permissions tab (the console fetches the policy to render it; inferred), or CLI.")},
	{ID: "AwsApiCall/DescribeInstanceStatus", Doc: readDoc("EC2 console → Instances (the status checks column), or `aws ec2 describe-instance-status`.")},
	{ID: "AwsApiCall/DescribeSubnets", Doc: readDoc("VPC console → Subnets, or `aws ec2 describe-subnets`.")},
	{ID: "AwsApiCall/DescribeVolumes", Doc: readDoc("EC2 console → Elastic Block Store → Volumes, or `aws ec2 describe-volumes`.")},
	{ID: "AwsApiCall/DescribeNetworkInterfaces", Doc: readDoc("EC2 console → Network interfaces, or `aws ec2 describe-network-interfaces`.")},
	{ID: "AwsApiCall/DescribeImages", Doc: readDoc("EC2 console → AMIs, or `aws ec2 describe-images`.")},
	{ID: "AwsApiCall/ListAttachedRolePolicies", Doc: readDoc("IAM console → the role's Permissions tab (inferred), or `aws iam list-attached-role-policies`.")},
	{ID: "AwsApiCall/GetRolePolicy", Doc: readDoc("IAM console → the role's inline policy (inferred), or `aws iam get-role-policy`.")},
	{ID: "AwsApiCall/GetFunction20150331v2", Doc: readDoc("Lambda console → the function's page (inferred), or `aws lambda get-function`; Terraform refreshes a function with it before changing it.")},
	{ID: "AwsApiCall/GetFunctionConfiguration20150331v2", Doc: readDoc("Lambda console → function → Configuration (inferred), or `aws lambda get-function-configuration`.")},
	{ID: "AwsApiCall/GetTrailStatus", Doc: readDoc("CloudTrail console → the trail's page (logging on or off; inferred), or `aws cloudtrail get-trail-status`.")},
	{ID: "AwsApiCall/GetParameters", Doc: readDoc("None: API/CLI (`aws ssm get-parameters`), as applications load several settings at start-up.")},
	{ID: "AwsApiCall/DescribeParameters", Doc: readDoc("Systems Manager console → Parameter Store list, or `aws ssm describe-parameters`.")},
	{ID: "AwsApiCall/DescribeLogStreams", Doc: readDoc("CloudWatch console → Logs → log group → Log streams, or CLI.")},
	{ID: "AwsApiCall/FilterLogEvents", Doc: readDoc("CloudWatch console → Logs → search a log group, or `aws logs filter-log-events`.")},
	{ID: "AwsApiCall/DescribeKey", Doc: readDoc("KMS console → the key's page, or `aws kms describe-key`; SDKs also describe a key before using it.")},
	{ID: "AwsApiCall/ListAliases", Doc: readDoc("KMS console → Customer managed keys / AWS managed keys (inferred), or `aws kms list-aliases`.")},
	{ID: "AwsApiCall/GenerateDataKey", Doc: sdk.EventDoc{
		When:       "An AWS service or application asks KMS for a data key to encrypt with (S3 server-side encryption with KMS asks for one per object written; baseline).",
		UI:         "None: API, mostly by AWS services on the caller's behalf.",
		Transitive: "None (read-only as CloudTrail classifies it); the key material never appears in the record.",
	}},
	{ID: "AwsApiCall/GetSecretValue", Doc: sdk.EventDoc{
		When:       "An application or person reads a secret from Secrets Manager (baseline: the application's database credentials).",
		UI:         "Secrets Manager console → secret → Retrieve secret value, or `aws secretsmanager get-secret-value`.",
		Transitive: "A `Decrypt` by Secrets Manager accompanies it in real accounts, and the API coverage run replays it. The secret value never appears in the record.",
	}},
	{ID: "AwsApiCall/DescribeRegions", Doc: readDoc("The console's Region selector (inferred), or `aws ec2 describe-regions`.")},
	{ID: "AwsApiCall/DescribeRouteTables", Doc: readDoc("VPC console → Route tables, or `aws ec2 describe-route-tables`.")},
	{ID: "AwsApiCall/DescribeInternetGateways", Doc: readDoc("VPC console → Internet gateways, or `aws ec2 describe-internet-gateways`.")},
	{ID: "AwsApiCall/DescribeNetworkAcls", Doc: readDoc("VPC console → Network ACLs, or `aws ec2 describe-network-acls`.")},
	{ID: "AwsApiCall/DescribeDhcpOptions", Doc: readDoc("VPC console → DHCP option sets, or `aws ec2 describe-dhcp-options`.")},
	{ID: "AwsApiCall/DescribeAddresses", Doc: readDoc("EC2 console → Elastic IPs, or `aws ec2 describe-addresses`.")},
	{ID: "AwsApiCall/DescribeKeyPairs", Doc: readDoc("EC2 console → Key pairs, or `aws ec2 describe-key-pairs`.")},
	{ID: "AwsApiCall/DescribeSnapshots", Doc: readDoc("EC2 console → Elastic Block Store → Snapshots, or `aws ec2 describe-snapshots`.")},
	{ID: "AwsApiCall/DescribeVpcPeeringConnections", Doc: readDoc("VPC console → Peering connections, or `aws ec2 describe-vpc-peering-connections`.")},
	{ID: "AwsApiCall/DescribeVpnGateways", Doc: readDoc("VPC console → Virtual private gateways, or `aws ec2 describe-vpn-gateways`.")},
	{ID: "AwsApiCall/GetBucketAcl", Doc: readDoc("S3 console → bucket → Permissions tab (inferred), or `aws s3api get-bucket-acl`.")},
	{ID: "AwsApiCall/GetBucketEncryption", Doc: readDoc("S3 console → bucket → Properties (default encryption; inferred), or `aws s3api get-bucket-encryption`.")},
	{ID: "AwsApiCall/GetBucketLocation", Doc: readDoc("S3 console → the bucket list (Region column; inferred), or `aws s3api get-bucket-location`; SDKs and Terraform also call it to find a bucket's Region.")},
	{ID: "AwsApiCall/GetBucketLogging", Doc: readDoc("S3 console → bucket → Properties (server access logging; inferred), or `aws s3api get-bucket-logging`.")},
	{ID: "AwsApiCall/GetBucketVersioning", Doc: readDoc("S3 console → bucket → Properties (versioning; inferred), or `aws s3api get-bucket-versioning`.")},
	{ID: "AwsApiCall/GetBucketLifecycle", Doc: readDoc("S3 console → bucket → Management (lifecycle rules; inferred), or `aws s3api get-bucket-lifecycle-configuration`.")},
	{ID: "AwsApiCall/ListKeys", Doc: readDoc("KMS console → Customer managed keys (inferred), or `aws kms list-keys`.")},
	{ID: "AwsApiCall/GetKeyPolicy", Doc: readDoc("KMS console → the key's Key policy tab (inferred), or `aws kms get-key-policy`.")},
	{ID: "AwsApiCall/GetKeyRotationStatus", Doc: readDoc("KMS console → the key's Key rotation tab (inferred), or `aws kms get-key-rotation-status`.")},
	{ID: "AwsApiCall/ListResourceTags", Doc: readDoc("KMS console → the key's Tags tab (inferred), or `aws kms list-resource-tags`.")},
	{ID: "AwsApiCall/ReadFromRepository", Doc: sdk.EventDoc{
		When:       "A package manager (npm, here) fetches a package version from a CodeArtifact repository: a CI build or a developer installing dependencies (aws.baseline.reads; not in the default mix).",
		UI:         "None: the package manager's own requests, after `aws codeartifact login` (the CodeArtifact console's package pages do not fetch the asset).",
		Transitive: "None (read-only). additionalEventData names the HTTP method and the request URI of the asset fetched.",
	}},
	{ID: "AwsApiCall/ListPackageVersions", Doc: readDoc("CodeArtifact console → repository → package (its versions), or `aws codeartifact list-package-versions`; package managers list versions to resolve a range (aws.baseline.reads; not in the default mix).")},
	{ID: "AwsApiCall/GetResources", Doc: readDoc("Resource Groups & Tag Editor console → Tag Editor search, or `aws resourcegroupstaggingapi get-resources`; inventory, cost and security tools page through it (aws.baseline.reads; not in the default mix).")},
	{ID: "AwsApiCall/ListCoverage", Doc: readDoc("Amazon Inspector console → Account management / resource coverage (inferred), or `aws inspector2 list-coverage`; security tooling polls it (aws.baseline.reads; not in the default mix).")},
	{ID: "AwsApiCall/ListFindings", Doc: readDoc("Amazon Inspector console → Findings (inferred), or `aws inspector2 list-findings`; security tooling polls findings (aws.baseline.reads).")},
	{ID: "AwsApiCall/ListExecutions", Doc: readDoc("A workflow operator or automation lists recent executions of a Step Functions state machine (`aws stepfunctions list-executions`; aws.baseline.reads).")},
	{ID: "AwsApiCall/DescribeStateMachine", Doc: readDoc("A workflow operator or automation inspects a Step Functions state machine (`aws stepfunctions describe-state-machine`; aws.baseline.reads).")},
	{ID: "AwsApiCall/ListShards", Doc: readDoc("A Kinesis consumer or operator lists stream shards (`aws kinesis list-shards`; aws.baseline.reads).")},
	{ID: "AwsApiCall/DescribeTargetHealth", Doc: readDoc("An operator or load-balancer controller checks target health (`aws elbv2 describe-target-health`; aws.baseline.reads).")},
	{ID: "AwsApiCall/DescribeInstanceInformation", Doc: readDoc("Systems Manager console → Fleet Manager (managed nodes; inferred), or `aws ssm describe-instance-information`.")},
	{ID: "AwsApiCall/ListSecrets", Doc: readDoc("Secrets Manager console → Secrets, or `aws secretsmanager list-secrets`.")},
	{ID: "AwsApiCall/GetParameter", Doc: readDoc("None: API/CLI (`aws ssm get-parameter`); the Parameter Store console detail page also reads it (inferred).")},
	{ID: "AwsApiCall/Decrypt", Doc: sdk.EventDoc{
		When:       "KMS decryption of a secret or data key (SDK/CLI; the SSM SecureString reads decrypt under the hood).",
		UI:         "None: API.",
		Transitive: "None (read-only); the plaintext never appears in the record.",
	}},
	{ID: "AwsApiCall/AuthorizeSecurityGroupIngress", Doc: sdk.EventDoc{
		When:       "Baseline ops add a rule; the firewall scenario opens SSH/RDP to the world.",
		UI:         "EC2 console → Security Groups → Inbound rules → Edit.",
		Transitive: "The rule takes effect immediately; the traffic it allows is not a CloudTrail event.",
	}},
	{ID: "AwsApiCall/RevokeSecurityGroupIngress", Doc: sdk.EventDoc{
		When:       "Baseline ops remove a rule (also the remediation tool under test closing the open-firewall scenario's rule).",
		UI:         "EC2 console → Security Groups → Inbound rules → Edit.",
		Transitive: "The rule stops matching traffic immediately.",
	}},
	{ID: "AwsApiCall/CreateUser", Doc: sdk.EventDoc{
		When:       "The `iam_privilege_escalation` scenario and the AWS half of `story_okta_admin_then_aws_admin`; in the baseline, a platform or security engineer creating a tagged service user from an IAM Identity Center session (`aws.lookalikes.service_iam_user`).",
		UI:         "IAM console → Users → Create user.",
		Transitive: "The user exists but can do nothing until `CreateAccessKey`.",
	}},
	{ID: "AwsApiCall/CreateAccessKey", Doc: sdk.EventDoc{
		When:       "Credentials are minted for a user, in the `iam_privilege_escalation` and `root_account_used` scenarios, and in `story_okta_admin_then_aws_admin` (the escalation's new key, which then lists roles); in `revoked_key_used`, the stolen key mints a backup key for its own user; in the baseline, for a newly created service user, and when a planned rotation creates a user's new key (cause `rotation` in the timeline truth).",
		UI:         "IAM console → Users → Security credentials → Create access key.",
		Transitive: "The key works immediately and is what the later S3 calls authenticate with; key inventory is the detection, not another event.",
	}},
	{ID: "AwsApiCall/AttachUserPolicy", Doc: sdk.EventDoc{
		When:       "The `iam_privilege_escalation` scenario and the AWS half of `story_okta_admin_then_aws_admin` (AdministratorAccess on the new user); in the baseline, a narrow read-only policy on a new service user.",
		UI:         "IAM console → Users → Permissions → Add permissions.",
		Transitive: "Permissions change immediately; no further event marks the escalation.",
	}},
	{ID: "AwsApiCall/AttachRolePolicy", Doc: sdk.EventDoc{
		When:       "Baseline Terraform attaches a managed policy to a role that does not have it; the `break_glass_used` scenario attaches AdministratorAccess with the break-glass role.",
		UI:         "IAM console → Roles → Permissions → Add permissions.",
		Transitive: "Permissions change immediately.",
	}},
	{ID: "AwsApiCall/DetachRolePolicy", Doc: sdk.EventDoc{
		When:       "Baseline Terraform removes a managed policy a role no longer needs; the `break_glass_used` scenario removes what it attached; the `change.iam_role_path_recreated` change story empties a role before deleting it.",
		UI:         "IAM console → Roles → Permissions → Remove.",
		Transitive: "Permissions change immediately.",
	}},
	{ID: "AwsApiCall/CreateRole", Doc: sdk.EventDoc{
		When:       "The `change.iam_role_path_recreated` change story: a person creates a role under path `/service/`, and after deleting it creates the same name again under `/app/`.",
		UI:         "IAM console → Roles → Create role.",
		Transitive: "A new incarnation of the name begins, with a new role id: policies and the path of an earlier role with the same name do not carry over.",
	}},
	{ID: "AwsApiCall/DeleteRole", Doc: sdk.EventDoc{
		When:       "The `change.iam_role_path_recreated` change story deletes the role it created, once its managed policy is detached, before creating the name again.",
		UI:         "IAM console → Roles → Delete.",
		Transitive: "The incarnation ends; the name can be taken again, under any path.",
	}},
	{ID: "AwsApiCall/PutRolePolicy", Doc: sdk.EventDoc{
		When:       "Baseline Terraform writes a new version of a role's inline policy document.",
		UI:         "IAM console → Roles → Permissions → Inline policies.",
		Transitive: "Permissions change immediately.",
	}},
	{ID: "AwsApiCall/PutBucketAcl", Doc: sdk.EventDoc{
		When:       "The `offboarded_user_active` scenario, the AWS half of `story_offboarded_still_active` and the backup key in `revoked_key_used`: the request grants READ to the AllUsers group. Also in the baseline: Terraform in CI grants the LogDelivery group write access for server access logs (`aws.lookalikes.log_delivery_acl`).",
		UI:         "S3 console → Bucket → Permissions → Access control list.",
		Transitive: "Anyone can list the bucket; anonymous reads are data events, so the ACL write is the only management trace.",
	}},
	{ID: "AwsApiCall/PutBucketPolicy", Doc: sdk.EventDoc{
		When:       "The change stories `change.s3_bucket_recreated` and `change.same_second_policy` write a policy that allows one role. The `s3_bucket_made_public` scenario, with a statement that allows `s3:GetObject` to `\"Principal\": \"*\"`. Also in the baseline: Terraform in CI rewrites a managed bucket's policy with a role Allow and a TLS-only Deny to `\"*\"` (`aws.lookalikes.bucket_policy_update`).",
		UI:         "S3 console → Bucket → Permissions → Bucket policy.",
		Transitive: "Anyone can read the bucket's objects; anonymous reads are data events, so the policy write is the only management trace.",
	}},
	{ID: "AwsApiCall/CreateBucket", Doc: sdk.EventDoc{
		When:       "The change stories (`change.s3_bucket_recreated`, `change.same_second_policy`): a person creates a new bucket; in `change.s3_bucket_recreated` the same name is created a second time after a DeleteBucket.",
		UI:         "S3 console → Create bucket.",
		Transitive: "A new incarnation of the name begins: settings of an earlier bucket with the same name do not carry over.",
	}},
	{ID: "AwsApiCall/DeleteBucket", Doc: sdk.EventDoc{
		When:       "The `change.s3_bucket_recreated` change story deletes the bucket it created, before creating the name again.",
		UI:         "S3 console → Bucket → Delete.",
		Transitive: "The incarnation ends; the name can be taken again, by this account or another.",
	}},
	{ID: "AwsApiCall/PutBucketPublicAccessBlock", Doc: sdk.EventDoc{
		When:       "The `platform_remediation` scenario: the platform role closes a public bucket.",
		UI:         "S3 console → Bucket → Permissions → Block public access.",
		Transitive: "None beyond the guard itself.",
	}},
	{ID: "AwsApiCall/DeleteBucketPublicAccessBlock", Doc: sdk.EventDoc{
		When:       "The `s3_bucket_made_public` scenario removes the guard before the public bucket policy.",
		UI:         "S3 console → Bucket → Permissions → Block public access → Edit → Delete.",
		Transitive: "The public bucket policy that follows is no longer blocked.",
	}},
	{ID: "AwsApiCall/PutBucketVersioning", Doc: sdk.EventDoc{
		When:       "Baseline Terraform enables versioning.",
		UI:         "S3 console → Bucket → Properties → Versioning.",
		Transitive: "Later overwrites keep the old versions.",
	}},
	{ID: "AwsApiCall/PutBucketLifecycle", Doc: sdk.EventDoc{
		When:       "Baseline Terraform manages expiry rules. In the `change.s3_bucket_recreated` change story a person adds a transition to an archive storage class (\"archiving\" the bucket is this API call; the object transitions themselves are not management events).",
		UI:         "S3 console → Bucket → Management → Lifecycle rules.",
		Transitive: "Objects expire per the rule; the deletions are data events, not management events.",
	}},
	{ID: "AwsApiCall/PutBucketTagging", Doc: sdk.EventDoc{
		When:       "Baseline Terraform applies tags (planned-in-code signal). In the change stories `change.self_asserted_session` and `change.person_connected_later` a person tags a bucket by hand.",
		UI:         "S3 console → Bucket → Properties → Tags.",
		Transitive: "None.",
	}},
	{ID: "AwsApiCall/PutParameter", Doc: sdk.EventDoc{
		When:       "Baseline Terraform writes configuration (SecureString where secret).",
		UI:         "Systems Manager console → Parameter Store → Create/Edit parameter, or Terraform.",
		Transitive: "None; a later `GetParameter` is the read that matters in stories.",
	}},
	{ID: "AwsApiCall/UpdateFunctionCode20150331v2", Doc: lambdaDoc},
	{ID: "AwsApiCall/UpdateFunctionConfiguration20150331v2", Doc: lambdaDoc},
	{ID: "AwsApiCall/StartExecution", Doc: sdk.EventDoc{
		When:       "A workload starts one execution of a Step Functions state machine (`aws.events.start_execution`): the batch and report pipelines running. The caller is a Lambda function or an ECS task; the machine is one the account runs, drawn with `aws.resource_skew`, and about a quarter of the requests name a version or alias of it.",
		UI:         "None: application code. (The console's Start execution button is the person-side path and is not modelled.)",
		Transitive: "The execution's own steps are not management events: its history goes to CloudWatch Logs, which this stream does not model. The response's `executionArn` is the only link between the record and the run it started.",
	}},
	{ID: "AwsApiCall/SendTaskHeartbeat", Doc: sendTaskDoc("A task worker reports that its task is still running (`aws.events.machine_noise.states_task`, baseline machine noise). The request carries the task token alone.", "None: a worker's keep-alive, on the cadence its integration sets (Step Functions' default is 60 seconds).")},
	{ID: "AwsApiCall/SendTaskSuccess", Doc: sendTaskDoc("A task worker reports that its task succeeded (`aws.events.machine_noise.states_task`). The request carries the task token alone; the task's output is not logged.", "None: a worker finishing its task.")},
	{ID: "AwsApiCall/SendTaskFailure", Doc: sendTaskDoc("A task worker reports that its task failed (`aws.events.machine_noise.states_task`). The request carries the task token alone; the worker's error and cause are not logged.", "None: a worker finishing its task.")},
	{ID: "AwsApiCall/CreateLogStream", Doc: sdk.EventDoc{
		When:       "Baseline: a Lambda function or an ECS task opens a new CloudWatch Logs stream for its output, as its role (`aws.events.steady_writes.create_log_stream`). A Lambda stream is `YYYY/MM/DD/[$LATEST]<id>` in `/aws/lambda/<function>`, an ECS stream `ecs/<family>/<task id>` in `/ecs/<family>`.",
		UI:         "None: the function's or the task's runtime writing its logs.",
		Transitive: "None: a log stream holds log data, not configuration, so the answer key exempts it.",
	}},
	{ID: "AwsApiCall/DeleteLogStream", Doc: sdk.EventDoc{
		When:       "Baseline: a Lambda function or an ECS task deletes one of its old CloudWatch Logs streams, as its role (`aws.events.steady_writes.delete_log_stream`).",
		UI:         "None: a workload's own cleanup. (CloudWatch console → Log groups → Log streams → Delete is the person-side path and is not modelled.)",
		Transitive: "The stream's log events are gone. Not configuration: the answer key exempts it.",
	}},
	{ID: "AwsApiCall/SendSSHPublicKey", Doc: sdk.EventDoc{
		When:       "Baseline: a person pushes a one-time SSH public key to an instance before connecting to it (`aws.events.steady_writes.ssh_public_key`), from the console or the AWS CLI, with the permission set of hand-made changes. The key is logged as sent.",
		UI:         "EC2 console → Instances → Connect → EC2 Instance Connect, or `aws ec2-instance-connect send-ssh-public-key`.",
		Transitive: "The instance accepts the key for 60 seconds; the SSH session that follows is not a CloudTrail event. Changes no configuration: the answer key exempts it.",
	}},
	{ID: "AwsApiCall/CreateTrail", Doc: sdk.EventDoc{
		When:       "Baseline: a CI fixture creates a short-lived `alerting-test-<hex>` trail in staging to check the audit pipeline (`aws.lookalikes.test_trail`).",
		UI:         "CloudTrail console → Trails → Create trail, or Terraform `aws_cloudtrail`.",
		Transitive: "None until logging starts (the next event).",
	}},
	{ID: "AwsApiCall/StartLogging", Doc: sdk.EventDoc{
		When:       "Baseline: the trail of `aws.lookalikes.test_trail` starts logging after it is created.",
		UI:         "CloudTrail console → Trails → Start logging, or Terraform `enable_logging = true`.",
		Transitive: "Management events are delivered to the trail's bucket from now on.",
	}},
	{ID: "AwsApiCall/StopLogging", Doc: sdk.EventDoc{
		When:       "The `cloudtrail_logging_disabled` scenario (also possible as clickops by an admin). Also in the baseline: a CI fixture stops its own short-lived `alerting-test-<hex>` trail in staging (`aws.lookalikes.test_trail`).",
		UI:         "CloudTrail console → Trails → Stop logging.",
		Transitive: "Subsequent management events are not recorded: the detection is the silence after this event.",
	}},
	{ID: "AwsApiCall/DeleteTrail", Doc: sdk.EventDoc{
		When:       "The `cloudtrail_logging_disabled` scenario's hard variant. Also in the baseline: the CI fixture of `aws.lookalikes.test_trail` deletes its own trail.",
		UI:         "CloudTrail console → Trails → Delete.",
		Transitive: "Same as StopLogging, permanent until a new trail is created.",
	}},
	{ID: "AwsApiCall/UpdateAccessKey", Doc: sdk.EventDoc{
		When:       "A key is deactivated (status Inactive), for example during a planned rotation (cause `rotation` in the timeline truth) or in `revoked_key_used`, where the security team disables a stolen key from the console; or reactivated (status Active).",
		UI:         "IAM console → Users → Security credentials → Access keys → Actions → Deactivate (or Activate).",
		Transitive: "An inactive key can no longer sign requests; calls made with it are rejected at authentication and leave no CloudTrail record (NoEvent reason `auth_rejected`). A session token it minted earlier keeps working for STS, S3 and EC2 calls.",
	}},
	{ID: "AwsApiCall/DeleteAccessKey", Doc: sdk.EventDoc{
		When:       "A key is removed for good, after rotation or when its user is cleaned up (keys must go before DeleteUser).",
		UI:         "IAM console → Users → Security credentials → Access keys → Actions → Delete.",
		Transitive: "Same as deactivation, but permanent: later calls with the key are rejected at authentication and leave no record (`auth_rejected`).",
	}},
	{ID: "AwsApiCall/DeleteUser", Doc: sdk.EventDoc{
		When:       "An IAM user is removed by the offboarding cleanup, once its keys, policies and other attached items are gone (IAM answers DeleteConflict otherwise).",
		UI:         "IAM console → Users → Delete.",
		Transitive: "The record lists the user in `resources` as `AWS::IAM::User`. Calls with the user's keys, and with sessions they minted, are rejected and leave no record (`auth_rejected`).",
	}},
}

// Read rows share their trigger and transitive text; only the UI path differs.
var (
	readWhen  = "Read traffic: Terraform plans and console list pages (baseline). In detection terms this is also the reconnaissance an attacker does before a change (our framing, not vendor-documented behaviour)."
	readTrans = "None (read-only). No single read is an incident; a burst of reads before a write is the attack shape the scenarios encode."
)

// readDoc is an AWS CloudTrail read row with its own UI path. Which console page backs which read call is
// inferred from console behaviour (Amazon does not document console→API mappings); see the AWS section note.
func readDoc(ui string) sdk.EventDoc {
	return sdk.EventDoc{When: readWhen, UI: ui, Transitive: readTrans}
}

// lambdaDoc is the row of every Lambda code or configuration update.
var lambdaDoc = sdk.EventDoc{
	When:       "Baseline deploys change a Lambda function's code or configuration.",
	UI:         "Lambda console → Function → Code / Configuration, or Terraform.",
	Transitive: "The next invocation runs the new code; invocations are not management events.",
}

// sendTaskDoc is the row of a task-token report: the record carries the token alone, so it names no machine
// and changes nothing a timeline keeps.
func sendTaskDoc(when, ui string) sdk.EventDoc {
	return sdk.EventDoc{When: when, UI: ui,
		Transitive: "The token names the task and nothing else, so the record does not name the state machine it belongs to. A heartbeat that stops makes the task time out in Step Functions' own history, not in CloudTrail."}
}

// awsEventRows documents every aws.cloudtrail event: the rows above, with the API runs added to the rows of the
// operations a flow above already emits, and a row for each of the others.
var awsEventRows = withAPIRunRows(withPostureRows(slices.Clone(awsBaseRows)))

// withPostureRows adds the writes of posture_drift: a row an earlier flow already has names the scenario as one
// more way it is made; another event gets a row of its own.
func withPostureRows(rows []sdk.EventRow) []sdk.EventRow {
	const when = "A person weakens a security setting by hand from the console in `posture_drift` (opt-in; the changes are aws.scenarios.posture_drift.changes): the record carries the posture checks it breaks as detections."
	index := make(map[string]int, len(rows))
	for i, r := range rows {
		index[r.ID] = i
	}
	for _, name := range postureEventNames() {
		id := "AwsApiCall/" + name
		if i, ok := index[id]; ok {
			rows[i].Doc.When = strings.TrimSuffix(rows[i].Doc.When, ".") + "; " + strings.ToLower(when[:1]) + when[1:]
			continue
		}
		rows = append(rows, sdk.EventRow{ID: id, Doc: sdk.EventDoc{When: when, UI: "The service's console page for the setting (inferred; AWS does not document console-to-API mappings)."}})
	}
	return rows
}

// withAPIRunRows adds the API runs to the base rows. A row is keyed by the event name alone, so an operation a
// flow above already emits keeps its row and gains the run as one more way it is made; each other operation
// gets the run's row.
func withAPIRunRows(rows []sdk.EventRow) []sdk.EventRow {
	index := make(map[string]int, len(rows))
	for i, r := range rows {
		index[r.ID] = i
	}
	for _, r := range apiRunRows() {
		if i, ok := index[r.ID]; ok {
			rows[i].Doc.When = strings.TrimSuffix(rows[i].Doc.When, ".") + "; " + strings.ToLower(r.Doc.When[:1]) + r.Doc.When[1:]
			if r.Doc.Transitive != "" {
				rows[i].Doc.Transitive = strings.TrimSpace(rows[i].Doc.Transitive + " " + r.Doc.Transitive)
			}
			continue
		}
		rows = append(rows, r)
	}
	return rows
}

// apiRunRows documents the records of the API runs, one row per operation the captures called or logged after a
// call (a row is keyed by the event name alone, so an operation of more than one service has one row naming them
// all). A run replays the captured call, so the UI action behind it is the coverage run itself: the console page
// behind a given call is not documented by the service and is not claimed here.
func apiRunRows() []sdk.EventRow {
	// way is how a run logs an operation after a call it made, and what that record looks like.
	type way struct {
		calls    []string // the calls it follows
		by       string   // the service whose run logs it so
		via      bool     // logged as made through the service (userIdentity.invokedBy)
		viaName  string   // that service's DNS name
		region   bool     // logged in another Region of the run
		name     string   // the service-linked role's name, the service that assumes a function's or a task's role, the service that logs an event, or another service's API
		api      string   // the service whose API a service's role went to, when it is not the logging service's own (ECS's role and its task's roles read EC2 and SSM)
		scope    string   // a task role's inScopeOf.issuerType (AWS::ECS::Task): the task is the scope and the session
		rid      bool     // a service event whose requestID the service composed (Secrets Manager names the secret)
		call     bool     // a record carrying the call's own requestID (a batch call's children, the KMS read EC2 makes for the caller, the interface EC2 deletes)
		extra    bool     // a service event with additionalEventData rather than serviceEventDetails
		ownRID   bool     // a service event with a requestID of its own, neither the call's nor composed (EC2's CreateVpcResourceCreation, EC2's events of the ECS capture)
		endpoint bool     // a call to another service's API whose vpcEndpointId is AWS Internal rather than the service it came through
		before   bool     // logged before the run's first call, by AWS rather than by a call of the run (an instance's agent registering itself, the network the harness set up)
		instance bool     // an EC2 instance's agent under the instance profile, not a function the service invoked
		issuer   bool     // a registration whose session issuer is the pseudo-role EC2 names (aws:ec2-instance), not the profile
		scoped   bool     // a record in the scope alone (userIdentity is the type, the account and an empty inScopeOf, with no session)
		session  string   // the constant session a role another service assumes acts in (S3's replication: s3-replication)
		direct   bool     // a service-linked role's own code calls from AWS's network, without invokedBy
	}
	// A row is keyed by the event name: a service that logs a call under another name than its operation's
	// (Lambda's API version suffix) has its row under the logged name, which says what operation it logs.
	type seen struct {
		services  []string            // the services whose run makes the call or logs it after one
		called    bool                // by the run itself; else only AWS logs it, after a call
		denied    []string            // the services whose run also makes the call from a role without permissions
		denials   []string            // what each of them logs for it: IAM's AccessDenied with no request parameters, or EC2's Client.UnauthorizedOperation with them
		users     []string            // or as another caller of the run: what each is (apiCallerKind)
		ownCalls  map[string]int      // the calls the run's own caller makes, by service
		ownDenied map[string]int      // how many of them the service refuses
		refused   map[string][]string // what each refusal logs, by service, in order (AWS Organizations refuses a member account)
		refusedBy []string            // the services that refuse some of them, in order
		consoles  []string            // the console names of the APIs the runs call it on: the run's own service, or the other service's API a call went to (api)
		after     []string            // records logged after the call, by the caller or an AWS service
		own       way                 // the run's own caller makes it again (in another Region, or through the service)
		ownHows   []string            // how, in order of first appearance: plainly, in another Region, under a name (AWS Internal, a service of the same service)
		ownByHow  map[string][]string
		child     way      // a batch call's children: with the call's requestID
		event     way      // the service's own event (eventType AwsServiceEvent)
		role      way      // through the service's service-linked role
		function  way      // through a function the service invoked, with its execution role, or an EC2 instance's agent under the instance profile
		task      way      // through a role the service assumes for a unit of its work (an ECS task), the unit the scope and the session
		api       way      // in the caller's own session, to another service's API
		self      way      // the service acting as itself: userIdentity is the type AWSService and invokedBy alone, to its own API or another's (name)
		keyed     way      // the service's own event in the caller's session, one per key of a batch call (S3's DeleteObjects)
		hosts     []string // the hosts the call's own record names in tlsDetails when not the service's own endpoint (STS's global one, ECR's api.ecr, Logs' live tail, S3's bucket and control hosts)
		data      bool     // logged as a data event (eventCategory Data)
		dataCopy  bool     // a record logged after a call is a data event: the call's own data copy when the call is a management event (Bedrock's Converse)
		anonymous bool     // the run also makes the call with no credentials (S3's AWSAccount anonymous)
		agents    []string // the clients that are no AWS SDK the run makes the call with (curl), as captured
		apiOf     string   // the eventSource the call's own record names when it is not the service's (S3's ListDirectoryBuckets: s3express)
		sdkOps    []string // the operations the run calls that the service logs under this name (Sign-In's CreateOAuth2TokenWithIAM)
	}
	// logged notes that w's records follow call, in the run of svc.
	logged := func(w *way, svc, call string) {
		if !slices.Contains(w.calls, call) {
			w.calls = append(w.calls, call)
		}
		if w.by == "" {
			w.by = svc
		}
	}
	ops := map[string]*seen{}
	seenOp := func(svc, op string) *seen {
		s := ops[op]
		if s == nil {
			s = &seen{}
			ops[op] = s
		}
		if !slices.Contains(s.services, svc) {
			s.services = append(s.services, svc)
		}
		return s
	}
	// apiLead says when a way's records are logged: after the calls they follow, before the run's first call (an
	// instance's agent registering itself, which no call of the run brought about), or both.
	apiLead := func(w way) string {
		if !w.before {
			return "After " + apiCalls(w.calls)
		}
		if len(w.calls) == 0 {
			return "Before the run's first call"
		}
		return "Before the run's first call and after " + apiCalls(w.calls)
	}
	// has says whether a way has records: after calls, before the run's first call, or both.
	has := func(w way) bool { return len(w.calls) > 0 || w.before }
	// carriesCall says whether a record carries the call's own requestID ({call} in its template).
	carriesCall := func(a apispec.Step) bool {
		parts, ok := a.RequestID.(apispec.Parts)
		return ok && slices.Contains(parts, any(apispec.Ref("call")))
	}
	for _, svc := range apiServices() {
		spec := apiSpecSet()[svc]
		// place notes a record logged after a call of the run, or before its first call when call is empty: whose
		// record it is (the service's role, a function's or an instance agent's, the caller itself, another
		// service's API), and how the caller's own records come again.
		place := func(a apispec.Step, call string) {
			child := carriesCall(a)
			x := seenOp(svc, firstNonEmpty(a.Name, a.Op))
			x.dataCopy = x.dataCopy || a.Data // a record after a call: the data copy of a management call (Bedrock's Converse) or a record of its own
			var w *way
			entry, scoped := spec.Services[a.Service], apiScopeType(spec, spec.Services[a.Service])
			switch {
			case a.Identity == apispec.IdentityService:
				w = &x.self
				w.call = w.call || child
				w.name = firstNonEmpty(w.name, a.Api)
			case a.Event != "" && a.Service == "":
				w = &x.keyed
			case a.Event != "":
				w = &x.event
				w.name = firstNonEmpty(w.name, a.Service) // the service that logs the event: the run's own, or another's a capture begins with (EC2's, in the ECS capture)
				w.rid = w.rid || a.RequestID != nil
				w.call = w.call || child
				w.extra = w.extra || a.Additional != nil
				w.ownRID = w.ownRID || a.RequestID == nil && slices.Contains(spec.Keysets[a.Keys], "requestID")
			case a.Api != "" && a.Service == "":
				w = &x.api
				w.name = firstNonEmpty(w.name, a.Api)
				w.call = w.call || child
				w.endpoint = w.endpoint || a.Endpoint != ""
			case a.Service != "" && entry.AssumedBy != "" && scoped != "" && scoped != "AWS::EC2::Instance":
				// A role the service assumes for a unit of its work (an ECS task): the unit is the scope and the
				// session, and the record is logged by the API the role called (SSM's).
				w = &x.task
				w.name = firstNonEmpty(w.name, entry.AssumedBy)
				w.scope = firstNonEmpty(w.scope, scoped)
				w.scoped = w.scoped || a.Identity != ""
			case a.Service != "" && entry.AssumedBy != "":
				w = &x.function
				w.name = firstNonEmpty(w.name, entry.AssumedBy)
				if sess := entry.Session; !strings.Contains(sess, "{") {
					w.session = firstNonEmpty(w.session, sess)
				}
				w.instance = w.instance || entry.InScopeOf != ""
				w.issuer = w.issuer || a.Issuer != nil
				w.scoped = w.scoped || a.Identity == apispec.IdentityScope
			case a.Service != "":
				w = &x.role
				w.name = firstNonEmpty(w.name, entry.Role)
				w.direct = w.direct || a.Source != ""
			case child:
				w = &x.child
			default:
				w = &x.own
				again := apiAgain(svc, a)
				if !slices.Contains(x.ownHows, again) {
					x.ownHows = append(x.ownHows, again)
				}
				if x.ownByHow == nil {
					x.ownByHow = map[string][]string{}
				}
				if !slices.Contains(x.ownByHow[again], call) {
					x.ownByHow[again] = append(x.ownByHow[again], call)
				}
			}
			if a.Service != "" {
				w.api = firstNonEmpty(w.api, anotherAPI(spec, entry, a))
			}
			if call != "" {
				logged(w, svc, call)
			} else {
				w.before = true
			}
			w.via = w.via || a.Via != ""
			w.viaName = firstNonEmpty(w.viaName, a.Via)
			w.region = w.region || a.Region != ""
		}
		for _, call := range spec.Calls {
			s := seenOp(svc, firstNonEmpty(call.Name, call.Op)) // a row is keyed by the logged eventName
			s.called = true
			if call.Name != "" && !slices.Contains(s.sdkOps, call.Op) {
				s.sdkOps = append(s.sdkOps, call.Op)
			}
			// The console of the API the call went to: another service's when the step names one the source
			// knows (EC2's, beside EC2 Instance Connect), else the run's own (S3's s3express call stays S3's).
			api := svc
			if _, known := apiServiceNames[strings.TrimSuffix(call.Api, ".amazonaws.com")]; known {
				api = call.Api
			}
			if console := apiServiceTitle(api); !slices.Contains(s.consoles, console) {
				s.consoles = append(s.consoles, console)
			}
			if call.Caller == "restricted" && !slices.Contains(s.denied, svc) {
				s.denied = append(s.denied, svc)
				if d := apiDenial(call.Step); !slices.Contains(s.denials, d) {
					s.denials = append(s.denials, d)
				}
			}
			if call.Caller != "" && call.Caller != "ci" && call.Caller != "restricted" && call.Caller != apispec.Anonymous {
				if k := apiCallerKind(svc, spec.Users[call.Caller].Kind); !slices.Contains(s.users, k) {
					s.users = append(s.users, k)
				}
			}
			if h := apiHostDoc(call.Host); h != "" && !slices.Contains(s.hosts, h) {
				s.hosts = append(s.hosts, h)
			}
			s.anonymous = s.anonymous || call.Caller == apispec.Anonymous
			s.data = s.data || call.Data
			if call.Agent != "" && !slices.Contains(s.agents, call.Agent) {
				s.agents = append(s.agents, call.Agent)
			}
			s.apiOf = firstNonEmpty(s.apiOf, call.Api)
			if call.Caller == "" || call.Caller == "ci" {
				if s.ownCalls == nil {
					s.ownCalls, s.ownDenied, s.refused = map[string]int{}, map[string]int{}, map[string][]string{}
				}
				s.ownCalls[svc]++
				if authzError(call.Error) {
					s.ownDenied[svc]++
					if !slices.Contains(s.refusedBy, svc) {
						s.refusedBy = append(s.refusedBy, svc)
					}
					if d := apiRefusal(call.Step); !slices.Contains(s.refused[svc], d) {
						s.refused[svc] = append(s.refused[svc], d)
					}
				}
			}
			s.data = s.data || call.Data
			for _, a := range call.After {
				// how says what else the capture shows of the record: the API it went to, the service it went
				// through, the Region it landed in, the network it came from.
				entry, scoped := spec.Services[a.Service], apiScopeType(spec, spec.Services[a.Service])
				var how []string
				if to := anotherAPI(spec, entry, a); a.Event == "" && to != "" {
					how = append(how, "to "+to)
				}
				if a.Via != "" && a.Event == "" && a.Identity != apispec.IdentityService {
					how = append(how, apiUnder(a.Via))
				}
				if a.Region != "" {
					how = append(how, "in another Region")
				}
				if a.Source != "" {
					how = append(how, "from "+a.Source)
				}
				switch a.Identity {
				case "":
				case apispec.IdentityService:
					how = append(how, "as the service itself")
				default:
					how = append(how, "in the scope alone")
				}
				if a.Host != nil {
					how = append(how, "tlsDetails naming another of the service's endpoints")
				}
				what := firstNonEmpty(a.Name, a.Op)
				switch {
				case a.Identity == apispec.IdentityService:
					what += " by " + a.Via + " itself"
				case a.Event != "" && a.Service == "":
					what += " for each key, as its own event in the caller's session"
				case a.Event != "":
					what += " as its own event"
				case a.Api != "" && a.Service == "":
					what += " for the caller"
				case a.Service != "" && entry.AssumedBy != "" && scoped == "AWS::EC2::Instance":
					what += " by the agent of an EC2 instance"
				case a.Service != "" && entry.AssumedBy != "" && scoped != "":
					what += " by a role " + apiServiceTitle(entry.AssumedBy) + " assumes for the " + apiScopeUnit(scoped)
				case a.Service != "" && entry.AssumedBy != "" && entry.AssumedBy != lambdaService && entry.AssumedBy != spec.Source:
					// a role of the account another service assumes to deliver for it (VPC Flow Logs' delivery role)
					what += " by the role of the account " + entry.AssumedBy + " assumes"
				case a.Service != "" && entry.AssumedBy != "":
					what += " by the function it invoked"
				case a.Service != "":
					what += " by " + a.Service
				case carriesCall(a):
					what += " with the call's requestID"
				}
				if len(how) > 0 {
					what += " (" + strings.Join(how, ", ") + ")"
				}
				if !slices.Contains(s.after, what) {
					s.after = append(s.after, what)
				}
				place(a, call.Op)
			}
		}
		for _, a := range spec.Before {
			place(a, "")
		}
	}
	names := make([]string, 0, len(ops))
	for op := range ops {
		names = append(names, op)
	}
	sort.Strings(names)
	rows := make([]sdk.EventRow, 0, len(names))
	for _, op := range names {
		s := ops[op]
		svcList := make([]string, len(s.services))
		for i, svc := range s.services {
			svcList[i] = apiServiceTitle(svc)
		}
		svcs := apiJoin(svcList)
		consoles := s.consoles // a call on another service's API is made in that service's console
		if len(consoles) == 0 {
			consoles = svcList
		}
		row := sdk.EventRow{ID: "AwsApiCall/" + op, Doc: sdk.EventDoc{
			When: fmt.Sprintf("A CI job's API coverage run of %s calls it as the capture made it (`aws.events.api_run`: every operation the captures called is in the timeline with its captured record shape).", svcs),
			UI:   "The " + apiJoin(consoles) + " console, AWS CLI or an SDK (here the run's aws-sdk-go-v2 client).",
		}}
		event := func(w way) string {
			details := "serviceEventDetails"
			if w.extra {
				details = "additionalEventData"
			}
			return fmt.Sprintf("%s, %s logs `%s` as its own event (eventType AwsServiceEvent: no principal makes it, `userIdentity.invokedBy` names %s, %s, and %s stands in for the parameters), as the capture showed",
				apiLead(w), apiServiceTitle(firstNonEmpty(w.name, w.by)), op, w.viaName, apiRequestID(w.call, w.rid, w.ownRID), details)
		}
		function := func(w way) string {
			if w.instance {
				// An EC2 instance's agent, under the instance profile EC2 assumes for it: the records carry
				// inScopeOf and ec2RoleDelivery and no invokedBy; the registration names the pseudo-role
				// aws:ec2-instance as its session issuer, before the profile's credentials reach the agent; on a
				// session's data channel the identity is the scope alone.
				under := " under the role"
				if w.issuer {
					under = " under the role, or under the pseudo-role `aws:ec2-instance` for the registration it makes before the profile's credentials reach it"
				}
				scoped := ""
				if w.scoped {
					scoped = "; on a session's data channel the identity is the scope alone (the type, the account and an empty `inScopeOf`, no session)"
				}
				return fmt.Sprintf("%s, the agent of the EC2 instance whose profile %s assumes for it makes `%s` (userIdentity is AssumedRole%s, with `inScopeOf` naming the instance and `ec2RoleDelivery` saying how its credentials reached it, the session is the instance's id and there is no `invokedBy`%s)%s, as the capture showed",
					apiLead(w), apiServiceTitle(w.name), op, under, scoped, apiRegion(w.region))
			}
			how := "there is no `invokedBy`, as the function's code made the call"
			if w.via {
				how = "`userIdentity.invokedBy` names " + w.viaName + ", as the call went through that service"
			}
			if w.name == apiSpecSet()[w.by].Source {
				// The service acts under a role of the account it assumes itself: S3 replicating an object under the
				// bucket's replication role.
				return fmt.Sprintf("%s, %s makes `%s` under a role of the account it assumes itself (userIdentity is AssumedRole under the role in the session `%s`, and %s)%s, as the capture showed",
					apiLead(w), apiServiceTitle(w.by), op, w.session, how, apiRegion(w.region))
			}
			if w.name != lambdaService {
				// A role of the account another service assumes to deliver for it (VPC Flow Logs writing to a log group).
				return fmt.Sprintf("%s, %s makes `%s` with a role of the account it assumes to work for the account (userIdentity is AssumedRole under the role and %s)%s, as the capture showed",
					apiLead(w), apiServiceTitle(w.name), op, how, apiRegion(w.region))
			}
			return fmt.Sprintf("%s, the function %s invoked makes `%s`%s under its execution role, a role of the account that %s assumes for it (userIdentity is AssumedRole under the role, the session is the function's name and %s)%s, as the capture showed",
				apiLead(w), apiServiceTitle(w.by), op, apiToAnother(w.api), w.name, how, apiRegion(w.region))
		}
		// A role the service assumes for a unit of its work (an ECS task) makes the call from the unit's own
		// address: the records carry inScopeOf, which names the unit, and no invokedBy; the session is the unit's id.
		// On a session's data channel the identity is the scope alone.
		task := func(w way) string {
			unit, scoped := apiScopeUnit(w.scope), ""
			if w.scoped {
				scoped = "; on a session's data channel the identity is the scope alone (the type, the account and an empty `inScopeOf`, no session)"
			}
			return fmt.Sprintf("%s, a role %s assumes for the %s makes `%s`%s: userIdentity is AssumedRole under the role, with `inScopeOf` naming the %s (issuerType `%s`), the session is the %s's id and there is no `invokedBy`%s%s, as the capture showed",
				apiLead(w), apiServiceTitle(w.name), unit, op, apiToAnother(w.api), unit, w.scope, unit, scoped, apiRegion(w.region))
		}
		api := func(w way) string {
			rid, endpoint := "", ""
			if w.call {
				rid = ", the requestID is the call's own"
			}
			if w.endpoint {
				endpoint = " and vpcEndpointId is AWS Internal"
			}
			made := fmt.Sprintf("%s has %s do `%s` for the caller (the record is in the caller's own session: `userIdentity.invokedBy` names %s, eventSource is %s%s%s%s)",
				apiServiceTitle(w.by), apiServiceTitle(w.name), op, w.viaName, w.name, rid, endpoint, apiRegion(w.region))
			if w.viaName == "" { // the caller made the call itself, to another service's API (the key the coverage run made for its parameters)
				made = fmt.Sprintf("the caller itself makes `%s` to the API of %s (the record is in the caller's own session: there is no `userIdentity.invokedBy`, eventSource is %s%s%s)",
					op, apiServiceTitle(w.name), w.name, rid, apiRegion(w.region))
			}
			return apiLead(w) + ", " + made + ", as the capture showed"
		}
		self := func(w way) string {
			rid := ""
			if w.call {
				rid = " and the requestID is the call's own"
			}
			if w.name != "" { // another service's API (AWS Config assuming its role in STS)
				rid += "; eventSource is " + w.name
			}
			return fmt.Sprintf("%s, %s logs `%s` as made by an AWS service itself (userIdentity is the type AWSService and `invokedBy` alone, naming %s, which is also the source address and the user agent: no principal, no session, no tlsDetails%s)%s, as the capture showed",
				apiLead(w), apiServiceTitle(w.by), op, w.viaName, rid, apiRegion(w.region))
		}
		role := func(w way) string {
			how := "userIdentity is the role in a session and `invokedBy` names the service"
			if w.direct {
				how = "userIdentity is the role in a session, and the service's own code makes the call from AWS's network, with no `invokedBy`"
			}
			return fmt.Sprintf("%s, %s makes `%s` through its service-linked role `%s`%s: %s%s, as the capture showed",
				apiLead(w), apiServiceTitle(w.by), op, w.name, apiToAnother(w.api), how, apiRegion(w.region))
		}
		own := func(s *seen) string {
			return fmt.Sprintf("%s, the run's own caller makes `%s` again%s, as the capture showed", apiLead(s.own), op, apiOwnAgain(s.ownHows, s.ownByHow, true))
		}
		// said is how the run logs the operation without calling it itself, in the order the row names them.
		said := []struct {
			w   way
			say func(way) string
		}{{s.self, self}, {s.event, event}, {s.function, function}, {s.task, task}, {s.api, api}, {s.role, role}}
		switch {
		case !s.called && has(s.keyed) && !has(s.self) && !has(s.event) && !has(s.function) && !has(s.task) && !has(s.api) && !has(s.role) && !has(s.own):
			row.ID = "" // only the keys of a batch call: their own row below
		case !s.called:
			if has(s.event) {
				row.ID = "AwsServiceEvent/" + op
			}
			switch {
			case has(s.self) || has(s.event) || has(s.function) || has(s.task) || has(s.role) || (has(s.api) && s.api.viaName != ""):
				row.Doc.UI, row.Doc.Transitive = "None: AWS does it.", "None."
			case has(s.api):
				// The caller itself makes it, before the run's first call (the network the harness set up): from
				// the console or an SDK of the API it went to, the page the row has without the run.
				row.Doc.UI, row.Doc.Transitive = "The "+apiServiceTitle(s.api.name)+" console, AWS CLI or an SDK (here the run's aws-sdk-go-v2 client).", "None."
			}
			n := 0
			for _, y := range said {
				if !has(y.w) {
					continue
				}
				if n == 0 {
					row.Doc.When = y.say(y.w) + " (`aws.events.api_run`)."
				} else {
					row.Doc.When += " " + y.say(y.w) + "."
				}
				n++
			}
			switch {
			case has(s.own) && n == 0: // only the run's own caller, again
				row.Doc.When = own(s) + " (`aws.events.api_run`)."
			case has(s.own):
				row.Doc.When += " " + own(s) + "."
			}
		default:
			if len(s.sdkOps) > 0 {
				row.Doc.When += " The run calls the API's " + apiCalls(s.sdkOps) + ", which the service logs under this name."
			}
			if has(s.self) {
				row.Doc.When += " " + self(s.self) + "."
			}
			if len(s.denied) > 0 {
				roles := make([]string, len(s.denied))
				for i, svc := range s.denied {
					roles[i] = "`" + apiDeniedRole(svc) + "`"
				}
				row.Doc.When += " The run also makes the call from a role without permissions (" + apiJoin(roles) + "), which logs " + apiJoin(s.denials) + "."
			}
			if len(s.refusedBy) > 0 {
				// The capture's own caller was refused it (AWS Organizations refuses a member account nearly every
				// call): each refusing service with its own counts, as another service's run may make the call too.
				var by []string
				for _, svc := range s.refusedBy {
					how := "by " + apiServiceTitle(svc)
					if s.ownDenied[svc] < s.ownCalls[svc] {
						how += fmt.Sprintf(" in %d of its %d calls", s.ownDenied[svc], s.ownCalls[svc])
					}
					by = append(by, how+", which logs "+apiJoin(s.refused[svc]))
				}
				row.Doc.When += " The run's own caller is refused it " + strings.Join(by, "; and ") + ", as the capture's was."
			}
			if len(s.users) > 0 {
				row.Doc.When += " The run also makes the call " + apiJoin(s.users) + "."
			}
			if s.data {
				row.Doc.When += " It is logged as a data event (`eventCategory` Data, `managementEvent` false), as the capture showed."
			}
			if again := apiOwnAgain(s.ownHows, s.ownByHow, false); again != "" {
				row.Doc.When += " The capture also logs it " + again + ", as the run does."
			}
			if s.apiOf != "" {
				row.Doc.When += fmt.Sprintf(" The call's own record names %s as its eventSource, as the capture showed.", s.apiOf)
			}
			if s.data {
				row.Doc.When += " It is logged as a data event (`eventCategory` Data, `managementEvent` false), as the capture showed."
			} else if s.dataCopy {
				row.Doc.When += " The call is a management event, and the record after it under its requestID a data event (`eventCategory` Data, `managementEvent` false): a trail with a data event selector logs the call twice."
			}
			if s.anonymous {
				row.Doc.When += " The run also makes the call with no credentials, which S3 logs under the AWSAccount `anonymous` (an empty principalId)."
			}
			if len(s.agents) > 0 {
				row.Doc.When += " Some of its calls are made with a client that is no AWS SDK (" + apiJoin(s.agents) + ", fetching a presigned URL or anonymously), whose user agent the record carries."
			}
			if has(s.keyed) {
				row.Doc.When += " " + apiServiceTitle(s.keyed.by) + " also logs it as its own event for each key of a batch call (row `AwsServiceEvent/" + op + "`)."
			}
			if has(s.child) {
				what := "" // Secrets Manager reads each secret a batch call asked for; KMS logs the replica key a ReplicateKey call made
				if s.child.by == "secretsmanager" {
					what = " for each secret that call asked for"
				}
				row.Doc.When += fmt.Sprintf(" %s, %s also logs it%s with the call's own requestID%s%s, as the capture showed.",
					apiLead(s.child), apiServiceTitle(s.child.by), what, apiThrough(s.child.via), apiInRegion(s.child.region))
			}
			if has(s.event) {
				// The service also logs the operation as its own event (ECR's pull-through cache creates the
				// repository a pull asked for): a record of another eventType, so a row of its own.
				rows = append(rows, sdk.EventRow{ID: "AwsServiceEvent/" + op, Doc: sdk.EventDoc{
					When: event(s.event) + " (`aws.events.api_run`).", UI: "None: AWS does it.", Transitive: "None."}})
			}
			if has(s.function) {
				row.Doc.When += " " + function(s.function) + "."
			}
			if has(s.task) {
				row.Doc.When += " " + task(s.task) + "."
			}
			if has(s.api) {
				row.Doc.When += " " + api(s.api) + "."
			}
			if has(s.role) && s.role.direct {
				// A service-linked role's own code making a call another run makes too (EC2 Instance Connect
				// reading the network interfaces EC2's run lists); a role through its service is not told here.
				row.Doc.When += " " + role(s.role) + "."
			}
			if has(s.self) {
				row.Doc.When += " " + self(s.self) + "."
			}
			if len(s.hosts) > 0 {
				hosts := make([]string, len(s.hosts))
				for i, h := range s.hosts {
					hosts[i] = "`" + h + "`"
				}
				row.Doc.When += " The call's record names " + apiJoin(hosts) + " in `tlsDetails` rather than the service's own endpoint, as the capture showed."
			}
			if has(s.role) {
				row.Doc.When += " " + role(s.role) + "."
			}
			if len(s.after) > 0 {
				row.Doc.Transitive = "The run logs " + strings.Join(s.after, ", ") + " after it, as the capture did."
			}
		}
		if row.ID != "" {
			if !s.called && s.dataCopy {
				row.Doc.When += " It is a data event (`eventCategory` Data, `managementEvent` false): a trail logs it only with a data event selector."
			}
			rows = append(rows, row)
		}
		if has(s.keyed) {
			// The keys of a batch call (S3's DeleteObjects): the service's own event, logged in the caller's session.
			rows = append(rows, sdk.EventRow{ID: "AwsServiceEvent/" + op, Doc: sdk.EventDoc{
				When: fmt.Sprintf("%s, %s logs `%s` once for each key that call named, as its own event in the caller's session (eventType AwsServiceEvent with the caller's userIdentity, no requestID and no request parameters, the key in `resources`, the call's requestID as `additionalEventData.parentRequestID` and the key's own error, a data event), as the capture showed (`aws.events.api_run`).",
					apiLead(s.keyed), apiServiceTitle(s.keyed.by), op),
				UI: "None: AWS logs it for the batch call.", Transitive: "None."}})
		}
	}
	return rows
}

// apiCallerKind says how a call of a run's other caller is made, by the kind of the spec's user: IAM's run
// creates its user itself; STS's run calls as users the harness made before the run, with their keys or the
// temporary credentials GetSessionToken gave them, as the sessions of roles it assumed itself, and as a SAML user.
func apiCallerKind(service, kind string) string {
	switch kind {
	case "token":
		return "with the temporary credentials GetSessionToken gave an IAM user (`userIdentity.type` IAMUser with an `ASIA` key and a `sessionContext`)"
	case "role":
		return "in the session of a role the run assumed itself (`userIdentity.type` AssumedRole, a chained session carrying the `sourceIdentity` of its first hop)"
	case "saml":
		return "as a SAML user (`userIdentity.type` SAMLUser: the assertion's NameID and the provider's hash, no ARN and no key)"
	}
	if service == "iam" {
		return "as the IAM user it created earlier in the run, with that user's own key (`userIdentity.type` IAMUser)"
	}
	return "as an IAM user of the test account, with that user's own key (`userIdentity.type` IAMUser)"
}

// apiRequestID is what a service event's record has in place of a requestID: none, one the service composed, or
// the call's own (the network interface EC2 deletes after a TerminateInstances call, under its requestID).
func apiRequestID(call, composed, own bool) string {
	switch {
	case call && own:
		return "the requestID is the call's own or the event's own, as the capture has it"
	case call:
		return "the requestID is the call's own"
	case composed:
		return "the requestID names the resource it is about"
	case own:
		return "the requestID is a UUID of its own"
	}
	return "there is no requestID"
}

// apiDenial is what the role without permissions gets from a call, as the spec lists it: IAM's AccessDenied with
// no request parameters, or a denial that keeps them (EC2's Client.UnauthorizedOperation, Sign-In's AccessDenied;
// EKS's AccessDenied, whose writes put the denial's text in responseElements rather than errorMessage).
func apiDenial(call apispec.Step) string {
	if call.Error == "AccessDenied" && call.Response != nil && call.Params == nil { // GuardDuty's denial text in responseElements
		return "an `AccessDenied` with the denial text in responseElements"
	}
	if call.Error == "" || call.Params == nil {
		return "an `AccessDenied` with no request parameters"
	}
	article := apiArticle(call.Error)
	if call.Response != nil && call.Message == nil {
		return article + " `" + call.Error + "` with the request's parameters kept and the denial's text in `responseElements`"
	}
	return article + " `" + call.Error + "` with the request's parameters kept"
}

// apiArticle is the indefinite article before word: an before a vowel (an AccessDenied), else a (a
// NotAuthorizedException, a Client.UnauthorizedOperation).
func apiArticle(word string) string {
	if word != "" && strings.ContainsRune("AEIOUaeiou", rune(word[0])) {
		return "an"
	}
	return "a"
}

// apiRefusal is what a call the run's own caller is refused logs, as its capture showed: the code, whether the
// request's parameters are kept, and whether resources names the target (AWS Organizations names it there alone).
func apiRefusal(call apispec.Step) string {
	d := apiArticle(call.Error) + " `" + call.Error + "` with no request parameters"
	if call.Params != nil {
		d = apiArticle(call.Error) + " `" + call.Error + "` with the request's parameters kept"
	}
	if call.Resources != nil {
		d += " and the target named in `resources`"
	}
	return d
}

// apiUnder says how a record was made through a name: through the service (its DNS name), or under AWS Internal.
func apiUnder(via string) string {
	if via == internalCaller {
		return "under " + via
	}
	return "through " + via
}

// apiThrough is ", through the service (`userIdentity.invokedBy`)" when the records are logged that way.
func apiThrough(via bool) string {
	if via {
		return ", through the service (`userIdentity.invokedBy`)"
	}
	return ""
}

// apiCalls names the calls an after-step follows.
func apiCalls(calls []string) string {
	quoted := make([]string, len(calls))
	for i, c := range calls {
		quoted[i] = "`" + c + "`"
	}
	return apiJoin(quoted)
}

// apiAgain says how the capture logs a call again after another one, as the run's own caller makes it: plainly
// (""), in another Region of the run (a multi-region key's replica), as made through the service or under AWS
// Internal (EC2 reading an instance back for the caller), or both.
func apiAgain(by string, a apispec.Step) string {
	var how []string
	if a.Region != "" {
		how = append(how, "in another Region of the run")
	}
	if a.Via != "" {
		if a.Via == by+".amazonaws.com" {
			how = append(how, "logged as made through the service (`userIdentity.invokedBy`)")
		} else {
			how = append(how, "logged as made "+apiUnder(a.Via)+" (`userIdentity.invokedBy`)")
		}
	}
	if len(how) == 0 {
		return ""
	}
	return ", " + strings.Join(how, " and ")
}

// apiOwnAgain says after which calls the run's own caller makes a call again, each way it is logged naming the
// calls after which it is so (plainly, when plain is kept; in another Region; under a name), as "after `X`,
// in another Region of the run and after `Y`, logged as made under AWS Internal (...)"; "" when there is no
// such way and plain is not kept.
func apiOwnAgain(hows []string, byHow map[string][]string, plain bool) string {
	var parts []string
	for _, how := range hows {
		if how == "" && !plain {
			continue
		}
		parts = append(parts, "after "+apiCalls(byHow[how])+how)
	}
	return strings.Join(parts, " and after ")
}

// apiInRegion is ", in another Region of the run" when the record is logged in one.
func apiInRegion(region bool) string {
	if region {
		return ", in another Region of the run"
	}
	return ""
}

// lambdaService is the service that assumes a rotation function's execution role: the role of the account a
// function the service invoked calls with, rather than one a service assumes to deliver for the account.
const lambdaService = "lambda.amazonaws.com"

// apiServiceTitle is a service's DNS name as prose: what apiServiceNames says, else the name itself.
func apiServiceTitle(svc string) string {
	if n, ok := apiServiceNames[strings.TrimSuffix(svc, ".amazonaws.com")]; ok {
		return n
	}
	return svc
}

// apiRegion says that some of the records land in another Region of the run.
func apiRegion(region bool) string {
	if region {
		return "; some of the records land in another Region of the run"
	}
	return ""
}

// apiScopeType is what a role's credentials were issued to (userIdentity.inScopeOf.issuerType): an EC2
// instance's profile (AWS::EC2::Instance), an ECS task's role (AWS::ECS::Task); "" when the role's records carry
// no scope.
func apiScopeType(spec *apispec.Spec, s apispec.Service) string {
	if s.InScopeOf == "" {
		return ""
	}
	shape, _ := spec.Shapes[s.InScopeOf].(map[string]any)
	t, _ := shape["issuerType"].(string)
	return t
}

// apiScopeUnit is a scope's type in prose: what inScopeOf.issuerType names after its namespace (AWS::ECS::Task: a
// task).
func apiScopeUnit(scope string) string {
	if i := strings.LastIndex(scope, "::"); i >= 0 {
		scope = scope[i+2:]
	}
	return strings.ToLower(scope)
}

// anotherAPI is the service whose API a record of a service's role went to when it is not the run's own service:
// the step's api, or the eventSource the role's entry names (a task's roles read SSM).
func anotherAPI(spec *apispec.Spec, s apispec.Service, a apispec.Step) string {
	if a.Api != "" {
		return a.Api
	}
	if s.Source != "" && s.Source != spec.Source {
		return s.Source
	}
	return ""
}

// apiToAnother is ", to the API of <service> (eventSource <dns>)" when a record of a service's role or a service
// principal went to another service's API; "" when it went to the logging service's own.
func apiToAnother(api string) string {
	if api == "" {
		return ""
	}
	return ", to the API of " + apiServiceTitle(api) + " (eventSource " + api + ")"
}

// APIRunRowIDs are the catalog ids of the API run rows, one per operation the captures called.
func APIRunRowIDs() []string {
	rows := apiRunRows()
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.ID
	}
	return out
}

// firstNonEmpty is the first of two strings that is not empty.
func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// apiHostDoc is the host a call's record names in tlsDetails (a step's host), as docs/events.md shows it: the
// Region, the account and a name of the run as <region>, <account> and <name>; empty when the step names none.
func apiHostDoc(h any) string {
	parts, ok := h.(apispec.Parts)
	if !ok {
		s, _ := h.(string)
		return s
	}
	var b strings.Builder
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			b.WriteString(v)
		case apispec.Ref:
			switch apispec.RefKind(v) {
			case "region":
				b.WriteString("<region>")
			case "account":
				b.WriteString("<account>")
			default:
				b.WriteString("<name>")
			}
		}
	}
	return b.String()
}

// apiJoin is a list in prose: a, a and b, or a, b and c.
func apiJoin(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
