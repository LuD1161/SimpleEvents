package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// catalog holds, for every event the sources emit, when it fires, the UI action that produces it in the real
// product, and the transitive events it implies or causes. It is hand-written knowledge, but it cannot drift
// from the code: TestCatalogCoversEmissions fails if a source emits an event without a row here, or a row
// names an event no source emits. UI actions describe the documented console/admin paths of each product;
// where a product does not document the path behind a call, the row or its source's note says so. Transitive
// notes describe documented product behaviour, not emitted records; a claim that rests on inference instead of
// a cited vendor page is marked inferred. The vendor pages behind each source are linked in the rendered
// document (docs/events.md).
type eventDoc struct {
	When       string
	UI         string
	Transitive string
}

// key is "source\x1fdiscriminator" with the source's own event id (kind for AWS's two shapes, the raw
// event name for the rest).
func key(source, id string) string { return source + "\x1f" + id }

var catalogRows = []struct {
	source, id string
	doc        eventDoc
}{
	// ---- aws.cloudtrail: id is "eventType/eventName"
	{"aws.cloudtrail", "AwsConsoleSignIn/ConsoleLogin", eventDoc{
		When:       "A person signs in to the AWS console (baseline daily traffic; every scenario with a human at a browser).",
		UI:         "Console sign-in page (or the IdP's AWS app tile redirecting in).",
		Transitive: "Later API calls from that session carry `sessionCredentialFromConsole: true` and omit `tlsDetails`; both shown in the documented root `EnableMFADevice` example. MFA sign-ins show a `CheckMfa` and federation a `GetSigninToken` before `ConsoleLogin`; both are documented on the sign-in events page and neither is modelled. A SAML-federated sign-in is preceded by `AssumeRoleWithSAML`.",
	}},
	{"aws.cloudtrail", "AwsApiCall/AssumeRoleWithWebIdentity", eventDoc{
		When:       "A CI workflow starts: GitHub Actions exchanges its OIDC token for role credentials (baseline).",
		UI:         "None: a workflow step, not a person.",
		Transitive: "`responseElements.credentials` is the session: every later Terraform call carries that `accessKeyId`, so sessions correlate by key id.",
	}},
	{"aws.cloudtrail", "AwsApiCall/AssumeRoleWithSAML", eventDoc{
		When:       "A federated user opens the AWS app tile in the org's SAML IdP (classic IAM SAML federation, not IAM Identity Center).",
		UI:         "The IdP's AWS app tile (SAML 2.0 federation against an IAM identity provider).",
		Transitive: "In a real console flow the IdP redirect lands on a `ConsoleLogin` for the federated identity. Our generator emits the prod change instead, so no `ConsoleLogin` follows this event in our stream.",
	}},
	{"aws.cloudtrail", "AwsApiCall/AssumeRole", eventDoc{
		When:       "A principal takes a role via CLI/SDK (`aws sts assume-role`): CI runners, automation, admins.",
		UI:         "None: API/CLI.",
		Transitive: "The returned credentials are what the following calls authenticate with.",
	}},
	{"aws.cloudtrail", "AwsApiCall/GetSessionToken", eventDoc{
		When:       "An IAM user with MFA asks for temporary credentials (baseline).",
		UI:         "None: CLI/SDK.",
		Transitive: "The temporary credentials are used by later calls.",
	}},
	{"aws.cloudtrail", "AwsApiCall/GetFederationToken", eventDoc{
		When:       "A federated identity is minted without SAML (baseline).",
		UI:         "None: API.",
		Transitive: "The federated credentials are used by later calls.",
	}},
	{"aws.cloudtrail", "AwsApiCall/GetCallerIdentity", eventDoc{
		When:       "A principal checks who it is (`aws sts get-caller-identity`), common right after assuming a role.",
		UI:         "None: CLI.",
		Transitive: "None.",
	}},
	{"aws.cloudtrail", "AwsApiCall/CreateTags", eventDoc{
		When:       "Baseline Terraform tags EC2 resources (planned-in-code signal).",
		UI:         "EC2 console → resource → Tags → Add tag.",
		Transitive: "None.",
	}},
	{"aws.cloudtrail", "AwsApiCall/ModifyInstanceAttribute", eventDoc{
		When:       "Baseline ops change an instance attribute (type, security groups, termination protection).",
		UI:         "EC2 console → Instances → instance → Actions → Instance settings (a type change needs the instance stopped first).",
		Transitive: "Security-group and termination-protection changes take effect immediately.",
	}},
	{"aws.cloudtrail", "AwsApiCall/RunInstances", eventDoc{
		When:       "An Auto Scaling group scales out: the service-linked role launches one instance (baseline, the last slice of AWS traffic; a scale-in is not modelled: `TerminateInstances` has no verified shape yet).",
		UI:         "None directly: the EC2 Auto Scaling service calls EC2 on the customer's behalf; the human action upstream is editing the group's desired capacity (or a scaling policy firing), and the ASG API calls themselves are not in this stream.",
		Transitive: "The caller is `AssumedRole` under `AWSServiceRoleForAutoScaling` with `invokedBy: autoscaling.amazonaws.com` and no `tlsDetails` (AWS service caller). The launched instance is not in Terraform state, so nothing is `planned_in_code`, and it stays invisible until someone touches it.",
	}},
	{"aws.cloudtrail", "AwsApiCall/DescribeSecurityGroups", readDoc("EC2 console → Security Groups, or `aws ec2 describe-security-groups`.")},
	{"aws.cloudtrail", "AwsApiCall/DescribeInstances", readDoc("EC2 console → Instances, or `aws ec2 describe-instances`.")},
	{"aws.cloudtrail", "AwsApiCall/DescribeVpcs", readDoc("EC2 console → Your VPCs, or `aws ec2 describe-vpcs`.")},
	{"aws.cloudtrail", "AwsApiCall/DescribeLogGroups", readDoc("CloudWatch console → Logs → Log groups, or CLI.")},
	{"aws.cloudtrail", "AwsApiCall/DescribeTrails", readDoc("CloudTrail console → Trails, or CLI.")},
	{"aws.cloudtrail", "AwsApiCall/ListBuckets", readDoc("S3 console → the bucket list page, or `aws s3 ls` (API-only).")},
	{"aws.cloudtrail", "AwsApiCall/ListRoles", readDoc("IAM console → Roles, or CLI.")},
	{"aws.cloudtrail", "AwsApiCall/ListFunctions20150331", readDoc("Lambda console → Functions, or CLI.")},
	{"aws.cloudtrail", "AwsApiCall/GetRole", readDoc("IAM console → the role's detail page, or CLI.")},
	{"aws.cloudtrail", "AwsApiCall/GetBucketPolicy", readDoc("S3 console → bucket → Permissions tab (the console fetches the policy to render it; inferred), or CLI.")},
	{"aws.cloudtrail", "AwsApiCall/GetParameter", readDoc("None: API/CLI (`aws ssm get-parameter`); the Parameter Store console detail page also reads it (inferred).")},
	{"aws.cloudtrail", "AwsApiCall/Decrypt", eventDoc{
		When:       "KMS decryption of a secret or data key (SDK/CLI; the SSM SecureString reads decrypt under the hood).",
		UI:         "None: API.",
		Transitive: "None (read-only); the plaintext never appears in the record.",
	}},
	{"aws.cloudtrail", "AwsApiCall/AuthorizeSecurityGroupIngress", eventDoc{
		When:       "Baseline ops add a rule; the firewall scenario opens SSH/RDP to the world.",
		UI:         "EC2 console → Security Groups → Inbound rules → Edit.",
		Transitive: "The rule takes effect immediately; the traffic it allows is not a CloudTrail event.",
	}},
	{"aws.cloudtrail", "AwsApiCall/RevokeSecurityGroupIngress", eventDoc{
		When:       "Baseline ops remove a rule (also the platform's remediation of the open-firewall scenario).",
		UI:         "EC2 console → Security Groups → Inbound rules → Edit.",
		Transitive: "The rule stops matching traffic immediately.",
	}},
	{"aws.cloudtrail", "AwsApiCall/CreateUser", eventDoc{
		When:       "The `iam_privilege_escalation` scenario and the AWS half of `story_okta_admin_then_aws_admin`.",
		UI:         "IAM console → Users → Create user.",
		Transitive: "The user exists but can do nothing until `CreateAccessKey`.",
	}},
	{"aws.cloudtrail", "AwsApiCall/CreateAccessKey", eventDoc{
		When:       "Credentials are minted for a user, in the `iam_privilege_escalation` and `root_account_used` scenarios, and in `story_okta_admin_then_aws_admin` (the escalation's new key).",
		UI:         "IAM console → Users → Security credentials → Create access key.",
		Transitive: "The key works immediately and is what the later S3 calls authenticate with; key inventory is the detection, not another event.",
	}},
	{"aws.cloudtrail", "AwsApiCall/AttachUserPolicy", eventDoc{
		When:       "The `iam_privilege_escalation` scenario and the AWS half of `story_okta_admin_then_aws_admin` (AdministratorAccess on the new user).",
		UI:         "IAM console → Users → Permissions → Add permissions.",
		Transitive: "Permissions change immediately; no further event marks the escalation.",
	}},
	{"aws.cloudtrail", "AwsApiCall/AttachRolePolicy", eventDoc{
		When:       "Baseline Terraform applies role permissions.",
		UI:         "IAM console → Roles → Permissions → Add permissions.",
		Transitive: "Permissions change immediately.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutRolePolicy", eventDoc{
		When:       "Baseline Terraform writes an inline policy.",
		UI:         "IAM console → Roles → Permissions → Inline policies.",
		Transitive: "Permissions change immediately.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutBucketAcl", eventDoc{
		When:       "The `s3_bucket_made_public` scenario; also the `offboarded_user_active` scenario and the AWS half of `story_offboarded_still_active`.",
		UI:         "S3 console → Bucket → Permissions → Access control list.",
		Transitive: "The bucket becomes publicly readable; anonymous reads are data events, so the ACL write is the only management trace.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutBucketPolicy", eventDoc{
		When:       "Baseline ops set a bucket policy.",
		UI:         "S3 console → Bucket → Permissions → Bucket policy.",
		Transitive: "Policy takes effect immediately.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutBucketPublicAccessBlock", eventDoc{
		When:       "Baseline ops guard a bucket.",
		UI:         "S3 console → Bucket → Permissions → Block public access.",
		Transitive: "None beyond the guard itself.",
	}},
	{"aws.cloudtrail", "AwsApiCall/DeleteBucketPublicAccessBlock", eventDoc{
		When:       "The `s3_bucket_made_public` scenario removes the guard before opening the ACL.",
		UI:         "S3 console → Bucket → Permissions → Block public access → Edit → Delete.",
		Transitive: "The public ACL write that follows is no longer blocked.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutBucketVersioning", eventDoc{
		When:       "Baseline Terraform enables versioning.",
		UI:         "S3 console → Bucket → Properties → Versioning.",
		Transitive: "Later overwrites keep the old versions.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutBucketLifecycle", eventDoc{
		When:       "Baseline Terraform manages expiry rules.",
		UI:         "S3 console → Bucket → Management → Lifecycle rules.",
		Transitive: "Objects expire per the rule; the deletions are data events, not management events.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutBucketTagging", eventDoc{
		When:       "Baseline Terraform applies tags (planned-in-code signal).",
		UI:         "S3 console → Bucket → Properties → Tags.",
		Transitive: "None.",
	}},
	{"aws.cloudtrail", "AwsApiCall/PutParameter", eventDoc{
		When:       "Baseline Terraform writes configuration (SecureString where secret).",
		UI:         "Systems Manager console → Parameter Store → Create/Edit parameter, or Terraform.",
		Transitive: "None; a later `GetParameter` is the read that matters in stories.",
	}},
	{"aws.cloudtrail", "AwsApiCall/UpdateFunctionCode20150331v2", lambdaDoc},
	{"aws.cloudtrail", "AwsApiCall/UpdateFunctionConfiguration20150331v2", lambdaDoc},
	{"aws.cloudtrail", "AwsApiCall/StopLogging", eventDoc{
		When:       "The `cloudtrail_logging_disabled` scenario (also possible as clickops by an admin).",
		UI:         "CloudTrail console → Trails → Stop logging.",
		Transitive: "Subsequent management events are not recorded: the detection is the silence after this event.",
	}},
	{"aws.cloudtrail", "AwsApiCall/DeleteTrail", eventDoc{
		When:       "The `cloudtrail_logging_disabled` scenario's hard variant.",
		UI:         "CloudTrail console → Trails → Delete.",
		Transitive: "Same as StopLogging, permanent until a new trail is created.",
	}},

	// ---- gcp.audit: id is protoPayload.methodName
	{"gcp.audit", "storage.objects.get", gcpReadDoc("Cloud Storage browser → bucket → the object's page, or `gcloud storage cp/cat`.")},
	{"gcp.audit", "storage.objects.list", gcpReadDoc("Cloud Storage browser → the bucket's object list, or `gcloud storage ls`.")},
	{"gcp.audit", "storage.buckets.update", eventDoc{
		When:       "Baseline Terraform updates bucket metadata. Admin Activity entry (always on).",
		UI:         "Cloud Storage browser → bucket → Edit bucket.",
		Transitive: "None.",
	}},
	{"gcp.audit", "storage.setIamPermissions", eventDoc{
		When:       "The `gcs_bucket_made_public` scenario (grant to allUsers) and the `gcp_platform_remediation` twin that removes it. Admin Activity entry (always on).",
		UI:         "Cloud Storage browser → bucket → Permissions → Add principals / Remove.",
		Transitive: "Grant and log are one event: the record carries the delta at `protoPayload.serviceData.policyDelta` (`bindingDeltas`), the older of the two documented locations; the bucket is publicly readable immediately after. (Newer records are said to carry the delta in `request`/`response` as well; we emit the `serviceData` form and have no capture to compare against, so unverified.)",
	}},
	{"gcp.audit", "v1.compute.firewalls.insert", eventDoc{
		When:       "The `gcp_firewall_open_to_world` scenario creates the rule. Admin Activity entry (always on).",
		UI:         "VPC network console → Firewall → Create firewall rule.",
		Transitive: "The rule matches traffic immediately; the traffic itself is not an audit event. `firewalls.insert` is a long-running operation, so a real change emits two audit entries: `operation.first`, then `operation.last`; our record is one entry without the `operation` field (not modelled).",
	}},
	{"gcp.audit", "v1.compute.firewalls.patch", eventDoc{
		When:       "Baseline Terraform edits firewall rules (and the scenario's remediation tightens them again). Admin Activity entry (always on).",
		UI:         "VPC network console → Firewall → rule → Edit.",
		Transitive: "Rule takes effect immediately; same two-entry `operation.first`/`operation.last` behaviour as insert, of which our record is the single-entry form.",
	}},
	{"gcp.audit", "v1.compute.instances.setLabels", eventDoc{
		When:       "Baseline Terraform labels instances (planned-in-code signal). Admin Activity entry (always on).",
		UI:         "Compute Engine console → VM instances → instance → Edit labels.",
		Transitive: "None.",
	}},
	{"gcp.audit", "v1.compute.instances.list", gcpReadDoc("Compute Engine console → VM instances, or `gcloud compute instances list`. (Data Access subtype: `ADMIN_READ` per Compute's audit table.)")},
	{"gcp.audit", "google.iam.admin.v1.GetServiceAccount", gcpReadDoc("IAM & Admin console → Service accounts → the account's page, or CLI.")},
	{"gcp.audit", "GetIamPolicy", gcpReadDoc("IAM & Admin console → the project's Permissions page, or CLI (ours is the project-level `getIamPolicy`).")},
	{"gcp.audit", "google.iam.admin.v1.CreateServiceAccountKey", eventDoc{
		When:       "The `gcp_service_account_key_created` scenario. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → Keys → Add key → Create new key.",
		Transitive: "The key file is downloaded exactly once; later use of that key signs JWTs for token exchange (a different log, not modelled here).",
	}},
	{"gcp.audit", "google.iam.admin.v1.PatchServiceAccount", eventDoc{
		When:       "Baseline Terraform updates a service account. Admin Activity entry (always on).",
		UI:         "IAM & Admin console → Service accounts → Edit.",
		Transitive: "None.",
	}},
	{"gcp.audit", "google.logging.v2.ConfigServiceV2.UpdateSink", eventDoc{
		When:       "Baseline platform ops adjust the log export. Admin Activity entry (always on).",
		UI:         "Logging console → Log Router → sink → Edit.",
		Transitive: "Export set changes from the next log entry on.",
	}},
	{"gcp.audit", "google.logging.v2.ConfigServiceV2.DeleteSink", eventDoc{
		When:       "The `gcp_logging_sink_deleted` scenario: the SIEM export is deleted. Admin Activity entry (always on).",
		UI:         "Logging console → Log Router → sink → Delete.",
		Transitive: "Exported logs stop immediately: the detection is the silence in the SIEM, not a downstream event.",
	}},

	// ---- github.audit: id is action
	{"github.audit", "repo.create", eventDoc{
		When:       "Baseline ops create repositories (also the setup step of several scenarios).",
		UI:         "GitHub org page → New repository.",
		Transitive: "The repo starts receiving the member and permission events that follow.",
	}},
	{"github.audit", "team.create", eventDoc{
		When:       "Baseline ops create teams.",
		UI:         "GitHub org page → Teams → New team.",
		Transitive: "The team starts receiving the member events that follow.",
	}},
	{"github.audit", "repo.add_member", eventDoc{
		When:       "A collaborator is added to a repository (baseline ops grants).",
		UI:         "Repository → Settings → Collaborators and teams → Add people.",
		Transitive: "None modelled.",
	}},
	{"github.audit", "team.add_member", eventDoc{
		When:       "An organization member is added to a team (baseline ops grants).",
		UI:         "Org → Teams → team → Members → Add a member.",
		Transitive: "Immediate for existing org members, so no acceptance step.",
	}},
	{"github.audit", "org.invite_member", eventDoc{
		When:       "A new user is invited to join the organization (baseline ops grants).",
		UI:         "Org → People → Invite member.",
		Transitive: "Acceptance logs as `org.add_member` (\"a user joined the organization\"); not modelled.",
	}},
	{"github.audit", "personal_access_token.request_created", eventDoc{
		When:       "A person (or, in our CI scenario, the bot identity) requests a fine-grained PAT that accesses org resources while the org requires approval.",
		UI:         "Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token (selecting org resources puts the token in the org's approval flow).",
		Transitive: "In a real org the request is granted or denied: `personal_access_token.access_granted` / `personal_access_token.request_denied` in the audit log; not modelled. The request itself grants nothing yet.",
	}},
	{"github.audit", "oauth_application.create", eventDoc{
		When:       "The `github_oauth_app_created` scenario sets up an OAuth app for consent phishing.",
		UI:         "Settings → Developer settings → OAuth Apps → Register a new application.",
		Transitive: "The app can now ask users to authorize it; the authorization grant is not modelled.",
	}},
	{"github.audit", "protected_branch.destroy", eventDoc{
		When:       "The `github_protected_branch_destroyed` scenario removes branch protection.",
		UI:         "Repository → Settings → Branches → protection rule → Delete.",
		Transitive: "Force pushes and branch deletions on that branch become possible; pushes themselves are not audit events in our model.",
	}},
	{"github.audit", "repo.destroy", eventDoc{
		When:       "The `github_offboarded_repo_destroyed` scenario deletes a repository.",
		UI:         "Repository → Settings → Danger Zone → Delete this repository.",
		Transitive: "The repo and its content are gone; restores are out of band and would carry the same actor.",
	}},

	// ---- google.workspace: id is "applicationName/eventName"
	{"google.workspace", "login/login_success", eventDoc{
		When:       "A person signs in to their Google account (baseline; console sign-ins precede admin actions).",
		UI:         "Google sign-in page (or SSO redirect).",
		Transitive: "The browser session opens. Workspace records carry no session id, so tying later admin events to this sign-in is actor-plus-time inference, not a recorded link (inferred).",
	}},
	{"google.workspace", "login/login_failure", eventDoc{
		When:       "A failed sign-in. The documented failure reasons live in the deprecated `login_failure_type` parameter (invalid password, disabled account, no permission, unknown); our record carries only `login_type` and `sso_type`, no reason.",
		UI:         "Google sign-in page.",
		Transitive: "None; a run of failures before a success is the credential-stuffing shape the scenarios encode (our detection framing).",
	}},
	{"google.workspace", "admin/CHANGE_APPLICATION_SETTING", eventDoc{
		When:       "Baseline admin ops change Workspace service settings.",
		UI:         "Admin console → Apps → Google Workspace → the service → its settings page (documented in the Admin SDK's application-settings activity list).",
		Transitive: "The setting takes effect for the org (scope per setting; for example mail routing or sharing).",
	}},
	{"google.workspace", "admin/CREATE_GROUP", eventDoc{
		When:       "Baseline admin ops create a group.",
		UI:         "Admin console → Directory → Groups → Create group (documented in the Admin SDK's group-settings activity list).",
		Transitive: "The group is immediately usable for sharing and ACLs; group-based sharing events are not modelled.",
	}},
	{"google.workspace", "admin/RENAME_USER", eventDoc{
		When:       "Baseline admin ops rename a user.",
		UI:         "Admin console → Directory → Users → user → Rename user (documented in the Admin SDK's user-settings activity list).",
		Transitive: "Later events carry the new name; attribution by email is unaffected.",
	}},

	// ---- okta.system_log: id is eventType
	{"okta.system_log", "user.session.start", eventDoc{
		When:       "A person signs in to Okta (baseline daily traffic; the first and last events of the MFA-reset and suspicious-session scenarios).",
		UI:         "Okta sign-in page (browser).",
		Transitive: "Despite the name, SUCCESS does not by itself prove a usable session, because it can precede more authentication or a later policy denial, and `INVALID_CREDENTIALS` does not necessarily mean a wrong password (documented). That the sign-on-policy evaluation and SSO steps of the same sign-in reference this session's `externalSessionId`/`rootSessionId` is inferred: Okta documents no event ordering.",
	}},
	{"okta.system_log", "user.authentication.sso", eventDoc{
		When:       "A person opens an application through Okta (baseline).",
		UI:         "The Okta dashboard's app tile.",
		Transitive: "The outcome is always SUCCESS and that does not confirm the app accepted the user; an OIDC record can also reflect an ID-token refresh rather than a new interactive sign-in (both documented).",
	}},
	{"okta.system_log", "app.oauth2.token.grant.access_token", tokenDoc},
	{"okta.system_log", "app.oauth2.token.grant.refresh_token", tokenDoc},
	{"okta.system_log", "policy.evaluate_sign_on", eventDoc{
		When:       "Okta evaluates its sign-on policies to decide whether the user meets the assurance criteria (baseline; the middle event of the suspicious-session scenario).",
		UI:         "None: Okta itself, riding the signing-in user's session.",
		Transitive: "Documented outcomes: ALLOW (access granted), CHALLENGE (more verification needed), DENY. In the impossible-travel scenario it reports the same new-geo/new-device facts and proxy flag as the sign-in it evaluates, and allows it; baseline evaluations come from home and report neither.",
	}},
	{"okta.system_log", "user.session.end", eventDoc{
		When:       "A person logs out (baseline).",
		UI:         "Okta dashboard → Sign out.",
		Transitive: "The session is invalid afterwards; later events need a new `user.session.start`.",
	}},
	{"okta.system_log", "user.lifecycle.deactivate", eventDoc{
		When:       "The `okta_user_deactivated` scenario (and `story_offboarded_still_active`): an admin deactivates an offboarded person.",
		UI:         "Admin console → Directory → People → user → Deactivate.",
		Transitive: "The user loses sign-in immediately; the app-membership removal follows (next event), and already-issued AWS credentials keep working until expiry, and that gap is the story.",
	}},
	{"okta.system_log", "application.user_membership.remove", eventDoc{
		When:       "In `okta_user_deactivated` (and the offboarding story) it fires as a side-effect of `user.lifecycle.deactivate`, not as a separate admin action; as a direct action it is the removal of the app assignment.",
		UI:         "Direct path: Admin console → Applications → AWS IAM Identity Center → Assignments → Remove. In the story: the deactivation itself, unassigning apps.",
		Transitive: "No new AWS credentials flow to that person through the app; existing ones are the story's risk.",
	}},
	{"okta.system_log", "user.mfa.factor.reset_all", eventDoc{
		When:       "The `okta_mfa_factor_reset` scenario: an admin resets a person's factors.",
		UI:         "Admin console → Directory → People → user → More actions → Reset Multifactor → Reset all.",
		Transitive: "All existing factors stop working; the user must re-enroll, which is the next event.",
	}},
	{"okta.system_log", "user.mfa.factor.activate", eventDoc{
		When:       "The MFA-reset scenario continues: the person enrolls a new factor from an unfamiliar network.",
		UI:         "Okta Verify enrollment prompt after sign-in.",
		Transitive: "The new factor gates future sign-ins.",
	}},
	{"okta.system_log", "user.account.privilege.grant", eventDoc{
		When:       "The `okta_admin_role_granted` scenario and `story_okta_admin_then_aws_admin`: Super Administrator granted to a non-admin.",
		UI:         "Admin console → Directory → People → user → Admin roles tab → edit assignments.",
		Transitive: "The grantee can call admin APIs immediately; in the story they use it to escalate inside AWS.",
	}},
}

// Shared rows: reads that only say "someone looked", token grants, Lambda deploys.
var (
	readWhen  = "Read traffic: Terraform plans and console list pages (baseline). In detection terms this is also the reconnaissance an attacker does before a change (our framing, not vendor-documented behaviour)."
	readTrans = "None (read-only). No single read is an incident; a burst of reads before a write is the attack shape the scenarios encode."
)

// readDoc is an AWS CloudTrail read row with its own UI path. Which console page backs which read call is
// inferred from console behaviour (Amazon does not document console→API mappings); see the AWS section note.
func readDoc(ui string) eventDoc { return eventDoc{When: readWhen, UI: ui, Transitive: readTrans} }

// gcpReadDoc is a GCP read row: a Data Access audit entry, which is off by default (BigQuery is the one
// exception), so it appears only where a project enables it for that service.
func gcpReadDoc(ui string) eventDoc {
	return eventDoc{
		When:       "A read of configuration or data, as a **Data Access** audit entry (`ADMIN_READ`/`DATA_READ`): disabled by default for every service except BigQuery, so it appears only where the project enables it for the service.",
		UI:         ui,
		Transitive: "None (read-only).",
	}
}

var (
	tokenDoc = eventDoc{
		When:       "An application refreshes or mints tokens against Okta's authorization server (baseline; CLI/API traffic, no browser).",
		UI:         "None: API call from the app or CLI.",
		Transitive: "The access token is usable against the app's API until expiry; refresh tokens rotate.",
	}
	lambdaDoc = eventDoc{
		When:       "Baseline deploys change a Lambda function's code or configuration.",
		UI:         "Lambda console → Function → Code / Configuration, or Terraform.",
		Transitive: "The next invocation runs the new code; invocations are not management events.",
	}
)

// vendorRefs links the vendor documentation behind each source's claims, rendered into docs/events.md.
var vendorRefs = map[string]string{
	"aws.cloudtrail":   "[Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) · [SAML console federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_enable-console-saml.html) · [userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)",
	"gcp.audit":        "[Audit log types](https://cloud.google.com/logging/docs/audit) · [enabling Data Access logs](https://cloud.google.com/logging/docs/audit/configure-data-access) · [long-running operations](https://cloud.google.com/logging/docs/audit/understanding-audit-logs) · [Cloud Storage](https://cloud.google.com/storage/docs/audit-logs) · [Compute Engine](https://cloud.google.com/compute/docs/audit-logging) · [IAM](https://cloud.google.com/iam/docs/audit-logging)",
	"github.audit":     "[Organization audit log events](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)",
	"google.workspace": "[Login activity](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login) · [Admin user settings](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings) · [Admin application settings](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-application-settings) · [Admin group settings](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-group-settings)",
	"okta.system_log":  "[Okta event types reference](https://developer.okta.com/docs/reference/api/event-types/)",
}

// sourceNotes carries the per-source facts that shape whole groups of rows, rendered into docs/events.md.
var sourceNotes = map[string]string{
	"aws.cloudtrail":   "Console-side sign-in events (`ConsoleLogin`, `CheckMfa`, `GetSigninToken`) come from `signin.amazonaws.com`. Which console page or CLI form backs a given read call is inferred from console behaviour, because Amazon does not document console→API mappings. Inferred and not modelled: the AWS Management Console's role switch also results in an `AssumeRole` by the user; the console-side events of that switch are not named on any AWS page we checked.",
	"gcp.audit":        "Every row below is an audit log entry. All write rows are **Admin Activity** entries: always written, cannot be disabled. The five read rows (`storage.objects.get`, `storage.objects.list`, `v1.compute.instances.list`, `google.iam.admin.v1.GetServiceAccount`, `GetIamPolicy`) are **Data Access** entries, which are disabled by default for every service except BigQuery and appear only where the project enables them.",
	"github.audit":     "Action descriptions follow GitHub's organization audit-log events reference. An acceptance of an invite is a separate action (`org.add_member`), not part of the invite itself.",
	"google.workspace": "Event names and parameters follow the Admin SDK Reports activity lists; the documented `login_failure_type` reasons are carried in a deprecated parameter that our records omit.",
	"okta.system_log":  "Event-type descriptions follow Okta's event types reference. Okta documents no ordering between the events of one sign-in transaction, so rows that depend on ordering are marked inferred.",
}

// catalog is built from catalogRows at init; the slice form keeps the shared rows readable.
var catalog = func() map[string]eventDoc {
	m := make(map[string]eventDoc, len(catalogRows))
	for _, r := range catalogRows {
		m[key(r.source, r.id)] = r.doc
	}
	return m
}()

// eventID extracts a source's own event discriminator from a record.
func eventID(source string, rec map[string]any) (string, bool) {
	switch source {
	case "aws.cloudtrail":
		return fmt.Sprintf("%s/%s", rec["eventType"], rec["eventName"]), true
	case "gcp.audit":
		switch pp := rec["protoPayload"].(type) {
		case map[string]any:
			id, _ := pp["methodName"].(string)
			return id, id != ""
		case json.RawMessage:
			var m map[string]any
			if err := json.Unmarshal(pp, &m); err != nil {
				return "", false
			}
			id, _ := m["methodName"].(string)
			return id, id != ""
		}
		return "", false
	case "github.audit":
		id, _ := rec["action"].(string)
		return id, id != ""
	case "google.workspace":
		idb, _ := rec["id"].(map[string]any)
		app, _ := idb["applicationName"].(string)
		var name string
		if evs, ok := rec["events"].([]any); ok && len(evs) > 0 {
			if e, ok := evs[0].(map[string]any); ok {
				name, _ = e["name"].(string)
			}
		}
		return app + "/" + name, name != ""
	case "okta.system_log":
		id, _ := rec["eventType"].(string)
		return id, id != ""
	}
	return "", false
}

// CatalogCoverage checks the catalog against what the sources actually emit: every emitted event needs a
// row, and every row needs an emitted event.
func CatalogCoverage(reg *core.Registry) error {
	emitted := map[string]bool{}
	c := core.NewCtx(17)
	for _, src := range reg.Sources() {
		for i := 0; i < 3000; i++ {
			e := src.Baseline(c, 1793491200+float64(i))
			if rec, ok := e.Record.(map[string]any); ok {
				if id, ok := eventID(e.Source, rec); ok {
					emitted[key(e.Source, id)] = true
				}
			}
		}
		for _, sc := range src.Scenarios() {
			for run := 0; run < 8; run++ { // scenario variants (for example StopLogging vs DeleteTrail) are picked
				for _, e := range sc.Gen(c, 1793491200, sc.Name+"-cov") {
					if rec, ok := e.Record.(map[string]any); ok {
						if id, ok := eventID(e.Source, rec); ok {
							emitted[key(e.Source, id)] = true
						}
					}
				}
			}
		}
	}
	var missing, stale []string
	for k := range emitted {
		if _, ok := catalog[k]; !ok {
			missing = append(missing, k)
		}
	}
	for k := range catalog {
		if !emitted[k] {
			stale = append(stale, k)
		}
	}
	if len(missing) > 0 || len(stale) > 0 {
		return fmt.Errorf("catalog out of sync: missing rows for %v; stale rows for %v", missing, stale)
	}
	return nil
}

// EventsDoc renders docs/events.md: the event catalog, grouped by source.
func EventsDoc(reg *core.Registry) string {
	bySource := map[string][]string{}
	for k := range catalog {
		source, id, _ := strings.Cut(k, "\x1f")
		bySource[source] = append(bySource[source], id)
	}
	titles := map[string]string{
		"aws.cloudtrail":   "AWS CloudTrail (management events)",
		"gcp.audit":        "Google Cloud Audit Logs",
		"github.audit":     "GitHub organization audit log",
		"google.workspace": "Google Workspace (Admin SDK Reports)",
		"okta.system_log":  "Okta System Log",
	}
	var sb strings.Builder
	sb.WriteString("# Event catalog\n\nWhat fires when: every event the generator emits, the real-world trigger behind it, the UI action that produces it in the actual product, and the transitive events it implies or causes. Generated from `internal/gendocs/catalog.go` by `go generate`; CI fails if this file drifts. The catalog is pinned to the sources by a test: a new event cannot merge without a documented row, and a removed event cannot leave one behind.\n\nEach source section links the vendor pages its claims rest on. Transitive notes describe documented product behaviour; a claim that rests on inference instead of a cited page is marked inferred, and UI paths the vendor does not document are called out in the section note.\n")
	for _, src := range reg.Sources() {
		ids := bySource[src.Kind()]
		if len(ids) == 0 {
			continue
		}
		sort.Strings(ids)
		sb.WriteString("\n## " + titles[src.Kind()] + " (`" + src.Kind() + "`)\n\n")
		if r := vendorRefs[src.Kind()]; r != "" {
			sb.WriteString("Vendor reference: " + r + "\n\n")
		}
		if n := sourceNotes[src.Kind()]; n != "" {
			sb.WriteString(n + "\n\n")
		}
		sb.WriteString("| Event | When it fires | UI action | Transitive events |\n|---|---|---|---|\n")
		for _, id := range ids {
			d := catalog[key(src.Kind(), id)]
			cell := func(s string) string {
				if s == "" {
					return "n/a"
				}
				return esc(s)
			}
			sb.WriteString("| `" + esc(id) + "` | " + cell(d.When) + " | " + cell(d.UI) + " | " + cell(d.Transitive) + " |\n")
		}
	}
	return sb.String()
}
