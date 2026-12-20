# Scenarios

The planted incidents: which ones exist, what each one does, and which event carries its detection label. Back to the [README](../README.md).

## Pick your incident

45 scenarios across all five sources. A few favourites:

| Scenario | Sources | What happens |
|---|---|---|
| `okta_suspicious_session` | Okta | Impossible travel: a sign-in from a new country through a proxy, minutes after a normal one. |
| `cloudtrail_logging_disabled` | AWS | Covering tracks: the org trail is stopped or deleted. |
| `gcp_logging_sink_deleted` | GCP | Covering tracks: the log export to the SIEM is deleted. |
| `story_offboarded_still_active` | Okta + AWS | A leaver is deactivated in Okta, but their old AWS key still makes a bucket public. |
| `clickops_managed_resource` | AWS | Someone opens SSH to the world from the console, on a security group Terraform owns. |
| `github_protected_branch_destroyed` | GitHub | Branch protection on `main` quietly disappears. |

Run `simple-events scenarios` for the full list, or see [Scenarios](#scenarios) below.

```bash
simple-events generate -n 100000 --sources okta,aws \
  --scenarios okta_suspicious_session,cloudtrail_logging_disabled > events.jsonl
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/overview-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="images/overview-light.svg">
    <img src="images/overview-light.svg" alt="How it works: five log sources feed simple-events generate, which mixes routine traffic, planted scenarios and messy delivery, and writes events.jsonl for your SIEM plus an optional truth.jsonl answer key." width="900">
  </picture>
</p>

- **Repeatable:** the same `--seed` with a pinned `--end` (or `--start` when streaming with `--rate`) gives the same bytes, so a failing test can be replayed exactly. Without a pinned time the window ends now, so timestamps move with the clock.
- **Safe to share:** every identity is synthetic (`example.com`, AWS accounts `111111111111` and `222222222222`, RFC 5737 IPs). By default a configuration may only hold dummy values like these: domains reserved for examples (`example.com`, `.example`, `.test`), IP addresses in the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and account ids of one repeated digit, so no real company, person or address ends up in the output by accident. `--allow-real-values` lifts that check. It never touches a real account.
- **Optional answer key:** `--labels truth.jsonl` records what each event really is, and `simple-events score` checks your alerts against it.

> **Status:** Go only. The AWS CloudTrail, GCP, GitHub, Okta and Workspace sources, the two cross-source stories (Okta+AWS), poison records and `replay` are in. Accuracy is checked against real-world references: real CloudTrail record shapes, the AWS API models and the vendors' own Go types, in normal CI (see [Accuracy](results.md#accuracy)); throughput and memory are measured by the reliability harness (see [Benchmarks](results.md#benchmarks)).

## Scenarios

`--scenarios none` (default: ordinary traffic only, nothing planted), `all`, or a comma-separated list; `--per-scenario 3` incidents of each are scattered through the window. `all` includes a source's scenarios only when that source is in `--sources`, and a cross-source story only when every source it spans is. A scenario named explicitly is always planted, even when its source is not in `--sources`. The default source mix is aws, gcp and okta, so a default run plants 40 of the 45 scenarios: the five GitHub and Workspace ones (`github_protected_branch_destroyed`, `github_oauth_app_created`, `github_offboarded_repo_destroyed`, `workspace_offboarded_login`, `workspace_suspicious_login`) need those opt-in sources, for example `--sources aws=0.5,gcp=0.25,okta=0.25,github=0.1,workspace=0.1`. Eight more scenarios, the change stories (names starting `change.`), are opt-in: `all` never plants them, so name them in `--scenarios`. They plant ground truth for change-timeline tools rather than detections ([Timeline truth](timeline-truth.md)). This table is generated from the code (`go generate ./...`).

An incident is several events, but only the step named in the table carries the detection label: in `iam_privilege_escalation` that is `AttachUserPolicy`, not `CreateUser` or `CreateAccessKey`. `score` grades by incident by default, so an alert on any step of the incident catches it. With `--match event` each labelled step is one positive, and an alert on another step is a false positive, except on the steps listed as "also accepted on": the step where the evidence that tells the attack from its lookalike sits (the unmanaged-device re-enrolment after an MFA reset), or the last step a sequence rule fires on (`CreateAccessKey` after `CreateUser` and `AttachUserPolicy`). Those steps carry the detection id in their label's `anchor_for`, and an alert on one counts as the hit (see [Scoring by incident or by event](scoring.md#scoring-by-incident-or-by-event)).

Which scenarios got extra anchors, and why:

| Scenario | Detection | Also accepted on | Why |
|---|---|---|---|
| `okta_mfa_factor_reset` | `okta_mfa_factor_reset` | `user.mfa.factor.activate`, `user.session.start` | The reset is the same record as a helpdesk reset; only the re-enrolment and sign-in that follow show the unfamiliar network and unmanaged device. |
| `okta_suspicious_session` | `okta_impossible_travel`, `okta_new_country_login` | `policy.evaluate_sign_on` | The sign-on policy evaluation reports the same new place and device as the far sign-in, seconds before it. |
| `offboarded_user_active`, `story_offboarded_still_active` | `offboarded_still_active` | `ListBuckets` | Any call by an offboarded person's key is the evidence; the first one is a read. |
| `iam_privilege_escalation`, `story_okta_admin_then_aws_admin` | `iam_privilege_escalation` | `CreateAccessKey` | A sequence rule (new user, admin policy, key) fires on the last step. |
| `break_glass_used` | `break_glass_used` | `AssumeRole`, `DetachRolePolicy` | The baseline never uses the break-glass role, so assuming it is already the evidence. |

The other scenarios keep their labelled step as the only anchor: the other steps hold no evidence a rule needs (`s3_bucket_made_public`: removing the public access block is the setup, the policy makes the bucket public), or the incident is one event.

The Class column says what each scenario is for, and labels carry it as `class`: `attack` (malicious activity), `misconfiguration` (a risky change an insider makes by hand), `notable_change` (a legitimate change a security team wants to see, such as deactivating an offboarded person), `attribution_case` (benign; tests tools that work out who made a change) and `benign_control` (benign; must not raise an alert). Only the first three expect detections. Count attack events with `jq 'select(.class == "attack")'`, not with `scenario != "baseline"` or `incident != null`: those also match attribution cases and controls.

<!-- BEGIN GENERATED: scenarios (go generate; do not edit) -->
| Scenario | Class | Source | What happens | Should trigger, on which event | Technique |
|---|---|---|---|---|---|
| `ci_terraform_apply` | attribution_case | `aws.cloudtrail` | GitHub Actions assumes the CI role via OIDC and applies Terraform changes to managed resources (planned in code, attribution high). | none | none |
| `clickops_managed_resource` | misconfiguration | `aws.cloudtrail` | An engineer signs in to the console and opens SSH to the world on a Terraform-managed security group. | `unplanned_change_managed_resource` on `AuthorizeSecurityGroupIngress`; `security_group_open_world` on `AuthorizeSecurityGroupIngress` | none |
| `s3_bucket_made_public` | attack | `aws.cloudtrail` | Public access block removed, then a bucket policy with Principal "*". | `s3_bucket_public` on `PutBucketPolicy` | Stratus `aws.exposure.public-bucket`, ATT&CK T1530 |
| `cloudtrail_logging_disabled` | attack | `aws.cloudtrail` | StopLogging or DeleteTrail on the org trail. | `logging_disabled` on `DeleteTrail` or `StopLogging` | Stratus `aws.defense-evasion.cloudtrail-stop`, ATT&CK T1562.001 |
| `iam_privilege_escalation` | attack | `aws.cloudtrail` | A long-lived IAM user key creates a user, attaches AdministratorAccess and mints a key, which is then used (attribution low, via owner tag). | `iam_privilege_escalation` on `AttachUserPolicy` (also accepted on `CreateAccessKey`) | Stratus `aws.persistence.iam-create-admin-user`, ATT&CK T1136.003 |
| `offboarded_user_active` | attack | `aws.cloudtrail` | An access key owned by an offboarded person is still used. | `offboarded_still_active` on `PutBucketAcl` (also accepted on `ListBuckets`) | ATT&CK T1078.004 |
| `unattributed_change` | attribution_case | `aws.cloudtrail` | An untagged service user changes an SSM parameter: nobody to attribute it to. | none | none |
| `change_burst` | benign_control | `aws.cloudtrail` | 40 changes to one security group within about a minute (tests per-entity debounce). | none | none |
| `platform_remediation` | benign_control | `aws.cloudtrail` | The remediation tool's own role blocks public access; must be tagged actor_is_platform and never alerted on. | none | none |
| `root_account_used` | attack | `aws.cloudtrail` | Root console sign-in followed by root access key creation. | `root_activity` on `ConsoleLogin` and `CreateAccessKey` | ATT&CK T1078.004 |
| `role_chaining` | attribution_case | `aws.cloudtrail` | SSO person assumes role A, then role B, then writes. Only role B is in sessionIssuer; attribution walks the chain: person, medium. | none | none |
| `cross_account_role` | attribution_case | `aws.cloudtrail` | A staging-account role, assumed by a prod person, writes to a prod bucket (userIdentity.accountId differs from recipientAccountId). | none | none |
| `saml_federation` | attribution_case | `aws.cloudtrail` | AssumeRoleWithSAML (SAMLUser, email as session name), then a write: person, high. | none | none |
| `federation_token` | attribution_case | `aws.cloudtrail` | GetFederationToken by an owner-tagged IAM user, then a write as FederatedUser: person via the issuer's owner tag, low. | none | none |
| `console_session_mfa` | attribution_case | `aws.cloudtrail` | Console GetSessionToken with MFA, then ClickOps writes as the IAM user: person low (MFA is not identity). | none | none |
| `username_session` | attribution_case | `aws.cloudtrail` | AssumedRole session named by a username, no mapping: attribution none. | none | none |
| `break_glass_used` | attack | `aws.cloudtrail` | A person assumes the break-glass role (kept outside Terraform for emergencies) and attaches AdministratorAccess to a production role, then detaches it. The baseline never uses the role. | `break_glass_used` on `AttachRolePolicy` (also accepted on `AssumeRole`, `DetachRolePolicy`) | ATT&CK T1078.004 |
| `ambiguous_iam_user` | attribution_case | `aws.cloudtrail` | Two untagged IAM users carry display-name tags that fit the same person (Wei Chen, Chen Wei): attribution none, never guessed. | none | none |
| `revoked_key_used` | attack | `aws.cloudtrail` | A stolen IAM user key mints a backup key, is disabled, is tried again and rejected (no record: NoEvent auth_rejected), and the backup key takes over from the same address and makes a bucket public. | `revoked_key_used` on `PutBucketAcl` (also accepted on `GetCallerIdentity`) | ATT&CK T1078.004 |
| `change.s3_bucket_recreated` | attribution_case | `aws.cloudtrail` | Change timeline: a bucket is created, gets a policy and a lifecycle rule, is deleted, then created again under the same name and given a policy. Two incarnations of one entity. | none | none |
| `change.same_second_policy` | attribution_case | `aws.cloudtrail` | Change timeline: two people write the policy of one new bucket in the same CloudTrail second. The log cannot order them: both rows are flagged order_ambiguous and either order is accepted. | none | none |
| `change.failed_and_interleaved` | attribution_case | `aws.cloudtrail` | Change timeline: a bucket gets a policy, an ACL, a public policy that fails with AccessDenied (no change), and another policy; a role gets one managed policy attached (op add). The second policy's before is the first policy, never the ACL or the failed call. | none | none |
| `change.iam_role_path_recreated` | attribution_case | `aws.cloudtrail` | Change timeline: a role is created under path /service/, gets a managed policy that is then detached, is deleted, then created again under the same name with path /app/ and given a policy. One entity (role names are unique per account, whatever the path), two incarnations, each subject carrying its own path. | none | none |
| `change.self_asserted_session` | attribution_case | `aws.cloudtrail` | Change timeline: an IAM user key assumes a role with --role-session-name set to another employee's email, then changes a bucket. The actor must not be linked to that employee. | none | none |
| `ci_gitlab_oidc_deploy` | attribution_case | `aws.cloudtrail` | A GitLab CI pipeline assumes a prod role through GitLab's OIDC provider (AssumeRoleWithWebIdentity) and changes resources outside Terraform: repo <project_path>@refs/heads/<ref>, high, from the token subject GitLab signed. | none | none |
| `gcp_ci_terraform_apply` | attribution_case | `gcp.audit` | Terraform in GitHub Actions changes managed resources through Workload Identity Federation (planned in code, attribution high). | none | none |
| `gcs_bucket_made_public` | attack | `gcp.audit` | A bucket is granted to allUsers from the console. When the bucket is Terraform-managed, the change is also unplanned. | `gcs_bucket_public` on `storage.setIamPermissions`; `unplanned_change_managed_resource` on `storage.setIamPermissions` (in some incidents, depending on the resource picked) | ATT&CK T1530 |
| `gcp_service_account_key_created` | attack | `gcp.audit` | A user mints a long-lived service account key. | `gcp_sa_key_created` on `google.iam.admin.v1.CreateServiceAccountKey` | Stratus `gcp.persistence.create-service-account-key`, ATT&CK T1098 |
| `gcp_firewall_open_to_world` | misconfiguration | `gcp.audit` | A console-created firewall rule opens SSH/RDP to 0.0.0.0/0. | `gcp_firewall_open_world` on `v1.compute.firewalls.insert` | ATT&CK T1578 |
| `gcp_logging_sink_deleted` | attack | `gcp.audit` | The SIEM export sink is deleted. | `gcp_logging_sink_deleted` on `google.logging.v2.ConfigServiceV2.DeleteSink` | Stratus `gcp.defense-evasion.delete-logging-sink`, ATT&CK T1562.001 |
| `gcp_platform_remediation` | benign_control | `gcp.audit` | The remediation tool's own service account removes a public binding; must be tagged actor_is_platform. | none | none |
| `gcp_project_iam_changed` | attribution_case | `gcp.audit` | A person changes project-level settings with gcloud: grants a team group a role on the project and turns on Data Access audit logs for Cloud Storage (two SetIamPolicy entries; attribution high). | none | none |
| `gcp_impersonated_terraform` | attribution_case | `gcp.audit` | A person runs Terraform from their laptop impersonating the deploy service account: GenerateAccessToken, then a VM created and deleted as the account, with the person in serviceAccountDelegationInfo (the change is the person's, not CI's). | none | none |
| `gcp_service_account_lifecycle` | attribution_case | `gcp.audit` | A provisioning workload, as its own service account, creates a service account, lets a person act as it, then disables and deletes it (attribution: the workload's service account). | none | none |
| `gcp_console_bucket_and_firewall` | attribution_case | `gcp.audit` | A person in the Cloud Console creates a scratch bucket, deletes it again, and deletes a leftover debug firewall rule (ClickOps on unmanaged resources). | none | none |
| `gcp_secrets_bulk_access` | attack | `gcp.audit` | A person, from an unfamiliar network, lists the prod secrets with gcloud and reads many of them within minutes (Data Access entries). | `gcp_secret_bulk_access` on `google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion` | Stratus `gcp.credential-access.secretmanager-retrieve-secrets`, ATT&CK T1555.006 |
| `gcp_vpc_flow_logs_disabled` | attack | `gcp.audit` | A person turns VPC flow logs off on a prod subnetwork from the console (subnetworks.patch with logConfig.enable false), outside change control. When the subnetwork is Terraform-managed, the change is also unplanned. | `gcp_vpc_flow_logs_disabled` on `v1.compute.subnetworks.patch`; `unplanned_change_managed_resource` on `v1.compute.subnetworks.patch` | ATT&CK T1562.008 |
| `gcp_gke_control_plane_open_to_world` | misconfiguration | `gcp.audit` | A person adds 0.0.0.0/0 to a GKE cluster's control-plane authorized networks from the console, opening the Kubernetes API endpoint to the internet. On a Terraform-managed cluster the change is also unplanned. | `gcp_gke_control_plane_public` on `google.container.v1.ClusterManager.UpdateCluster`; `unplanned_change_managed_resource` on `google.container.v1.ClusterManager.UpdateCluster` | none |
| `gcp_gke_legacy_abac_enabled` | misconfiguration | `gcp.audit` | A person turns legacy ABAC on for a GKE cluster with gcloud, which grants broad permissions outside Kubernetes RBAC. On a Terraform-managed cluster the change is also unplanned. | `gcp_gke_legacy_abac_enabled` on `google.container.v1.ClusterManager.SetLegacyAbac`; `unplanned_change_managed_resource` on `google.container.v1.ClusterManager.SetLegacyAbac` | none |
| `gcp_vpc_sc_perimeter_probe` | attack | `gcp.audit` | A stolen service account key is used from an unfamiliar network against the prod project's VPC Service Controls perimeter; every call is denied (Policy Denied entries). | `gcp_vpc_sc_perimeter_probe` on `google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion` and `storage.objects.get` and `storage.objects.list` | ATT&CK T1078.004 |
| `gcp_cloud_run_public_invoker` | misconfiguration | `gcp.audit` | A person makes a prod Cloud Run service publicly invokable from the console (Services.SetIamPolicy adding allUsers to roles/run.invoker). When the service is Terraform-managed, the change is also unplanned. | `gcp_cloud_run_public` on `google.cloud.run.v2.Services.SetIamPolicy`; `unplanned_change_managed_resource` on `google.cloud.run.v2.Services.SetIamPolicy` | none |
| `github_protected_branch_destroyed` | attack | `github.audit` | Branch protection on `main` of a core repo is removed by an engineer. | `github_protected_branch_destroyed` on `protected_branch.destroy` | ATT&CK T1562.001 |
| `github_oauth_app_created` | attack | `github.audit` | An organization owner's session from an unfamiliar network registers an OAuth application in the organization, the setup step of consent phishing (only owners can register an organization's OAuth apps). The record names the app only: scopes are asked for later, when a user authorizes it. | `github_oauth_app_created` on `oauth_application.create` | ATT&CK T1098 |
| `github_offboarded_repo_destroyed` | attack | `github.audit` | An offboarded person's account deletes a repository. | `offboarded_still_active` on `repo.destroy` | ATT&CK T1078.004 |
| `okta_user_deactivated` | notable_change | `okta.system_log` | An admin deactivates an offboarded person and removes the AWS app assignment. | `okta_user_deactivated` on `user.lifecycle.deactivate` | none |
| `okta_mfa_factor_reset` | attack | `okta.system_log` | An admin resets all MFA factors; the user then enrolls a new one from an unfamiliar network on an unmanaged device. The reset carries the detection; the enrolment and sign-in that follow, where that evidence is, are anchors (anchor_for). | `okta_mfa_factor_reset` on `user.mfa.factor.reset_all` (also accepted on `user.mfa.factor.activate`, `user.session.start`) | ATT&CK T1556.006 |
| `okta_admin_role_granted` | attack | `okta.system_log` | An admin grants Super Administrator to a non-admin. | `okta_admin_role_granted` on `user.account.privilege.grant` | ATT&CK T1098.003 |
| `okta_suspicious_session` | attack | `okta.system_log` | A sign-in from a new country through a proxy minutes after a normal one (impossible travel). | `okta_impossible_travel` on `user.session.start` (also accepted on `policy.evaluate_sign_on`); `okta_new_country_login` on `user.session.start` (also accepted on `policy.evaluate_sign_on`) | ATT&CK T1078.004 |
| `change.okta_group_rule` | attribution_case | `okta.system_log` | Change timeline: one Okta group rule run adds many people to a group, one group.user_membership.add per person naming the rule. Every person gets their own row; none may be lost to deduplication by rule or transaction. | none | none |
| `workspace_offboarded_login` | attack | `google.workspace` | An offboarded person signs in to Workspace; same detection name as the AWS offboarded scenario, so cross-source joins are testable. | `offboarded_still_active` on `login/login_success` | ATT&CK T1078.004 |
| `workspace_suspicious_login` | attack | `google.workspace` | A failed sign-in followed by a success from a new IP. | `workspace_suspicious_login` on `login/login_success` | ATT&CK T1078.004 |
| `change.recycled_unseen_offboarding` | attribution_case | `google.workspace` | Change timeline: a person is suspended and unsuspended (still one person); later the same address is created again with no deletion in the log (it fell outside retention). The create starts a new person, flagged recycled_identity. | none | none |
| `change.person_connected_later` | attribution_case | `google.workspace` + `okta.system_log` + `github.audit` + `aws.cloudtrail` | Change timeline: one person is created in Workspace and Okta, added to an Okta group and a GitHub team; days later their first AWS row appears, through an IAM Identity Center session. One person across four sources. | none | none |
| `change.recycled_email` | attribution_case | `okta.system_log` + `google.workspace` | Change timeline: a leaver is suspended and deleted in Workspace and deactivated and deleted in Okta; days later a new hire gets the same address (a new Okta id). Two people, never merged. | none | none |
| `story_aws_admin_then_gcp_sa_key` | attack | `aws.cloudtrail` + `gcp.audit` | A person's long-lived IAM user key creates an admin user in AWS; minutes later the same person mints a long-lived key for a production GCP service account: persistence planted in both clouds. | `iam_privilege_escalation` on `AttachUserPolicy` (also accepted on `CreateAccessKey`); `gcp_sa_key_created` on `google.iam.admin.v1.CreateServiceAccountKey` | Stratus `aws.persistence.iam-create-admin-user`, ATT&CK T1098 |
| `story_offboarded_still_active` | attack | `okta.system_log` + `aws.cloudtrail` | Okta deactivates an offboarded person and removes the AWS app assignment, but the person's long-lived IAM user key keeps reading S3 and then makes a bucket public. | `okta_user_deactivated` on `user.lifecycle.deactivate`; `offboarded_still_active` on `PutBucketAcl` (also accepted on `ListBuckets`) | ATT&CK T1078.004 |
| `story_okta_admin_then_aws_admin` | attack | `okta.system_log` + `aws.cloudtrail` | A person is granted Super Administrator in Okta, then uses a long-lived IAM user key to create an admin user in AWS: the identity-provider privilege became cloud persistence. | `okta_admin_role_granted` on `user.account.privilege.grant`; `iam_privilege_escalation` on `AttachUserPolicy` (also accepted on `CreateAccessKey`) | Stratus `aws.persistence.iam-create-admin-user`, ATT&CK T1136.003 |
<!-- END GENERATED: scenarios -->
