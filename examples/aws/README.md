# AWS scenario files

Each file here restates one built-in Go scenario from `sources/aws/` (or `sources/stories/`) as a scenario file.
Check one with `simple-events scenarios check examples/aws/<name>.scenario.yaml`. The scenario name inside a file
cannot contain `.`, so `change.x` becomes `change_x` there; the file name keeps the Go name. A comment at the top
of a file names any part of the story the language cannot express yet.

## Part A

- `ambiguous_iam_user.scenario.yaml`: an untagged IAM user's key changes a Lambda function; attribution none (attribution_case).
- `break_glass_used.scenario.yaml`: a person assumes the break-glass role, attaches then detaches AdministratorAccess on a prod role (attack, T1078.004, `break_glass_used`).
- `change.failed_and_interleaved.scenario.yaml`: bucket policy, ACL, a denied public policy, another policy, then a role policy attach (attribution_case).
- `change.person_connected_later.scenario.yaml`: Workspace, Okta and GitHub rows for one person, then their first AWS change 1 to 3 days later (attribution_case).
- `change.s3_bucket_recreated.scenario.yaml`: a bucket is created, configured, deleted and created again, then given a policy (attribution_case).
- `change.same_second_policy.scenario.yaml`: two people write one new bucket's policy in the same second (attribution_case).
- `change.self_asserted_session.scenario.yaml`: an IAM user key assumes a role with another employee's email as session name, then tags a bucket (attribution_case).
- `change_burst.scenario.yaml`: CI makes 40 security group changes in about a minute (benign_control).
- `ci_terraform_apply.scenario.yaml`: CI assumes its role through OIDC and applies three Terraform changes (attribution_case).
- `clickops_managed_resource.scenario.yaml`: a console sign-in, then SSH opened to 0.0.0.0/0 on a managed security group (misconfiguration).
- `cloudtrail_logging_disabled.scenario.yaml`: StopLogging or DeleteTrail on the account trail in prod or staging (attack, T1562.001, `logging_disabled`).
- `console_session_mfa.scenario.yaml`: an owner-tagged IAM user gets an MFA session token and makes two console changes (attribution_case).
- `cross_account_role.scenario.yaml`: a prod person assumes a staging role and writes to a prod bucket twice (attribution_case).

## Part B

| File | Go scenario | Class | Story |
|---|---|---|---|
| [federation_token.scenario.yaml](federation_token.scenario.yaml) | federation_token | attribution_case | Owner-tagged IAM user calls GetFederationToken; the federated session changes a Lambda function (attribution low). |
| [iam_privilege_escalation.scenario.yaml](iam_privilege_escalation.scenario.yaml) | iam_privilege_escalation | attack (T1136.003) | IAM user key creates a user, attaches AdministratorAccess, mints its key, and the new key lists roles. |
| [offboarded_user_active.scenario.yaml](offboarded_user_active.scenario.yaml) | offboarded_user_active | attack (T1078.004) | Key owned by a person who left lists buckets, then makes a managed bucket public-read. |
| [platform_remediation.scenario.yaml](platform_remediation.scenario.yaml) | platform_remediation | benign_control | Remediation role session blocks public access on a bucket; must never alert. Adds the AssumeRole that mints the session. |
| [revoked_key_used.scenario.yaml](revoked_key_used.scenario.yaml) | revoked_key_used | attack (T1078.004) | Stolen key mints a backup key, is disabled, is rejected 2 to 6 times (no record), then the backup key makes a bucket public. |
| [role_chaining.scenario.yaml](role_chaining.scenario.yaml) | role_chaining | attribution_case | Person assumes role A, then role B, then changes a Lambda function twice (attribution walks the chain, medium). |
| [root_account_used.scenario.yaml](root_account_used.scenario.yaml) | root_account_used | attack (T1078.004) | Root console sign-in. The Go root key mint is left out: CreateAccessKey needs an IAM user in language 1. |
| [s3_bucket_made_public.scenario.yaml](s3_bucket_made_public.scenario.yaml) | s3_bucket_made_public | attack (T1530) | Public access block removed, then a bucket policy with Principal "*". |
| [saml_federation.scenario.yaml](saml_federation.scenario.yaml) | saml_federation | attribution_case | AssumeRoleWithSAML by a person, then a Lambda change (attribution high). |
| [story_offboarded_still_active.scenario.yaml](story_offboarded_still_active.scenario.yaml) | story_offboarded_still_active | attack (T1078.004) | Okta deactivates a leaver and removes the AWS app; their IAM key still lists buckets and makes one public. |
| [story_okta_admin_then_aws_admin.scenario.yaml](story_okta_admin_then_aws_admin.scenario.yaml) | story_okta_admin_then_aws_admin | attack (T1136.003) | Okta Super Administrator grant, then the person's IAM key creates an admin user in AWS. |
| [unattributed_change.scenario.yaml](unattributed_change.scenario.yaml) | unattributed_change | attribution_case | Untagged service user changes an SSM parameter: nobody to attribute it to. |
| [username_session.scenario.yaml](username_session.scenario.yaml) | username_session | attribution_case | Support-role session named by a username changes a Lambda function twice (attribution none). Adds the AssumeRole. |
