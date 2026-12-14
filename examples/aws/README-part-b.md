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
