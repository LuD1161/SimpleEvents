# SimpleEvents accuracy evaluation

Result: **PASS**. Raw numbers: `eval/results/accuracy.json`.

Commit `b70d25842882f525f65d0a12ac9731fb6153c253` (tree dirty: false), go1.27.4, seed 1, window end 2026-11-01T00:00:00Z.

Machine: Linux 6.1.0-44-amd64 x86_64; CPU: AMD Ryzen 7 8845HS w/ Radeon 780M Graphics (16 threads).

## Records against real-world references

| Source | Events checked | Violations | Reference |
|---|---:|---:|---|
| aws.cloudtrail | 4684 | 0 | corpus/aws_cloudtrail_shapes.json (real record shapes) and corpus/api_input_members.json (botocore models) |
| gcp.audit | 3165 | 0 | cloud.google.com/go/logging/apiv2/loggingpb LogEntry via protojson, DiscardUnknown=false |
| github.audit | 3061 | 0 | go-github AuditEntry, DisallowUnknownFields, plus the documented top-level fields go-github does not model (githubExtras) |
| google.workspace | 3062 | 0 | google.golang.org/api/admin/reports/v1 Activity, DisallowUnknownFields |
| okta.system_log | 3243 | 0 | okta-sdk-golang LogEvent, DisallowUnknownFields, plus three path-aware documented extras |

## Label integrity

| Run | Events | Labels | Baseline | Scenario events | Poison | Violations |
|---|---:|---:|---:|---:|---:|---:|
| all_sources_all_scenarios | 30034 | 30034 | 29704 | 330 | 0 | 0 |
| with_poison | 30347 | 30347 | 29700 | 330 | 317 | 0 |

## Score sanity

| Case | Checks | Mismatches |
|---|---:|---:|
| generated_empty | 7 | 0 |
| generated_perfect | 8 | 0 |
| hand_fixture_empty | 14 | 0 |
| hand_fixture_half | 29 | 0 |
| hand_fixture_perfect | 13 | 0 |

## Commands

```
go build -o $WORK/simple-events ./cmd/simple-events
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-baseline-aws.events.jsonl --labels $WORK/ref-baseline-aws.labels.jsonl --sources aws=1 --scenarios none -n 3000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-baseline-gcp.events.jsonl --labels $WORK/ref-baseline-gcp.labels.jsonl --sources gcp=1 --scenarios none -n 3000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-baseline-github.events.jsonl --labels $WORK/ref-baseline-github.labels.jsonl --sources github=1 --scenarios none -n 3000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-baseline-okta.events.jsonl --labels $WORK/ref-baseline-okta.labels.jsonl --sources okta=1 --scenarios none -n 3000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-baseline-workspace.events.jsonl --labels $WORK/ref-baseline-workspace.labels.jsonl --sources workspace=1 --scenarios none -n 3000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-ci_terraform_apply-aws.events.jsonl --labels $WORK/ref-ci_terraform_apply-aws.labels.jsonl --sources aws=1 --scenarios ci_terraform_apply --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-clickops_managed_resource-aws.events.jsonl --labels $WORK/ref-clickops_managed_resource-aws.labels.jsonl --sources aws=1 --scenarios clickops_managed_resource --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-s3_bucket_made_public-aws.events.jsonl --labels $WORK/ref-s3_bucket_made_public-aws.labels.jsonl --sources aws=1 --scenarios s3_bucket_made_public --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-cloudtrail_logging_disabled-aws.events.jsonl --labels $WORK/ref-cloudtrail_logging_disabled-aws.labels.jsonl --sources aws=1 --scenarios cloudtrail_logging_disabled --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-iam_privilege_escalation-aws.events.jsonl --labels $WORK/ref-iam_privilege_escalation-aws.labels.jsonl --sources aws=1 --scenarios iam_privilege_escalation --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-offboarded_user_active-aws.events.jsonl --labels $WORK/ref-offboarded_user_active-aws.labels.jsonl --sources aws=1 --scenarios offboarded_user_active --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-unattributed_change-aws.events.jsonl --labels $WORK/ref-unattributed_change-aws.labels.jsonl --sources aws=1 --scenarios unattributed_change --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-change_burst-aws.events.jsonl --labels $WORK/ref-change_burst-aws.labels.jsonl --sources aws=1 --scenarios change_burst --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-platform_remediation-aws.events.jsonl --labels $WORK/ref-platform_remediation-aws.labels.jsonl --sources aws=1 --scenarios platform_remediation --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-root_account_used-aws.events.jsonl --labels $WORK/ref-root_account_used-aws.labels.jsonl --sources aws=1 --scenarios root_account_used --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-role_chaining-aws.events.jsonl --labels $WORK/ref-role_chaining-aws.labels.jsonl --sources aws=1 --scenarios role_chaining --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-cross_account_role-aws.events.jsonl --labels $WORK/ref-cross_account_role-aws.labels.jsonl --sources aws=1 --scenarios cross_account_role --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-saml_federation-aws.events.jsonl --labels $WORK/ref-saml_federation-aws.labels.jsonl --sources aws=1 --scenarios saml_federation --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-federation_token-aws.events.jsonl --labels $WORK/ref-federation_token-aws.labels.jsonl --sources aws=1 --scenarios federation_token --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-console_session_mfa-aws.events.jsonl --labels $WORK/ref-console_session_mfa-aws.labels.jsonl --sources aws=1 --scenarios console_session_mfa --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-username_session-aws.events.jsonl --labels $WORK/ref-username_session-aws.labels.jsonl --sources aws=1 --scenarios username_session --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-break_glass_used-aws.events.jsonl --labels $WORK/ref-break_glass_used-aws.labels.jsonl --sources aws=1 --scenarios break_glass_used --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-ambiguous_iam_user-aws.events.jsonl --labels $WORK/ref-ambiguous_iam_user-aws.labels.jsonl --sources aws=1 --scenarios ambiguous_iam_user --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-gcp_ci_terraform_apply-gcp.events.jsonl --labels $WORK/ref-gcp_ci_terraform_apply-gcp.labels.jsonl --sources gcp=1 --scenarios gcp_ci_terraform_apply --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-gcs_bucket_made_public-gcp.events.jsonl --labels $WORK/ref-gcs_bucket_made_public-gcp.labels.jsonl --sources gcp=1 --scenarios gcs_bucket_made_public --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-gcp_service_account_key_created-gcp.events.jsonl --labels $WORK/ref-gcp_service_account_key_created-gcp.labels.jsonl --sources gcp=1 --scenarios gcp_service_account_key_created --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-gcp_firewall_open_to_world-gcp.events.jsonl --labels $WORK/ref-gcp_firewall_open_to_world-gcp.labels.jsonl --sources gcp=1 --scenarios gcp_firewall_open_to_world --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-gcp_logging_sink_deleted-gcp.events.jsonl --labels $WORK/ref-gcp_logging_sink_deleted-gcp.labels.jsonl --sources gcp=1 --scenarios gcp_logging_sink_deleted --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-gcp_platform_remediation-gcp.events.jsonl --labels $WORK/ref-gcp_platform_remediation-gcp.labels.jsonl --sources gcp=1 --scenarios gcp_platform_remediation --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-github_protected_branch_destroyed-github.events.jsonl --labels $WORK/ref-github_protected_branch_destroyed-github.labels.jsonl --sources github=1 --scenarios github_protected_branch_destroyed --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-github_oauth_app_created-github.events.jsonl --labels $WORK/ref-github_oauth_app_created-github.labels.jsonl --sources github=1 --scenarios github_oauth_app_created --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-github_offboarded_repo_destroyed-github.events.jsonl --labels $WORK/ref-github_offboarded_repo_destroyed-github.labels.jsonl --sources github=1 --scenarios github_offboarded_repo_destroyed --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-okta_user_deactivated-okta.events.jsonl --labels $WORK/ref-okta_user_deactivated-okta.labels.jsonl --sources okta=1 --scenarios okta_user_deactivated --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-okta_mfa_factor_reset-okta.events.jsonl --labels $WORK/ref-okta_mfa_factor_reset-okta.labels.jsonl --sources okta=1 --scenarios okta_mfa_factor_reset --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-okta_admin_role_granted-okta.events.jsonl --labels $WORK/ref-okta_admin_role_granted-okta.labels.jsonl --sources okta=1 --scenarios okta_admin_role_granted --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-okta_suspicious_session-okta.events.jsonl --labels $WORK/ref-okta_suspicious_session-okta.labels.jsonl --sources okta=1 --scenarios okta_suspicious_session --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-workspace_offboarded_login-workspace.events.jsonl --labels $WORK/ref-workspace_offboarded_login-workspace.labels.jsonl --sources workspace=1 --scenarios workspace_offboarded_login --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-workspace_suspicious_login-workspace.events.jsonl --labels $WORK/ref-workspace_suspicious_login-workspace.labels.jsonl --sources workspace=1 --scenarios workspace_suspicious_login --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-story_offboarded_still_active-okta.events.jsonl --labels $WORK/ref-story_offboarded_still_active-okta.labels.jsonl --sources okta=1,aws=1 --scenarios story_offboarded_still_active --per-scenario 20 -n 4000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/ref-story_okta_admin_then_aws_admin-okta.events.jsonl --labels $WORK/ref-story_okta_admin_then_aws_admin-okta.labels.jsonl --sources okta=1,aws=1 --scenarios story_okta_admin_then_aws_admin --per-scenario 20 -n 4000
$WORK/simple-events generate -q -n 200 --scenarios none --poison 0.05 --end 2026-11-01T00:00:00Z -o -
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/labels-all_sources_all_scenarios.events.jsonl --labels $WORK/labels-all_sources_all_scenarios.labels.jsonl --sources aws=1,gcp=1,github=1,okta=1,workspace=1 --scenarios all --per-scenario 3 -n 30000
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/labels-with_poison.events.jsonl --labels $WORK/labels-with_poison.labels.jsonl --sources aws=1,gcp=1,github=1,okta=1,workspace=1 --scenarios all --per-scenario 3 -n 30000 --poison 0.01
$WORK/simple-events score --truth $WORK/fx.truth.jsonl --predictions $WORK/fx.perfect.jsonl --json --match event
$WORK/simple-events score --truth $WORK/fx.truth.jsonl --predictions $WORK/fx.half.jsonl --json --match event
$WORK/simple-events score --truth $WORK/fx.truth.jsonl --predictions $WORK/fx.empty.jsonl --json --allow-empty-predictions --match event
$WORK/simple-events generate --scenarios all -q --end 2026-11-01T00:00:00Z --seed 1 -o $WORK/score-large.events.jsonl --labels $WORK/score-large.labels.jsonl --sources aws=1,gcp=1,github=1,okta=1,workspace=1 --scenarios all -n 30000
$WORK/simple-events score --truth $WORK/large.labels.jsonl --predictions $WORK/generated_perfect.pred.jsonl --json
$WORK/simple-events score --truth $WORK/large.labels.jsonl --predictions $WORK/generated_empty.pred.jsonl --json --allow-empty-predictions
```
