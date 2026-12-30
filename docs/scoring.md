# Ground truth and scoring

The answer key `generate` writes, the benign lookalikes, poison records, changes that leave no event, and how `score` grades a detector against it all. Back to the [README](../README.md).

## Ground truth

`--labels truth.jsonl` writes one line per emitted event, plus label-only NoEvent lines with a null `event_id` (the `auth_rejected` calls of every run, and more when `--no-events` is set, see below). Join labels to events on `event_id`, not on line number: the NoEvent lines sit between the others, so from the first one on the line numbers of the two files no longer match, and `--layout bucket` and `http(s)://` outputs split the events over files or requests. The schema is [docs/label.schema.json](label.schema.json), generated from the `Label` type. Example:

```json
{"event_id":"3804e65d-8f9d-4e58-acfe-b1d7dcf847c2","source":"aws.cloudtrail","scenario":"console_session_mfa","class":"attribution_case","incident":"console_session_mfa-1","story":null,"write":true,"attribution":{"kind":"person","value":"priya.sharma@example.com","confidence":"low"},"technique":null,"planned_in_code":false,"clickops":true,"actor_is_platform":false,"detections":[]}
```

**Which label fields matter to you.** A detection engineer needs five fields. The rest are for tools that work out who made each change (change attribution):

| Field | For | What it means |
|---|---|---|
| `event_id` | detection | The event's own id, the join key for `score` (see [Writing a predictions file](#writing-a-predictions-file)). |
| `scenario` | detection | Which scenario produced the event: `baseline` for ordinary traffic. |
| `class` | detection | What the scenario is for: `attack`, `misconfiguration`, `notable_change`, `attribution_case` or `benign_control`; absent for ordinary traffic (see [Scenarios](scenarios.md#scenarios)). |
| `incident` | detection | Which planted incident the event belongs to, such as `s3_bucket_made_public-1`; `null` for ordinary traffic. The counter restarts at 1 in every run, so do not concatenate two labels files and score them as one. |
| `detections` | detection | The detection ids a good rule should raise on this event; empty when it should stay quiet. |
| `anchor_for` | detection | Detection ids for which an alert on this event is as good as one on the labelled step of the same incident (see [Scenarios](scenarios.md#scenarios)); absent on most events. |
| `lookalike` | detection | The event belongs to a planted benign lookalike of an attack, such as `helpdesk_mfa_reset` (see [Lookalikes](#lookalikes)); it carries no detections, so an alert on it is a false positive. |
| `duplicate` | detection | The event is a re-delivery of one already sent; leave it out of your predictions. |
| `attribution` | change attribution | Who really made the change (a person, a CI repository, a cloud service), and how sure a tool can be. |
| `clickops` | change attribution | The change was made by hand in a web console, not through code, whether or not the resource is managed in code (Terraform state). |
| `planned_in_code` | change attribution | The change was made by Terraform from code in a repository, so it was planned. |
| `actor_is_platform` | change attribution | The change was made by the remediation tool under test (your own security automation, for example an auto-remediation role); nothing should alert on it. |

Labels also carry `delivered_late` / `duplicate` where they apply, `story` (the story's name, equal to `scenario`) and `person` on cross-source story events, `technique` (`stratus`, `attack`) on scenarios that map to public techniques, and `poison` / `derived_from` on injected bad records. This is what you score against:

- **Attribution:** accuracy by confidence, the predicted confidence band, percentage unexplained, ClickOps precision and recall.
- **Detections:** precision and recall per rule, and zero alerts on `actor_is_platform` events.
- **Delivery integrity:** exactly-once results despite duplicates, and correct per-entity order despite late events.

Next to the labels file, `generate` writes a run manifest, `<labels>.manifest.json` (`truth.jsonl.manifest.json`): the label schema version, the generator version and commit, the seed, the window, the config sha256 and every argument. `score` reads it when it is there, copies it into `--json` as `truth_manifest`, and warns when the label schema version differs from the one it reads. Labels on stdout (`--labels -`) get no manifest.

`simple-events world -o world/` writes `world.json` (people, offboarded status, accounts, resources) and `terraform/<account>.tfstate` (format v4): the inputs that "planned in code" and "offboarded" checks need.

### Lookalikes

A detection's precision means something only if the benign traffic contains events that look like the attack. The baseline holds these lookalikes at small rates set in the configuration. None carries a detection (`detections` is empty), so a rule that fires on them scores a false positive. The planted sequences (every row below except the VPN, carrier, travel and flagged re-authentication rows) also carry `lookalike` in their labels with the name of the sequence, so `score` reports how many false positives fell on them (`FPs on lookalikes`) and `--explain` marks each one; the per-sign-in lookalikes (VPN, carrier and travel days) are ordinary traffic and carry no marker. Each one differs from the planted attack in a field a good rule can use:

| Lookalike | Default rate | Resembles | The field that tells it apart |
|---|---|---|---|
| Okta sign-in through the corporate VPN (`isProxy` true) | 5% of person-days (`identities.vpn_days`) | `okta_suspicious_session` | `securityContext.asOrg` `example-corp-vpn` (the company's own network, `networks.vpn`, AS 64510), the person's home city, the usual device |
| Okta sign-in from the mobile carrier, flagged as a proxy | 2% of person-days (`identities.proxy_isp_days`) | `okta_suspicious_session` | the person's home city and usual device; `asOrg` `example-mobile` (`networks.carrier`, AS 64509) is the same one some attacks use |
| Business trip: sign-ins from another city or country | 2 trips a week (`identities.travel.trips_per_week`) | `okta_suspicious_session` (`okta_new_country_login`) | distance over time: travel takes `min_gap_hours` (2) plus the distance at `max_speed_kmh` (800), the attack covers thousands of km in under an hour; the device is the person's managed laptop (`New Device=NEGATIVE`); the address is a hotel network (`networks.hotels`, `example-hotel-net`) |
| Helpdesk MFA reset, then re-enrolment | 3 a week (`okta.lookalikes.helpdesk_mfa_reset`) | `okta_mfa_factor_reset` | the `user.mfa.factor.activate` that follows comes from the person's usual address on their managed device; the attack's comes from an unfamiliar network on an unmanaged one |
| Mistyped password: failures, then success | 4 a week in Okta, 3 in Workspace (`<source>.lookalikes.mistyped_password`) | `workspace_suspicious_login` | the success comes from the same usual address as the failures; the attack's comes from a new one |
| Workspace re-authentication flagged `is_suspicious` | 2% of routine reauth sign-ins (`workspace.baseline.flagged_reauth`) | `workspace_suspicious_login` | no failure before it, the person's usual address, `login_type` `reauth` |
| Service IAM user with tags and a key | 3 a week (`aws.lookalikes.service_iam_user`) | `iam_privilege_escalation` | `userIdentity` is a person's IAM Identity Center session (the attack uses a long-lived access key), `policyArn` is a read-only policy, not `AdministratorAccess`, and the user carries `owner`, `purpose` and `ticket` tags |
| Platform app updates branch protection | 2 a week (`github.events.branch_protection_update`) | `github_protected_branch_destroyed` | the action is `protected_branch.update`, not `destroy`, and `actor_is_platform` is true |
| CI fixture creates, starts, stops and deletes a short-lived trail in staging (`StopLogging`, `DeleteTrail`) | 1 a working day (`aws.lookalikes.test_trail`) | `cloudtrail_logging_disabled` | `requestParameters.name` is the fixture's own `alerting-test-<hex>` trail, not a configured trail (`world.json`; the attack stops or deletes `org-trail`); the caller is the CI role |
| Terraform rewrites a managed bucket's policy (`PutBucketPolicy`) | 3 a week (`aws.lookalikes.bucket_policy_update`) | `s3_bucket_made_public` | no statement has `Effect` `Allow` with `Principal` `"*"`: the policy allows one of the account's roles and denies requests without TLS to `"*"` (a naive check for `"*"` alone matches the Deny) |
| Terraform grants the S3 log delivery group write access (`PutBucketAcl`) | 3 a week (`aws.lookalikes.log_delivery_acl`) | `offboarded_user_active` | `userIdentity` is the CI role, not the IAM user key of an offboarded person (`world.json`); the grantee is the `LogDelivery` group, not `AllUsers` |
| The root user's break-glass check: an MFA sign-in, then `DescribeTrails` and `GetTrailStatus` | 1.5 a week (`aws.lookalikes.root_account_check`) | `root_account_used` | `sourceIPAddress` is the corporate VPN egress (`networks.vpn`), not a people (home) address; the session only reads and creates no root access key |
| The API coverage run: a CI job makes every call of one AWS service against the account that is not production, the refused ones included (each run replays the captured run of one service, drawn among the services listed in the README's AWS API coverage table, for example RDS: `CreateDBInstance`, `CopyDBParameterGroup`, `DeleteDBSnapshot`, ...) | 1 a week (`aws.events.api_run.per_week`) | the scenarios whose calls a service's run makes: the CloudTrail run stops and deletes a trail (`cloudtrail_logging_disabled`), the IAM run attaches user policies and creates access keys (`iam_privilege_escalation`), the S3 run removes a public access block and writes bucket policies (`s3_bucket_made_public`) | the resources are the run's own: `<service>-smoke-<what>-<4 letters and digits>`, tagged `api-run` where the call takes tags; the caller is the CI role's OIDC session, and the refused calls follow an `AssumeRole` into `<service>-smoke-denied` |
| Terraform creates a firewall rule open to private ranges (`v1.compute.firewalls.insert`) | 3 a week (`gcp.lookalikes.internal_firewall`) | `gcp_firewall_open_to_world` | `request.sourceRanges` holds private ranges, never `0.0.0.0/0` |
| An engineer creates a temporary log sink and deletes it (`DeleteSink`) | 3 a week (`gcp.lookalikes.debug_sink`) | `gcp_logging_sink_deleted` | `resourceName` is a `debug-<hex>` sink, not a configured sink (`world.json`; the attack deletes `siem-export`) |
| A scheduled job rotates a service account key (`CreateServiceAccountKey`, then `DeleteServiceAccountKey`) | 3 a week (`gcp.lookalikes.sa_key_rotation`) | `gcp_service_account_key_created` | `authenticationInfo.principalEmail` is the job's service account (`key-rotator@...iam.gserviceaccount.com`), not a person |
| A workload reads several of its secrets as it starts (`AccessSecretVersion`) | 3 a week (`gcp.secret_manager.startup_reads`) | `gcp_secrets_bulk_access` | `authenticationInfo.principalEmail` is a workload's service account (`gcp.secret_manager.accessors`) calling from Google's network (`callerIp` `private`), not a person calling from an address in `networks.unfamiliar` |
| A person shares a dataset with a partner group from the console (`UpdateDataset`), and later removes the entry | 3 a week (`gcp.bigquery.partner_share`) | `gcp_bigquery_dataset_public` | the access entry names the partner's group (`gcp.bigquery.partner_share.group`), never `allAuthenticatedUsers` or `allUsers` |
| The scheduled-query service account exports a large prod table (an extract job) | 2 a week (`gcp.bigquery.scheduled_export`) | `gcp_bigquery_extract_external` | the caller is the scheduler's service account, not a person, and the destination is the company's own export bucket (`export_bucket`), not a bucket outside the company |
| Terraform in CI schedules the destruction of an old key version (`DestroyCryptoKeyVersion`); now and then a person restores it | 3 a week (`gcp.kms.retire`) | `gcp_kms_key_destruction_scheduled` | the caller is Terraform's service account and the version is not the key's primary; the attack is a person destroying the primary version from the console |
| Terraform in CI creates a pull request's preview Cloud Run service, makes it public (`allUsers` on `roles/run.invoker`) and deletes it later | 4 a week (`gcp.serverless.preview`) | `gcp_cloud_run_public_invoker` | the caller is Terraform's service account, on a service the same pipeline created moments before (`CreateService`); the attack is a person opening an existing prod service |
| Terraform grants a team's group read access to a bucket (`storage.setIamPermissions`) | 3 a week (`gcp.lookalikes.bucket_group_grant`) | `gcs_bucket_made_public` | the added member in `serviceData.policyDelta.bindingDeltas` is `group:<team>-team@...`, not `allUsers`; the caller is CI, so the change is also planned (`planned_in_code`), not `unplanned_change_managed_resource` |
| Terraform sets a GKE cluster's control-plane authorized networks (`google.container.v1.ClusterManager.UpdateCluster`) | 3 a week (`gcp.gke.lookalikes.authorized_networks`) | `gcp_gke_control_plane_open_to_world` | `request.update.desiredControlPlaneEndpointsConfig.ipEndpointsConfig.authorizedNetworksConfig.cidrBlocks` holds the company's VPN and CI ranges, never `0.0.0.0/0`; the caller is CI, so the change is planned |
| Terraform adds or removes an office range in a managed Cloud SQL instance's authorized networks (`cloudsql.instances.update`) | 3 a week (`gcp.cloud_sql.office_network`) | `gcp_cloudsql_open_to_world` | `request.body.settings.ipConfiguration.authorizedNetworks[].value` holds documentation-range office prefixes (`gcp.cloud_sql.office_networks`), never `0.0.0.0/0`; the caller is CI, so the change is planned. Deploys and hand changes also write `cloudsql.instances.update` (tier and backup window) |
| Terraform turns legacy ABAC off on a GKE cluster (`google.container.v1.ClusterManager.SetLegacyAbac`) | about 4 a week (`gcp.gke.lookalikes.legacy_abac_off`; an apply finding legacy ABAC already off sets the authorized networks instead, as the lookalike above) | `gcp_gke_legacy_abac_enabled` | `request.enabled` is `false`; the attack sets it `true`, as a person with gcloud |
| CI trips the prod VPC Service Controls perimeter (a Policy Denied entry on `storage.objects.list`, `storage.objects.get` or `AccessSecretVersion`) | 3 a week (`gcp.audit_streams.policy.ci_denials`) | `gcp_vpc_sc_perimeter_probe` | the caller is the CI workload identity from the CI network, a few denials; the probe is a stolen prod service-account key from `networks.unfamiliar`, 8 to 15 denials |
| An owner registers an internal tool's OAuth app (`oauth_application.create`) | 3 a week (`github.lookalikes.internal_oauth_app`) | `github_oauth_app_created` | `actor_ip` is the owner's usual address, not one in `networks.unfamiliar` (only owners can register an organization's OAuth apps, so both are owners); the record names the app only (`oauth_application`, `oauth_application_id`), with no scopes in either |
| An owner removes protection from a retired release branch (`protected_branch.destroy`) | 3 a week (`github.lookalikes.release_branch_unprotect`) | `github_protected_branch_destroyed` | `name` is `release/<version>`, not `main` |
| An owner deletes an archived repository (`repo.destroy`) | 3 a week (`github.lookalikes.archived_repo_delete`) | `github_offboarded_repo_destroyed` | `actor` is an active owner, not an offboarded person (`world.json`) |
| An admin grants Read-only Administrator, then revokes it hours later (`user.account.privilege.grant`) | 3 a week (`okta.lookalikes.temporary_admin_grant`) | `okta_admin_role_granted` | the role target's `id` is `READ_ONLY_ADMIN`, not `SUPER_ADMIN`; a `user.account.privilege.revoke` follows |
| The end-to-end test suite deactivates a test account (`user.lifecycle.deactivate`) | 3 a week (`okta.lookalikes.test_account_cleanup`) | `okta_user_deactivated` | the target's `alternateId` is a `qa-e2e-<hex>@e2e.example.com` test account, not a configured person (`world.json`); the actor is an API service app (`PublicClientApp`) |

Rates: the VPN, carrier and travel rates follow the people's routine; the planted sequences' rates are our choice, not measured from a real tenant. Most are 3 a week, about as many as a default run plants incidents of the attack they resemble (`--per-scenario 3`), so a rule that matches the event name alone pays for them (precision about 0.5) instead of scoring 1.0 by construction. Every event name that carries a detection occurs at least three times in the baseline of a default week (`TestEveryDetectionNameOccursInBaseline` in `sources/all`), and for each lookalike a rule on the name alone scores false positives while a rule on the field above keeps precision 1.0 (`TestNaiveRuleCannotOutscoreCorrectRule`). A real tenant of this size sees most of these less often; lower the rates to match yours.

Attacks overlap with benign traffic on purpose (`attackers`): 70% of the planted attackers' sign-ins come through a hosting provider (`example-hosting`, AS 64511, a proxy), 20% through the carrier employees use and 10% from the broadband ranges employees use. A rule that fires on every Okta sign-in with `isProxy` true scored precision 1.0 before the lookalikes existed; on the default baseline it raises false positives on VPN and carrier days and misses the broadband attacks, and a rule on `securityContext.asOrg` alone misses the carrier and broadband ones (`TestLazyProxyRuleHasFalsePositives`). Telling them apart takes the other fields in the table: place, device, timing. The `break-glass` role is never used in the baseline: any use of it is the labelled `break_glass_used` scenario.

### Chaos: poison records

`--poison RATE` adds, with probability RATE after each good event, one deliberately broken line derived from it. `--count` still counts good events only, and nothing is poisoned unless `--poison` is above zero. A consumer must never crash on these: it should quarantine them (dead-letter queue) with a reason. Labels carry `"scenario":"poison"`, `"poison":"<class>"` and `derived_from` (the good event's id), one label per line; `event_id` is `null` when the consumer has no usable id. `simple-events replay FILE` re-emits a poisoned file byte for byte.

Over HTTP, `raw` sends poison lines as they are. The `splunk-hec` and `elastic-bulk` envelopes cannot carry invalid JSON without making the whole request invalid, so a record that is not valid JSON (with `replay`, any line; for `elastic-bulk`, any line that is not a JSON object) goes as a JSON string: `"event": "<the line>"` for HEC, which indexes it as raw text, and the document `{"message": "<the line>"}` for the bulk API (`message` is the Elastic Common Schema field for the original log text). The line's bytes are kept in the string; invalid UTF-8 becomes U+FFFD.

| Class | What it does |
|---|---|
| `truncated_json` | a proper prefix of the record: invalid JSON |
| `missing_event_id` | the id field (`eventID`, `insertId`, `uuid`) is removed |
| `wrong_source_record` | a record from another source; single-source runs only |
| `event_time_is_int` | the event time is an integer instead of a string |
| `user_identity_is_string`, `proto_payload_is_string`, `actor_is_string` | the AWS, GCP or Okta identity object is a string |
| `event_version_drift_0.9`, `event_version_drift_1.99` | AWS `eventVersion` the consumer does not know |
| `oversized_request_parameters`, `oversized_request`, `oversized_debug_context` | more than 256 KB of padding in the AWS, GCP or Okta payload |
| `duplicate_event_id_mutated_payload` | the same event id with a different payload |

A source without its own classes (GitHub, Workspace, anything added later) gets `truncated_json` and `duplicate_event_id_mutated_payload`.

What real CloudTrail does with big payloads (AWS CloudTrail User Guide, "CloudTrail record contents"): `requestParameters` and `responseElements` have a 100 KB field limit and CloudTrail omits the field's content when it is exceeded; event data stores cap an event at 256 KB by default (1 MB if configured), and above the cap CloudTrail truncates fields in a documented order. So a real trail should not hand a consumer a 256 KB+ `requestParameters`. The `oversized_request_parameters` poison tests a consumer's own size limits and is deliberately more than CloudTrail itself would produce. What CloudTrail does for GCP or for other byte limits is out of scope here.

### Changes with no event

Many real changes never produce an event a SIEM could see. A detector cannot be blamed for missing them, but a fair score must still say they happened. `--no-events RATE` (needs `--labels`) mixes in about RATE extra labels per emitted event for such changes. They are written to the labels stream only, in time order among the other labels, and produce no output line. Every emitted event is byte-identical with and without the flag (the NoEvents draw from their own seeded RNG stream, and a test checks it); nothing changes when the flag is `0`, the default.

A label's `attribution.value` can name a person who has already left the company (their `left_at` is in the timeline truth): when the call is signed with an IAM user key the person owns, which a script still holds, and in the incidents that plant an offboarded account still in use. That is the true actor as the record shows it, not a mistake.

Calls rejected for a dead access key are in every run, whatever `--no-events` says: a call signed with a key that is disabled, deleted or was never issued leaves no CloudTrail record (the credential plan decides when a key is dead, see [timeline truth](timeline-truth.md#credential-lifecycles)), so it is written as a NoEvent label with reason `auth_rejected`. A baseline script that moved to a rotated key late carries `noise: stale_access_key_caller`; the stolen key's tries in `revoked_key_used` carry that incident's id in `incident`, so they can be attributed to it. Like every NoEvent, they count as a visibility gap, never as a miss.

A NoEvent label has `"event_id":null`, `"scenario":"no_event"`, `ts` (when the change happened; no other label carries one), `attribution` set to the true actor, no detections, and a `no_event` object: `reason`, `change`, `resource`, `actor` and `would_be_visible_via` (the log or setting that would have recorded it). `source` is the source that would have logged it; Kubernetes is `kubernetes.audit`, which is not a generated source. Example:

```json
{"event_id":null,"source":"aws.cloudtrail","scenario":"no_event","incident":null,"story":null,"write":true,"attribution":{"kind":"person","value":"lena.mueller@example.com","confidence":"high"},"technique":null,"planned_in_code":false,"clickops":false,"actor_is_platform":false,"detections":[],"ts":"2026-10-31T14:21:30.272701Z","no_event":{"reason":"not_logged_by_default","change":"S3 PutObject (a data event: trails log management events only by default)","resource":"arn:aws:s3:::example-prod-scratch/uploads/avatar.png","actor":"lena.mueller@example.com","would_be_visible_via":"CloudTrail S3 data events (resources.type AWS::S3::Object) enabled on a trail; or S3 server access logs"}}
```

`score` reports them apart as `visibility_gap` (total and count by reason). They can never be detected, so they are left out of every metric, misses and recall included, and a prediction row is never expected for one.

Every claim about what a platform does or does not log below rests on public documentation; the table cites it, and each template in `internal/noevent` repeats the quotation it relies on. The `delivery_gap` changes are generated apart from the event stream and never pass through late or duplicate delivery, so a gap is not counted twice.

<!-- BEGIN GENERATED: no-event reasons (go generate; do not edit) -->
| Reason | What it means | Modelled as | Documentation |
|---|---|---|---|
| `not_logged_by_default` | The platform records this class of operation only when someone turns the logging on. | S3 GetObject and PutObject (CloudTrail data events); Cloud Storage object reads and creates (GCP Data Access logs). BigQuery is not modelled: its Data Access logs are on by default. | <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html><br><https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html><br><https://docs.cloud.google.com/logging/docs/audit><br><https://docs.cloud.google.com/storage/docs/audit-logging> |
| `not_cloud_audited` | The change is a Kubernetes API call, which the cloud audit log does not carry. Only the Kubernetes API server audit log has it, and that log is opt-in (on EKS, a control plane log type that is off by default). | Horizontal pod autoscaler and `kubectl scale` replica changes. That CloudTrail lacks them is an inference from the EKS pages (CloudTrail captures EKS API calls); no page says it for scaling. | <https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/><br><https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/><br><https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html><br><https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html> |
| `in_guest` | The change happens inside an instance, not through a cloud API, so the control plane has no record. | A package installed, a file edited or a cron job added over SSH. A command sent through Systems Manager is an API call and is logged, so it is not modelled here. | <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html><br><https://docs.cloud.google.com/logging/docs/audit> |
| `delivery_gap` | The platform generated the event, but it never reached the consumer. Generated apart from the event stream, so a gap is never also a late or duplicate delivery. | A CloudTrail trail stopped with StopLogging (Event history still holds the event for 90 days); a Cloud Logging sink exclusion filter that keeps entries from the SIEM destination. | <https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html><br><https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging.html><br><https://docs.cloud.google.com/logging/docs/export/configure_export_v2> |
| `auth_rejected` | The call never got past authentication: it was signed with an access key that is inactive, deleted or was never issued, so nothing changed and CloudTrail recorded nothing. AWS documents the key states, not the missing record; that rests on our own capture (docs/decisions.md, "A rejected key leaves no CloudTrail record"). | An AWS API call signed with a key deactivated by UpdateAccessKey, deleted by DeleteAccessKey, or never issued, in every run: a baseline script that moved to a rotated key late (`noise: stale_access_key_caller`), and the stolen key's tries in `revoked_key_used` (labelled with the incident id). The change text names the error the caller got: InvalidClientTokenId (STS, IAM), InvalidAccessKeyId (S3) or AuthFailure (EC2). A GetSessionToken session the key minted earlier keeps working for STS, S3 and EC2 calls; those are recorded and are not this reason. | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html><br><https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteAccessKey.html><br><https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html> |
<!-- END GENERATED: no-event reasons -->

Not every scaling event belongs here. An Auto Scaling group scale-out **is** logged: EC2 `RunInstances` made through the `AWSServiceRoleForAutoScaling` service-linked role, so it is baseline traffic (label: attribution kind `aws_service`, a write, `planned_in_code` false). Per the CloudTrail [userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) and [record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) pages, `invokedBy` names the service, `sourceIPAddress` is the service DNS name, `userAgent` is the calling service's event source, and `tlsDetails` is absent. The [service-linked role page](https://docs.aws.amazon.com/autoscaling/ec2/userguide/autoscaling-service-linked-role.html) gives the role name and path. No AWS page shows the identity `type`; a [RunInstances record posted publicly](https://discuss.hashicorp.com/t/issues-with-resource-aws-eks-node-group-ec2-instance-not-launching/68455) and the [Suzaku rules](https://github.com/Yamato-Security/suzaku-rules/pull/88) both have `AssumedRole` (not `AWSService`) with the service-linked role as session issuer, so that is what is generated. The `AutoScaling` session name rests on that one public record. Karpenter and cluster-autoscaler node launches are not modelled yet.

### Writing a predictions file

`score` joins predictions to the truth file on `event_id`, and that id is the one the source itself carries, not something this tool invents. Take it from the same field your raw events use:

| Source | Where `event_id` comes from |
| --- | --- |
| aws | the CloudTrail record's `eventID` |
| okta | the system-log record's `uuid` |
| github | the audit record's `_document_id` |
| gcp | `<projectId>/<insertId>` |
| workspace | `<customerId>/<uniqueQualifier>` |

GCP and Workspace records have no single id field, so their id is a join with a slash: GCP uses the project id and the log entry's `insertId`; Workspace uses `id.customerId` and `id.uniqueQualifier`, the qualifier as a decimal number. A predictions file whose `event_id`s are not in the truth file (a swapped or wrong-file pair) is refused by `score`.

### Scoring predictions

```bash
simple-events score --truth truth.jsonl --predictions pred.jsonl --fail-under detection_f1=0.9 --fail-over platform_alerts=0
```

Predictions are JSONL, one row per logical event: `{"event_id", "attribution"?, "clickops"?, "detections"?, "actor_is_platform"?}`. An absent field means the detector said nothing. `attribution` is `{"kind", "value"?, "confidence"?}`. The report gives attribution accuracy by confidence band (kind and value right), percentage unexplained and a confusion matrix; the predicted confidence band, scored apart so attribution accuracy keeps its meaning: on each event whose actor is right and whose prediction gives a band, the band must equal the label's (`confidence_accuracy`, `confidence_errors`, and `confidence_unstated` for right actors with no band, so leaving the band out cannot raise the accuracy; `attribution.confidence` in `--json` also has `checked`, `unstated` for right actors with no band, and a truth-by-predicted band `confusion`); ClickOps precision and recall; detection precision, recall and F1 per rule; alerts on platform events; `repeated_prediction_rows`, the rows after the first for one `event_id` (their detections are merged into one prediction, so a SIEM export with one row per alert and event scores correctly); and `detections.neutral_alerts`, alerts on background noise (labels with `noise`, such as credential stuffing), which count as neither true nor false positives. `--json` prints everything machine-readable, `--fail-under` and `--fail-over` turn any metric into a gate (exit code 1). A metric name that does not exist fails the gate, so a typo cannot pass. A ratio with nothing to count (no events of that kind, nothing predicted) prints as `n/a`, is `null` in JSON and is listed in `metrics_na`; a gate on it fails rather than passing on a 0/0. `score` also refuses a truth file with no label rows (for example the events file instead of the labels file) and predictions none of whose `event_id`s are in the truth (swapped or mismatched files). Poison rows in the truth file are not logical events and are skipped. NoEvent rows are left out of every metric and reported as `visibility_gap`.

The `(micro avg)` row adds up every detection id in the truth file, so a detector with one good rule still shows a low micro recall: each id it has no rule for counts all of its misses. The report says so in a line under the table. `--detections okta_mfa_factor_reset,s3_bucket_public` scores only the listed ids (per-id rows, the micro average, incident recall and detection gates); attribution, ClickOps and platform alerts are scored as before, and an id the truth file does not carry is a usage error with a did-you-mean.

`--explain N` lists, after the report, up to N false positives and N misses, one line each: the `event_id`, the detection, and the scenario, incident (`baseline` for ordinary traffic), source and attribution from the truth label. A false positive on a planted lookalike ends with `LOOKALIKE=<name>`, and a line under the list counts them (`FPs on lookalikes: 1 of 4 false positives were on planted benign lookalikes`); the main report prints the same count under the detections table. It shows why an alert was wrong without joining the two files by hand; look the `event_id` up in the events file for the full record.

**Small samples.** A ratio over a handful of events is noise: with the default three incidents per scenario, a per-id recall can only be 0, 0.33, 0.67 or 1. Every detection ratio whose denominator is under 10 (positives for recall and F1, alerts for precision, incidents for `incident_recall`) is listed in `--json` under `small_denominators`, the report adds a `small samples` line, and a `--fail-under` or `--fail-over` gate on such a ratio prints a warning on stderr. Before gating, raise `--per-scenario` to 30 or more, or score several seeds.

`--json` carries `schema_version` (the version of the score document; a minor release may add keys, a change to an existing one raises it) and, when the labels file has a manifest, `truth_manifest`.

### Scoring by incident or by event

`score` grades detections by incident by default (`--match incident`): a detection counts once per incident, found when it fires on any event of the incident, and an alert on ordinary traffic is a false positive. `--match event` grades each labelled event instead: an event that carries the detection id is one positive, found by an alert on it or on one of the incident's anchor events for that id (`anchor_for`); an alert on any other step is a false positive plus a miss. Event mode is for exactly-once and per-event work; incident mode is what a detection engineer usually wants, because a correct rule often fires on another step than the labelled one.

The MFA reset shows why. The reset (`user.mfa.factor.reset_all`) carries the label, but it is the same record as a helpdesk reset, a planted lookalike; only the re-enrolment that follows shows the attack (an unmanaged device on an unfamiliar network). Plant three resets in a week of Okta traffic and score a naive rule (every reset) against the correct one (re-enrolment on an unmanaged device):

<!-- first-incident: these commands and their output are checked by internal/cli/readme_test.go -->
```bash
simple-events generate -n 20000 --seed 1 --end 2026-11-02T00:00:00Z --sources okta=1 --scenarios okta_mfa_factor_reset --labels mfa.jsonl > mfa-events.jsonl
jq -c 'select(.eventType == "user.mfa.factor.reset_all") | {event_id: .uuid, detections: ["okta_mfa_factor_reset"]}' mfa-events.jsonl > naive.jsonl
jq -c 'select(.eventType == "user.mfa.factor.activate" and .device.managed == false) | {event_id: .uuid, detections: ["okta_mfa_factor_reset"]}' mfa-events.jsonl > correct.jsonl
simple-events score --truth mfa.jsonl --predictions naive.jsonl
simple-events score --truth mfa.jsonl --predictions correct.jsonl --match event
```

<!-- first-incident: output -->
```text
  okta_mfa_factor_reset      0.500   1.000  0.667     3     3     0
note: FPs on lookalikes: 3 of 3 false positives were on planted benign lookalikes (26 lookalike
  okta_mfa_factor_reset      1.000   1.000  1.000     3     0     0
```

The naive rule pays for the three helpdesk resets of the week; the correct rule scores 1.0 in both modes. In event mode it does so because the re-enrolment is an anchor of the reset (`anchor_for`): before anchors existed, event mode graded the correct rule 0 (tp 0, fp 3, fn 3) and the naive rule above it, the opposite of what the score is for. A test keeps that from coming back for every lookalike pair (`TestNaiveRuleCannotOutscoreCorrectRule` in `sources/all`).

### From your SIEM to `score`

Your SIEM already holds both halves of a predictions file: the rule that fired, and the record it fired on. Getting graded takes three steps: map your rule names to detection ids, export the alerts, and turn the export into `pred.jsonl`.

**1. Map your rules to detection ids.** The ids are the names `simple-events scenarios` lists in its DETECTION IDS column, and the "Should trigger" column of the [scenario table](scenarios.md#scenarios). Write the mapping once per rule set, as a JSON object from your rule name to one id or a list of ids:

<!-- siem-example: mapping.json, used as written by internal/cli/readme_test.go -->
```json
{
  "CloudTrail logging stopped": ["logging_disabled"],
  "Okta MFA factors reset": ["okta_mfa_factor_reset"],
  "GCP log sink deleted": ["gcp_logging_sink_deleted"]
}
```

A rule that is not in the mapping is skipped with a warning, so its alerts count neither for nor against you. Map every rule that could fire on this data, or its false positives go unseen.

**2. Export the alerts.** Each exported alert needs the rule name and the record it matched. The record is needed for its id, which `score` joins on (see the table under [Writing a predictions file](#writing-a-predictions-file)).

*Splunk.* A HEC URL (`.../services/collector/event`) sends each record unchanged, with the sourcetype listed under [Splunk sourcetypes](sending.md#splunk-sourcetypes), into the HEC token's default index. Run your detection searches over that index, put the rule name in a `rule` field, and keep `_raw`, the record as it was sent. Two rules in one search, with `simple_events` standing in for your index:

```spl
index=simple_events (sourcetype="aws:cloudtrail" eventName IN ("StopLogging", "DeleteTrail")) OR (sourcetype="OktaIM2:log" eventType="user.mfa.factor.reset_all")
| eval rule=if(sourcetype=="aws:cloudtrail", "CloudTrail logging stopped", "Okta MFA factors reset")
| table rule _raw
```

The second rule is the naive MFA rule from [Scoring by incident or by event](#scoring-by-incident-or-by-event): it also fires on the helpdesk resets (three a week), so expect it to show up under `FPs on lookalikes` once the window holds one. The add-ons extract `eventName` and `eventType` at search time; without them, filter after `| spath` instead. Export the results from the search page (Export, then CSV or JSON), or through the REST API, set to a time range that covers the generated window (7 days by default):

```bash
curl -sk -u "$SPLUNK_USER:$SPLUNK_PASSWORD" https://splunk.example.com:8089/services/search/jobs/export \
  --data-urlencode search="search $(cat rules.spl)" -d earliest_time=-8d -d output_mode=json > alerts.json
```

Here `rules.spl` holds the search above; the REST API needs the leading `search` command. If you use Splunk Enterprise Security, the script also reads `search_name`, the field that names the correlation search on a notable event, as long as the notable keeps `_raw` or the record's id field.

*Elastic.* A bulk URL (`.../INDEX/_bulk`) writes each record unchanged into that index. A custom query rule in Kibana Security over that index writes its alerts to `.alerts-security.alerts-default` (for the default space). Each alert carries `kibana.alert.rule.name` and the fields of the record it matched. The records keep their own time field, so set the rule's timestamp override to it (`eventTime` for CloudTrail, `published` for Okta, `timestamp` for GCP). A rule only looks back a few minutes from when it runs, so stream the night with `--rate`, which writes events with times close to now. Then export the alerts with a search:

```bash
curl -s -H "Authorization: ApiKey <key>" -H "Content-Type: application/json" \
  "https://elastic.example.com:9200/.alerts-security.alerts-default/_search?size=10000" \
  -d '{"query": {"match_all": {}}}' > alerts.json
```

One search returns at most 10,000 alerts by default; for more, narrow the query by rule or time and run it more than once. Check one alert first: it should hold the record's id field (`eventID`, `uuid` and so on).

**3. Write `pred.jsonl` and score it.** [`docs/examples/alerts_to_predictions.py`](examples/alerts_to_predictions.py) needs only Python 3. It reads a Splunk CSV or JSON export, a JSON array or an Elasticsearch search response, takes the id from each alert's record with the rules in the table under [Writing a predictions file](#writing-a-predictions-file), and writes one row per event, merging the alerts of several rules and of re-delivered copies:

```bash
python3 docs/examples/alerts_to_predictions.py --mapping mapping.json alerts.json > pred.jsonl
simple-events score --truth truth.jsonl --predictions pred.jsonl --fail-under detection_recall.logging_disabled=1
```

The script reads the rule name from `rule`, `kibana.alert.rule.name`, `search_name` or `rule.name`, whichever comes first; `--rule-field` names another. It warns on stderr about rules missing from the mapping and alerts with no id. A test runs it on a generated night with exports in each of these formats and scores the result.
