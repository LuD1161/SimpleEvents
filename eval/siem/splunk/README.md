# Splunk engine

This engine sets up Splunk Enterprise the way a security team would for the five log sources SimpleEvents generates, sends it the night `eval/siem/run.sh` generated, and runs Splunk's published detections (ESCU) as scheduled searches over that night. `score.py` scores the alerts the same way as every other engine. Definitions of every column are in the [harness README](../README.md).

The goal is a fair, normal setup: the vendor's own add-ons, data models and detection content, configured the way their documentation tells a team to configure them, and nothing of ours in their place. Where we could not do exactly that, the section "Where this differs from a normal setup" says so.

## Retraction of the earlier numbers

An earlier version of this engine ran only the text before the first `|` of each detection, on raw logs, without the add-ons, and counted one alert per detection. That measured neither recall nor precision: it ignored every condition and threshold after the first pipe, cut searches with subsearches in half, and counted a detection that matched thousands of events as one alert. Every figure it published is withdrawn. Do not quote them. That run was deleted; the first run of mode `addons` will write `eval/results/siem_splunk.md` and `.json`.

## What a team installs, and what this engine installs

| component | version | where it comes from | download needs a login? |
|---|---|---|---|
| Splunk Enterprise | 9.4.1 (`splunk/splunk:9.4.1`, trial licence) | Docker Hub | no |
| ESCU, Splunk ES Content Update (`DA-ESS-ContentUpdate`) | 6.11.1 (release of commit `689e177d`) | GitHub release of `splunk/security_content` (also Splunkbase app 3449) | no |
| Splunk Common Information Model (`Splunk_SA_CIM`) | 8.8.0 | Splunkbase app 1621 | yes |
| Splunk Add-on for AWS (`Splunk_TA_aws`) | 8.2.2 | Splunkbase app 1876 | yes |
| Splunk Add-on for Okta Identity Cloud (`Splunk_TA_okta_identity_cloud`) | 5.1.0 | Splunkbase app 6553 | yes |
| Splunk Add-on for Google Workspace (`Splunk_TA_Google_Workspace`) | 5.0.1 | Splunkbase app 5556 | yes |
| Splunk Add-on for Google Cloud Platform (`Splunk_TA_google-cloudplatform`) | 5.2.0 | Splunkbase app 3088 | yes |
| Splunk Add-on for GitHub (`Splunk_TA_github`) | 4.0.1 | Splunkbase app 6254 | yes |

Add-on versions are the ones ESCU 6.11.1 lists as supported for each data source (`lookups/data_sources_20261123.csv` in the app). ESCU lists no add-on for Google Cloud, and CIM is not listed there, so those two are the latest Splunkbase releases on 2026-11-24. Splunkbase publishes release metadata without a login (`https://splunkbase.splunk.com/api/v1/app/<id>/release/`), but answers HTTP 401 to every download without one. None of the five add-ons has an official public release on GitHub. The only public CIM is Splunk's archived repository `splunk/addonfactory-splunk_sa_cim` at version 5.0.1 (2022).

### Files the owner downloads from Splunkbase

Log in to splunkbase.splunk.com, download these exact releases, and put them, under these file names, in one directory. `eval/siem/splunk/fetch.sh` prints the same list.

| file | app id | version |
|---|---|---|
| `splunk-common-information-model-cim_880.tgz` | 1621 | 8.8.0 |
| `splunk-add-on-for-amazon-web-services-aws_822.spl` | 1876 | 8.2.2 |
| `splunk-add-on-for-okta-identity-cloud_510.spl` | 6553 | 5.1.0 |
| `splunk-add-on-for-google-workspace_501.spl` | 5556 | 5.0.1 |
| `splunk-add-on-for-google-cloud-platform_520.spl` | 3088 | 5.2.0 |
| `splunk-add-on-for-github_401.spl` | 6254 | 4.0.1 |

Then `SPLUNK_ADDONS_DIR=<that directory>` is the only change needed to run mode `addons`. The first run records each file's sha256 in `engine.json` and marks itself unpinned; copy the values into `SPLUNKBASE_ADDONS` in `pins.env` to pin them.

## Modes

| mode | what is installed | status |
|---|---|---|
| `addons` (headline) | Splunk, CIM 8.8.0 with acceleration, the five add-ons, ESCU | needs the Splunkbase files above; until they are in `SPLUNK_ADDONS_DIR` the engine exits with "skipped: needs <files>" and run.sh reports it as skipped |
| `noaddons` | Splunk, the public CIM 5.0.1 with acceleration, ESCU; no vendor add-on | runs today. It proves the pipeline end to end with full SPL. It is not how a team runs Splunk: without the add-ons, fields such as `errorCode=success`, `user`, `src`, `action` and the CIM tags do not exist, so most detections cannot match. Its numbers are a floor, not a measurement of ESCU |

## Setup, step by step

All of it is in `engine.sh`; each step is timed and its command recorded in `engine.json`.

1. **Container.** A Splunk 9.4.1 container with a unique name (`se-splunk-eval-<pid>`), every port bound to `127.0.0.1` on free ports, memory capped at 3.5 GB. Password and HEC token come from `SPLUNK_PASSWORD` and `SPLUNK_HEC_TOKEN` in the environment and are never printed or written to a file of this repository. The container is removed with its data at the end unless `SPLUNK_KEEP=1`. `SPLUNK_CONTAINER=<name>` reuses a container you started yourself (it is never removed, and its index must be empty).
2. **Apps.** The packages are unpacked into `etc/apps` exactly as released.
3. **The edits a team makes**, and nothing else:
   - ESCU data-source macros point at the index (`escu_local_macros.conf`, installed as `DA-ESS-ContentUpdate/local/macros.conf`). The app ships each of them with the instruction "Replace the macro definition with configurations for your Splunk Environment". Five only gain `index=simple_events_eval`. Two also change what they point at, because the shipped value names data that the add-on input does not produce: `github_enterprise` ships as GitHub's audit log streaming (`source=http:github sourcetype=httpevent`) and now points at the GitHub add-on's `github:cloud:audit`; `google_gcp_pubsub_message` ships as `sourcetype="google:gcp:pubsub:message"`, but the GCP add-on renames Cloud Audit Log messages to `google:gcp:pubsub:audit:<log>` at index time, so it now matches `google:gcp:pubsub:*`.
   - CIM: the index list of each data model the selected detections read (`cim_Change_indexes`, `cim_Authentication_indexes`) and acceleration for those two models (`acceleration = true`, summary range one year), which is what the CIM setup page writes.
   - No detection, filter macro, lookup, threshold or schedule is changed.
4. **Ingest** (next section).
5. **Wait** until every sent event is searchable, and until the Change and Authentication summaries hold every event those models hold (`tstats summariesonly=true` and `summariesonly=false` give the same count).
6. **Detections** run on their schedule (section after next).

## Ingest: how each add-on's input delivers records

The add-ons' inputs poll vendor APIs (S3 and SQS, Okta, GitHub, Google), and the night is a file, so the inputs cannot run. `addon_inputs.py` does what each input does with an API answer, record by record, and sends the result to Splunk's HTTP Event Collector with the sourcetype the input sets and the event time the add-on's `props.conf` extracts. This is a simulation of the inputs, labelled as such.

| source | sourcetype | record shape, following the add-on's code |
|---|---|---|
| AWS CloudTrail | `aws:cloudtrail` | one element of a log file's `Records[]` per event (SQS-based S3 input). SimpleEvents already writes one element per line. Time: `eventTime` |
| Okta | `OktaIM2:log` | one System Log event per Splunk event. Time: `published` |
| GitHub | `github:cloud:audit` | one audit log entry per event. Time: `created_at` or `@timestamp` |
| Google Workspace | `gws:reports:<application>` | each activity is split into one event per element of `events[]`: `event` (singular) holds that element, every other top-level key is copied, `id` first (`bin/gws_preprocess.py:9-42`, `split_events`; sourcetype at `bin/gws_runner.py:569`; serialised at `bin/gws_runner.py:578-581`). Time: `id.time` |
| Google Cloud | `google:gcp:pubsub:message` | each Pub/Sub message becomes `{"publish_time": <epoch>, "data": <LogEntry>, "attributes": {...}}` (`pubsub.py:79-129`, `_render`; sourcetype default at `pubsub.py:472`). `publish_time` is taken from `receiveTimestamp`. Time: `data.timestamp`. With the add-on installed, its index-time transforms rename the sourcetype to `google:gcp:pubsub:audit:<log>` (`transforms.conf`, `gcp_pubsub_*_sourcetype`) |

The file and line numbers were read from copies of Splunk_TA_Google_Workspace 3.0.4 and Splunk_TA_google-cloudplatform 4.7.3, the only versions whose code we could read without a Splunkbase login. Recheck them against the pinned versions when the packages are available. Both modes ingest the same records, so the two modes differ only in what Splunk knows at search time.

## Detections: which, and how they run

**Selection** (`select_escu.py`, output `escu_selected.json`). Every ESCU detection whose data source is one of the five vendors, found two ways: the data-source macros the search uses after full macro expansion (so detections that reach a vendor through helper macros, such as `gws_login_mfa_methods`, are included), and the `data_source` names in the detection's annotations (so CIM-based `tstats` detections are included). Result for ESCU 6.11.1: **125 detections** (54 TTP, 59 Anomaly, 12 Hunting) and **17 support searches** that fill the lookups some detections read ("Previously Seen Cloud ...", the S3 deletion baseline). Each detection's own data models are accelerated: Change and Authentication.

38 matching detections are excluded, each with its reason in `escu_selected.json`: 27 read Amazon Security Lake (OCSF) records, not native CloudTrail; 4 read Gmail logs exported to BigQuery; 3 read Workspace Drive activity and 1 Calendar activity, which the night does not contain; 1 parses Cloud Storage usage logs (`multikv` over CSV), a different log type from the audit logs; 1 reads GKE audit logs; 1 is a risk correlation over the Risk data model that only Splunk Enterprise Security (paid) fills.

One selected detection cannot run as released: Splunk refuses to enable `Geographic Improbable Location` because it calls a macro, `globedistance`, that no installed app defines. It is reported as "cannot be enabled" and raises no alert.

**Schedule.** Every selected saved search is enabled in the installed ESCU app, unchanged. The detections run hourly at minute 0 over `earliest=-70m@m latest=-10m@m` (ESCU's default for event-based detections); support searches keep their own daily and weekly schedules. The night is in the past, so the scheduler cannot run them at the right moments. `splunk_detections.py` plays the scheduler: for every cron firing time whose window overlaps the night, it dispatches the saved search through Splunk's own `saved/searches/<name>/dispatch` endpoint with `dispatch.now` set to that time, so Splunk computes the window from the saved search's own settings and runs the full SPL. Firings run in time order; support searches run before the detections of the same moment.

**Skipped firings.** A detection's result over a window depends only on the events in that window (and on lookups). Each detection is first dispatched once over an empty window a week before the night, and its leading streaming commands (or its `tstats` over the data model) are run once over the night to find the minutes that hold events it could read. A firing is skipped only when its window holds none of those minutes and the empty-window dispatch returned no rows; such a firing sees exactly what the empty window saw. The number skipped is in `engine.json` (`firings_skipped_no_events`).

**Alerts.** ESCU detections alert when the search returns results, and Splunk Enterprise Security turns each result row into one notable or risk event. Here, too, each result row is one alert. Its level is the detection's `action.notable.param.severity` (`medium` or `low` for TTP detections); Anomaly and Hunting detections have no notable and are recorded as `informational`. Hunting detections are written to `alerts_hunting.jsonl` and scored as a separate run.

**Events of an alert.** A result row is an aggregate. Each alert is mapped back to events with the detection's own base search: the commands before its first transforming command (`stats`, `tstats`, `chart`, `timechart`, `top`, `rare`, `transaction`), as split by Splunk's own search parser (`search/parser`), so pipes inside subsearches, quotes and macros are handled by Splunk. The base search runs over the same window; an event belongs to the alert when its values of the transforming command's BY fields equal the row's (for multivalue fields: share a value). For `tstats` detections the base search is `| datamodel <model> <root dataset> search` with the same `where` clause, and the model prefix is removed from field names, as ESCU's `drop_dm_object_name` does. Alerts with no mapped event would be written as `unmapped:<alert>` and counted in `engine.json`; there were none in the runs below. There is no first-pipe code left in this engine.

## Results

### Mode `addons` (headline): not run yet

It needs the six Splunkbase files listed above. With them in `SPLUNK_ADDONS_DIR`, the same command runs it.

### Mode `noaddons`: pipeline proof, not a measurement of ESCU

Produced by one command from the tree root (WORK and OUT_DIR only choose where files go):

```
ESCU_DIR=<fetch.sh dir> SPLUNK_PASSWORD=... SPLUNK_HEC_TOKEN=... ENGINES=splunk SPLUNK_WORKERS=8 \
  WORK=<work dir> OUT_DIR=<out dir> eval/siem/run.sh
```

Night: binary built from the tree (sha256 `ad616df455cf...`), events sha256 `c3275501d2ba...`, truth sha256 `6fbe3712014e...`; 20,030 events (20,000 distinct), 22 detection scenarios with 66 incidents. Values below are from `$WORK/runs/splunk/noaddons/engine.json` and `$OUT_DIR/siem.md` of that run (2026-11-25, harness 852 s).

- **Ingest:** 20,030 events in 41 HEC requests, 0 retries, 0 records of unknown shape: `aws:cloudtrail` 8,194, `google:gcp:pubsub:message` 3,928, `OktaIM2:log` 3,881, `gws:reports:login` 2,069 (one per `events[]` element; every activity in this night has one), `github:cloud:audit` 1,956, `gws:reports:admin` 2.
- **Schedule:** 21,019 scheduled firings of 141 saved searches (124 detections that could be enabled, 17 support searches). 985 were dispatched, 20,034 skipped because their window held no event the search could read. 0 search errors.
- **TTP and Anomaly detections: 12 alerts, 6 true positive, 6 on baseline events, precision 0.50. 2/22 detection scenarios, 6/66 incidents.** Both firing detections are Anomaly type, so every alert is `informational`. `GitHub Enterprise Disable Classic Branch Protection Rule`: 6 alerts, 3 TP (`github_protected_branch_destroyed`), 3 on baseline branch-protection removals. `GitHub Enterprise Repository Deleted`: 6 alerts, 3 TP (`github_offboarded_repo_destroyed`), 3 on baseline repository deletions.
- **Hunting detections, scored apart: 6 alerts, 6 TP, precision 1.00, 2/22 scenarios.** All from `AWS CreateAccessKey` (an IAM user creating a key for another IAM user): `iam_privilege_escalation` and the AWS half of `story_okta_admin_then_aws_admin`. Command: `python3 -I eval/siem/score.py --truth $WORK/truth.jsonl --scenarios $WORK/scenarios.txt --events $WORK/events.jsonl --run splunk/noaddons-hunting=<dir holding alerts_hunting.jsonl renamed to alerts.jsonl>`.
- Every alert mapped to exactly one event; 0 unmapped.
- **Why so little fires:** the fields ESCU detections test are add-on fields. `extraction.json` of the run, 500-event sample per sourcetype: on `aws:cloudtrail`, `errorCode` 2.6% (present only on failed calls), `user_name`, `user`, `src`, `signature`, `vendor_account`, `vendor_region` 0%; on `OktaIM2:log`, `user`, `src`, `action`, `signature`, `src_user_type` 0%; on `gws:reports:login`, `user`, `src_ip`, `action`, `login_challenge_method` 0%; on `github:cloud:audit`, `vendor_action` 0%. The Change and Authentication data models hold 0 events, because the add-ons' tags put events in them. The two GitHub detections fire because they group by raw audit-log fields only.

### Diagnostic only: search-time add-on knowledge from unverified copies

To see roughly what the add-ons change before the owner's files arrive, the container of the `noaddons` run above was kept (`SPLUNK_KEEP=1`), the configuration files (`props`, `transforms`, `eventtypes`, `tags`) of older add-on versions read from a third-party mirror were installed as apps (AWS 7.10.0, Okta 3.0.0, Google Workspace 3.0.4, Google Cloud 4.7.3, GitHub 3.1.0), Splunk was restarted, the Change and Authentication summaries were rebuilt (4,408 and 5,028 events), and `splunk_detections.py` was run again over the same index. **This is not mode `addons` and not a result to quote**: the copies are unverified and older than the pinned versions; they lack the add-ons' lookup files (Splunk reported 20 missing lookups such as `vendor-product-for-aws-cloudtrail`); index-time rules did not apply to the already indexed events (the GCP messages kept the sourcetype `google:gcp:pubsub:message`); CIM was the public 5.0.1; and the support searches' lookups still held what the first pass wrote. It is a direction, not a number.

With that caveat, TTP and Anomaly detections raised 47 alerts, 21 on planted events, 26 on baseline events, and touched 5/22 scenarios (15/66 incidents): `cloudtrail_logging_disabled` (Stop Logging and Delete Cloudtrail, now that `errorCode=success` exists), both GitHub scenarios (now also through the Organizations detections), and `offboarded_user_active` with `story_offboarded_still_active` (Detect New Open S3 buckets, on the offboarded key's `PutBucketAcl` that grants AllUsers read: a catch of the public ACL, not of the offboarding). Of the 26 baseline alerts, 10 are Stop Logging and Delete Cloudtrail alerts on `StopLogging`/`DeleteTrail` calls in the baseline, mostly by the Terraform CI role, and 4 are `AWS Successful Console Authentication From Multiple IPs` on one SSO administrator. In the Hunting run, 534 alerts of the four "Detect AWS Console Login by ..." hunts could not be mapped to events, because the base-search builder matched `from datamodel` case-sensitively while ESCU writes `FROM`; that is fixed in `splunk_detections.py` and checked by hand against the same container, but the diagnostic was not re-run. Commands and raw files: `run-mirror/` next to the run's work directory is not part of the repository; the diagnostic is described here so the owner knows what to expect, nothing more.

## Why each detection scenario was missed, or caught

Classes: **A** no ESCU rule for this behaviour (or none that works as released); **B** our record differs from the real vendor log; **C** harness or setup (here: mostly the missing add-ons of mode `noaddons`); **D** normalisation (a field the add-on or CIM derives); **E** a variant of the behaviour that the rule does not cover. "Rule" means a selected ESCU 6.11.1 detection; "none" was checked by searching every selected detection's macro-expanded SPL for the event names involved.

| scenario | ESCU rule that targets it | `noaddons` | class | notes |
|---|---|---|---|---|
| `github_protected_branch_destroyed` | GitHub Enterprise / Organizations Disable Classic Branch Protection Rule | caught (Enterprise) | | right reason: the alert row is the `protected_branch.destroy` record. The Organizations twin tests `vendor_action`, an add-on field (C until mode `addons`). 3 of its 6 alerts are baseline removals |
| `github_offboarded_repo_destroyed` | GitHub Enterprise Repository Deleted | caught | | caught for the deletion, not for the offboarded account: the rule alerts on every `repo.destroy` (3 baseline alerts). Suggest adding it to `generic_rules` for this scenario |
| `iam_privilege_escalation` | AWS CreateAccessKey (Hunting only) | Hunting catch | A for TTP/Anomaly | right reason for the hunt (an IAM user minting a key for another user). No TTP or Anomaly rule covers `CreateUser` + `AttachUserPolicy` AdministratorAccess |
| `story_okta_admin_then_aws_admin` | AWS CreateAccessKey (Hunting only) | Hunting catch | A for TTP/Anomaly | the AWS half only; nothing covers the Okta grant (see `okta_admin_role_granted`) |
| `cloudtrail_logging_disabled` | AWS Defense Evasion Stop Logging Cloudtrail, ... Delete Cloudtrail | missed | C, D | both test `errorCode = success`, which only the AWS add-on sets on successful calls (raw CloudTrail has no `errorCode` then), and group by add-on fields. Expected to fire in mode `addons` |
| `s3_bucket_made_public` | Detect New Open S3 buckets (and "over AWS CLI") | missed | E (and C) | the scenario removes the public access block and writes a bucket policy with `Principal "*"`; the rules look only at `PutBucketAcl` grants to AllUsers. No rule reads `PutBucketPolicy` or `DeletePublicAccessBlock` |
| `clickops_managed_resource` | none for a security group opened to 0.0.0.0/0 | missed | A | Cloud Security Groups Modifications by User only counts unusually many group changes per user (Change model, needs the add-on) |
| `root_account_used` | none | missed | A | no selected detection tests `userIdentity.type = Root` |
| `break_glass_used` | none | missed | A | needs knowledge of which role is break-glass |
| `offboarded_user_active` | none | missed | A | needs HR or identity-lifecycle context |
| `story_offboarded_still_active` | none | missed | A | same |
| `gcs_bucket_made_public` | Detect New Open GCP Storage Buckets | missed | A (rule broken as released) | its event filter and `spath` logic match our records: over the window ending 2026-10-26 12:50 the search without its last line returns the `allUsers` ADD row. Its last line, `` search `detect_new_open_gcp_storage_buckets_filter` ``, expands to `search search *` (the filter macro ships as `search *`), which drops every row, so the detection can never alert as shipped |
| `gcp_service_account_key_created` | none | missed | A | |
| `gcp_firewall_open_to_world` | none | missed | A | |
| `gcp_logging_sink_deleted` | none | missed | A | |
| `github_oauth_app_created` | none | missed | A | |
| `okta_user_deactivated` | none | missed | A | |
| `okta_admin_role_granted` | none | missed | A | no selected detection reads `user.account.privilege.grant` |
| `okta_mfa_factor_reset` | Okta Multi-Factor Authentication Disabled | missed | E (and C) | the rule reads `user.mfa.factor.deactivate` (one factor) through the Change model; the scenario's event is `user.mfa.factor.reset_all` |
| `okta_suspicious_session` | Okta User Logins from Multiple Cities; Geographic Improbable Location | missed | C, B | the first reads the Authentication model (empty without the Okta add-on's tags) and then `iplocation`; the second cannot be enabled (missing `globedistance` macro). Our records use RFC 5737 documentation addresses (203.0.113.0/24, 198.51.100.0/24), which have no geolocation, so `iplocation` returns no city even with the add-on. That is deliberate (synthetic fixtures only), but real Okta logs carry routable addresses |
| `workspace_suspicious_login` | none for Google's `is_suspicious`; GCP Successful Single-Factor Authentication is the nearest | missed | A (and C) | the single-factor rule groups by `user`, `src_ip`, `app`, `vendor_account`, `action`, all add-on fields, so it returns no row without the add-on. With it, it would alert on every password-only login, which is single-factor, not suspicious |
| `workspace_offboarded_login` | none | missed | A | same remark about the single-factor rule |

Summary for mode `noaddons`: 2 scenarios caught by TTP/Anomaly rules (both GitHub, one only generically). Of the 20 they miss: 2 are caught by a Hunting rule and have no TTP/Anomaly rule (A); 13 have no rule at all (A); 1 has a rule that cannot alert as released (A); 2 are variants the rules do not cover (E); 2 depend on add-on fields or tags that mode `noaddons` lacks (C, D), one of them also on geolocation of documentation addresses (B). None of the misses comes from the record shape of our data as such: the fields the matching rules test exist in our records under the names the vendors use.

What the diagnostic above suggests for mode `addons`: `cloudtrail_logging_disabled` moves from C to caught; `s3_bucket_made_public` stays a variant miss (E) while the public-ACL rule fires on the offboarding scenarios instead; `okta_mfa_factor_reset` stays E; `okta_suspicious_session` stays missed (B: no geolocation for documentation addresses). The A rows do not change with add-ons. Confirm with mode `addons` before relying on any of this.

Observation for the generator: the baseline has the Terraform CI role calling `StopLogging` and `DeleteTrail` on CloudTrail several times a week. ESCU alerts on every such call by design; if real Terraform pipelines rarely do this, the baseline inflates false positives for these two rules.

## Where this differs from a normal setup

- **The add-ons and current CIM are not installed until the owner downloads them** (mode `addons` skipped). Everything else about the headline mode is ready; only `SPLUNK_ADDONS_DIR` is missing.
- **Inputs are simulated**, following the add-ons' code (see "Ingest"). Splunk's own index-time processing (props and transforms of the installed add-ons) still applies, because the records go through HEC's event endpoint with the add-on's sourcetype.
- **No history before the night.** A team's lookups ("Previously Seen ...") and baselines would hold weeks of history; here the first support searches run on the night itself, so "previously unseen" detections see an empty history on the first day.
- **The scheduler is replayed**, not live: `dispatch.now` gives each search the window the scheduler would have given it. Searches within one hour run in parallel; a live scheduler may run them in another order, which cannot change their results because detections do not read each other's output.
- **Splunk starts without the image's Ansible provisioning** (`docker-compose.yml`): it changes the owner of every file of the 2.5 GB installation, which on Docker's overlay storage took more than 15 minutes on the test machine. Indexes live on a 1 GB tmpfs with `OPTIMISTIC_ABOUT_FILE_LOCKING=1` and `minFreeSpace = 100`, which a production instance would not use; they do not change search results.
- **Two data-source macros change what they point at** (`github_enterprise`, `google_gcp_pubsub_message`), as explained in step 3. With the shipped values, the 12 GitHub Enterprise detections and the 2 GCP detections would read nothing.

## How to run

```
eval/siem/splunk/fetch.sh /path/to/dir          # once: ESCU 6.11.1 and the public CIM, sha256-checked; prints ESCU_DIR
export ESCU_DIR=/path/to/dir
export SPLUNK_PASSWORD=<choose one> SPLUNK_HEC_TOKEN=<a new UUID>
export SPLUNK_ADDONS_DIR=/path/to/splunkbase-files     # optional: enables mode addons
ENGINES=splunk eval/siem/run.sh
```

run.sh builds the binary from the tree, generates the pinned night (`generate -n 20000 --seed 1 --end 2026-11-01T00:00:00Z --sources aws=0.4,gcp=0.2,okta=0.2,github=0.1,workspace=0.1`), runs mode `addons` (or reports it skipped) and mode `noaddons`, and scores both. On the test machine (16 logical CPUs, 28 GB RAM, Docker storage on a busy hard disk) the whole harness took 852 seconds for mode `noaddons` (`harness_seconds` in `meta.json`): 142 s for Splunk's first start, 135 s to install the apps and restart, 538 s for the detections. With a cold disk cache the first start alone took more than 25 minutes; the engine waits up to 60.

## Files

| file | purpose |
|---|---|
| `engine.sh` | the engine: pins, container, apps, team edits, ingest, acceleration wait, field report, detections, `engine.json` |
| `docker-compose.yml` | the pinned Splunk container, localhost-only ports, memory cap |
| `pins.env`, `fetch.sh` | pinned image, ESCU release and public CIM (URLs, sha256), the Splunkbase list; downloader for the public packages |
| `modes` | `addons`, then `noaddons` |
| `select_escu.py`, `splconf.py` | builds `escu_selected.json` from the released app: selection rule, exclusions with reasons, support searches, data models |
| `escu_selected.json` | the selected detections and support searches with their schedules, and every exclusion with its reason |
| `escu_local_macros.conf` | the data-source macro edits, installed as `DA-ESS-ContentUpdate/local/macros.conf` |
| `addon_inputs.py` | delivers the night the way each add-on's input does (see "Ingest") |
| `splunk_detections.py` | enables the saved searches, replays the scheduler, maps result rows to events, writes `alerts.jsonl`, `alerts_hunting.jsonl`, `detections.json` |
| `extraction.py` | events per sourcetype and coverage of the fields detections test, as Splunk extracts them at search time |
