# Elastic engine

This engine answers one question: if a security team sets up Elastic Security for these five log sources the normal way, with Elastic's own integrations and Elastic's prebuilt detection rules left as shipped, what do those rules catch in a SimpleEvents night, and how much noise do they raise?

"The normal way" means: Fleet installs the integrations, the Detection Engine installs the prebuilt rules, the team turns on every rule that fits its data, and Kibana's detection engine runs each rule on its own schedule. Nothing here writes, rewrites or tunes a rule, and no dashboards, cases, actions or custom detections are set up. Everything that is our own code and not vendor behaviour is listed in [What is ours](#what-is-ours).

It has two modes:

| mode | what runs | status |
|---|---|---|
| `kibana` (default) | Elasticsearch and Kibana 8.17.0; Kibana's detection engine runs every rule over the night with a manual run | the headline |
| `emulated` | our own KQL translator runs `query` and `eql` rules once over the whole night, with no scheduler | fallback only, for a cluster without Kibana; not the vendor's engine |

## How the `kibana` mode works

1. **Stack** (`stack.sh`, `docker-compose.yml`). Official Elasticsearch and Kibana images at 8.17.0. Security is on, both ports are bound to 127.0.0.1, the `elastic` password comes from `ES_PASSWORD` only and is never printed. Kibana uses the Basic licence that a self-managed install starts with. Machine learning is off.
2. **Integrations** (`setup.py install`). Fleet installs the pinned `aws`, `okta`, `gcp`, `github` and `google_workspace` packages from the pinned archives (`POST /api/fleet/epm/packages`, the upload path Elastic documents for air-gapped installs). Fleet creates the ingest pipelines, index templates and everything else in the package. `engine.sh` checks each archive's sha256 against `pins.env` first, so these are the same bytes the registry serves.
3. **Prebuilt rules** (`setup.py install`). Fleet installs the pinned `security_detection_engine` package the same way, and Kibana runs with `xpack.securitySolution.prebuiltRulesPackageVersion` set to the pin, so it does not swap in a newer release. Then the Detection Engine API that the "Install all" button calls installs every prebuilt rule. On a Basic licence Kibana refuses the 74 `machine_learning` rules; every other rule (1,345) installs. Rules install disabled.
4. **Records** (`ingest.py --fleet`). Each record goes to its integration's data stream (`logs-<dataset>-default`) the way that integration's input hands it to the ingest pipeline: the record as a JSON string in `message`, one document per record (per Workspace activity entry), plus the fields Elastic Agent adds. The table of inputs is under [Input reshaping](#input-reshaping). The package pipelines and Fleet's final pipeline do all the parsing.
5. **History.** Before the night, 15 days of ordinary activity for the same fictional company go in the same way (see [History for new_terms rules](#history-for-new_terms-rules)).
6. **Enable** (`setup.py enable`). Every installed prebuilt rule whose index patterns match one of the five sources' data streams, or whose related integrations name one of the five packages, is enabled with the bulk action API. That is 224 rules: 136 `query`, 39 `new_terms`, 31 `eql`, 12 `threshold`, 6 `threat_match`. Not one setting of any rule is changed. The 5 `machine_learning` rules for these sources are not run: they need anomaly detection jobs trained on weeks of data and a Platinum licence. Rules are enabled only after the records are in, so their live schedule never sees the replayed records as new.
7. **Manual run** (`detect.py`). The night is in the past, so the rules cannot see it on their live schedule. Kibana 8.17 has "Manual run" (beta) for exactly this: the backfill API of the alerting framework (`POST /internal/alerting/rules/backfill/_schedule`, what the Security UI's Manual run button calls). For each enabled rule, Kibana splits the night into one execution per rule interval and runs each one as the scheduled run at that time would have run: with the rule's own lookback (`from`), `max_signals`, exceptions, severity and risk overrides, suppression, and for `new_terms` rules the history window, all relative to that execution's time. Kibana documents one difference from scheduled runs: actions (notifications) do not fire. The run covers 2026-10-25T00:00:00Z to 2026-11-01T00:00:00Z, the night's first and last record rounded out to the hour. Kibana runs the executions of one manual run one after another, so a rule's range is split into consecutive manual runs of at most 1,008 executions each; the boundaries fall on the rule's own interval, so the execution times are the same as for one manual run.
8. **Results** (`detect.py`). The outcome of every execution, with error and warning messages, comes from Kibana's event log. The alerts come from `.alerts-security.alerts-default`. Each alert's source events are its ancestors (`kibana.alert.ancestors`); an EQL sequence alert takes the events of its whole group. Each source document's `event.original` gives the original record and, through `../eventids.py`, its event id. The level is the alert's `kibana.alert.severity`.

Alerts from **building-block rules** (18 of the 224, for example "First Occurrence of IP Address For GitHub User") are hidden from the Alerts page by default and exist to feed other rules. They are written to `building_block_alerts.jsonl` and left out of `alerts.jsonl`, so the score counts only what an analyst sees by default.

### What is ours

| part | ours or Elastic's | effect on detection |
|---|---|---|
| Elasticsearch, Kibana, Fleet, ingest pipelines, index templates, prebuilt rules, detection engine, manual run | Elastic's, unchanged | this is what is measured |
| choosing which rules to enable: index pattern or related integration covers one of the five sources, all types except `machine_learning` | ours, the rule a team would follow ("turn on the rules for our data") | defines the rule set |
| input reshaping in `ingest.py` (what Elastic Agent's input would send) | ours, read from each package's `agent/stream/*.yml.hbs` | none intended; see below |
| `preserve_original_event` tag on every record (a package option, off by default) | ours | none: it keeps `event.original`, which no prebuilt rule reads (checked over all 1,419 rules in the package); we need it to map alerts back to records |
| `event.ingested` set to `@timestamp` after indexing | ours, a replay correction | needed: see below |
| 15 days of history before the night | ours, generated by the same binary | needed by `new_terms` rules; see below |
| starting manual runs (each rule's range split into consecutive manual runs of at most 1,008 executions), reading alerts and the event log, mapping alerts to event ids | ours | none: the execution times are the rule's own, and the rest only reads |
| hiding building-block alerts | Kibana's default view | removes those alerts from the score |

**`event.ingested`.** Fleet's final pipeline stamps `event.ingested` with the time of indexing, which is today. 219 of the 224 rules use `event.ingested` as their timestamp (`timestamp_override`), so a manual run over last week would find nothing. In a live deployment `event.ingested` is the arrival time, seconds to minutes after `@timestamp`. After indexing, `ingest.py` sets `event.ingested` to `@timestamp` on every document (an update with both pipelines switched off for the update only, so nothing else changes). This assumes zero delivery delay. Rules look back at least one interval plus a margin, so a realistic delay of a few minutes would change which execution catches an event, not whether one does.

**History for new_terms rules.** A `new_terms` rule alerts on a value that did not appear in its history window (7 to 15 days before each execution). A team that has run Elastic for a while has that history. Without it, every value in the first days of the night would look new. The engine generates 15 days of ordinary activity ending where the night starts, with the same simple-events binary, the same built-in company, seed 2, no planted scenarios, and the night's source mix and daily volume:

```
simple-events generate -n <15 x the night's daily volume> --seed 2 --days 15 --end <night start> \
  --scenarios none --sources <the night's source mix> -o history.jsonl
```

The exact command is recorded in `engine.json`. The history is indexed like the night, but the manual run covers only the night, so no alert can come from a history record (any that did would be dropped and counted). Because the history has no attacks, a `new_terms` rule sees a clean baseline; this favours the rules slightly compared with a real environment, where the history may already hold the attacker.

### Input reshaping

| source | data stream | input | reshaping before the pipeline |
|---|---|---|---|
| AWS CloudTrail | `aws.cloudtrail` | aws-s3, `expand_event_list_from_field: Records` | one record per document |
| Okta System Log | `okta.system` | httpjson, array response | one record per document |
| GCP audit log | `gcp.audit` | gcp-pubsub | one LogEntry per document; the input adds `_conf.keep_json` (package default false) |
| GitHub audit log | `github.audit` | httpjson, array response | one record per document |
| Workspace login and admin | `google_workspace.login`, `.admin` | httpjson, `response.split` on `body.items`, then `body.events` with `keep_parent: true` | one document per entry of the activity's `events` list, with the parent activity kept and `events` replaced by that one entry |

Every document also carries what Elastic Agent adds with an integration policy left at its defaults: `data_stream.type`, `data_stream.dataset`, `data_stream.namespace`, `event.dataset`, and the input's default `tags` from the data stream manifest (for example `forwarded` and `aws-cloudtrail`).

## Results on the pinned night

Produced by `eval/siem/elastic/run-elastic.sh` (with `KEEP=1`, `ES_DATA_DIR` and `KIBANA_HOME_DIR` set because the test host's docker disk is slow; neither changes what runs). Scored by the unchanged `score.py`; the full report is the run's `siem.md`. Inputs, as recorded in the run's `siem.json`:

- simple-events built from this tree, version `0.0.0-20261124075508-cc85ac79cef8+dirty`, binary sha256 `ad616df455cf6cee04f64931a06903968b000ea1273b78324d823a4a3811a8f2`
- night: `simple-events generate -n 20000 --seed 1 --end 2026-11-01T00:00:00Z --sources aws=0.4,gcp=0.2,okta=0.2,github=0.1,workspace=0.1`, events sha256 `c3275501d2ba102a5147ee7adcf935e8c9db88c16bec90b0eb8e597ede65cf66`, truth sha256 `6fbe3712014e4a578bbad077f9130262f0bb47d14eaae78e5c1074ca229658dc`
- history: `simple-events generate -n 42921 --seed 2 --days 15 --end 2026-10-25T00:00:00Z --scenarios none --sources aws=0.409,gcp=0.196,github=0.098,okta=0.194,workspace=0.103`
- Elasticsearch and Kibana 8.17.0, packages and rules as pinned (`pinned: true`); AMD Ryzen 7 8845HS, 16 logical CPUs, 28 GB RAM

The night has 20,000 distinct events, 22 detection scenarios (66 incidents) and 13 benign attribution scenarios.

**Detection and noise, cumulative by minimum level** (from the run's `siem.md`):

| min level | scenarios | incidents | benign scenarios alerted | baseline FP events | FP alerts | scenarios on labelled event |
|---|---|---|---|---|---|---|
| low | 14/22 | 40/66 | 7/13 | 160 (0.8%) | 163 | 13/22 |
| medium | 10/22 | 30/66 | 2/13 | 117 (0.6%) | 117 | 10/22 |
| high | 0/22 | 0/66 | 0/13 | 0 | 0 | 0/22 |

Elastic rules have no `informational` level, and no high or critical rule alerted.

**Per level, not cumulative:**

| level | alerts | TP alerts | baseline FP alerts | benign-scenario alerts | precision |
|---|---|---|---|---|---|
| low | 127 | 13 | 46 | 68 | 0.10 |
| medium | 158 | 33 | 117 | 8 | 0.21 |

61 of the 68 low benign-scenario alerts are "AWS EC2 Security Group Configuration Change", one per rule change in the `change_burst` control (61 changes to one security group in a minute). The rule has no suppression configured, so Kibana raises one alert per event, as it would for a real team.

**Engine record** (from `engine.json` of the run): 224 rules enabled, 361,425 rule executions, 357,057 succeeded and 4,368 failed. All failures come from 4 rules that fail on every execution, as they would for any team without that data: three Workspace Drive and group rules whose EQL names fields no data stream here maps, and "Rapid7 Threat Command CVEs Correlation", whose threat-intelligence index does not exist. 29 rules alerted: 285 alerts shown, plus 79 building-block alerts that are not scored. No alert came from a history record. Wall time: install 103 s, history 1 s, ingest 38 s, enable 13 s, manual runs 6,967 s (3 Kibana nodes); stack start not included.

One manual step in this run: "External Alerts" (interval 1 minute, 10,080 executions) was still running alone after the other 223 rules had finished, because one manual run executes serially. Its remaining 7,765 executions were rescheduled as 20 consecutive manual runs covering the same execution times, and finished in about 5 minutes. `detect.py` now does this split itself (at most 1,008 executions per manual run). No record in the night has `event.kind: alert`, the only thing that rule matches, so it cannot alert here either way.

### Per scenario

Caught, and whether for the right reason ("labelled" means the alert is on the event that carries the scenario's detection label):

| scenario | incidents | rule (level) | right reason? |
|---|---|---|---|
| `cloudtrail_logging_disabled` | 3/3 | AWS CloudTrail Log Suspended, AWS CloudTrail Log Deleted (medium) | yes, the specific API calls |
| `root_account_used` | 3/3 | AWS Management Console Root Login (medium) | yes |
| `s3_bucket_made_public` | 3/3 | AWS S3 Bucket Policy Added to Share with External Account (medium) | yes: a policy that allows a principal outside the account; `Principal: "*"` is that case |
| `gcp_logging_sink_deleted` | 3/3 | GCP Logging Sink Deletion (medium) | yes |
| `gcp_service_account_key_created` | 3/3 | GCP Service Account Key Creation (low) | yes |
| `gcp_firewall_open_to_world` | 3/3 | GCP Firewall Rule Creation (low) | **generic**: it matches every firewall insert, open to the world or not (3 baseline FP alerts) |
| `gcs_bucket_made_public` | 3/3 | GCP Storage Bucket Permissions Modification (medium) | **generic**: every `storage.setIamPermissions`, including the platform's own remediation (3 benign alerts) and 3 baseline changes |
| `github_protected_branch_destroyed` | 3/3 | GitHub Protected Branch Settings Changed (medium) | mostly: any protected-branch change (5 baseline FP alerts), of which removal is one |
| `github_offboarded_repo_destroyed` | 3/3 | GitHub Repository Deleted (medium) | **generic** for this scenario: it sees the deletion, not that the account belongs to someone offboarded |
| `okta_admin_role_granted` | 3/3 | Administrator Role Assigned to an Okta User (medium) | yes |
| `okta_mfa_factor_reset` | 3/3 | Attempt to Reset MFA Factors for an Okta User Account, MFA Deactivation with no Re-Activation for Okta User Account (low) | yes |
| `okta_suspicious_session` | 3/3 | New Okta Authentication Behavior Detected (medium), on the labelled sign-in in all 3 | yes: it reads Okta's own risk behaviours in `debugContext.debugData`, which the record carries |
| `story_okta_admin_then_aws_admin` | 3/3 | Administrator Role Assigned to an Okta User (medium) | the Okta half only; the AWS half (new IAM user, AdministratorAccess, access key) is missed, as in `iam_privilege_escalation` |
| `break_glass_used` | 1/3 | AWS STS Role Assumption by User (low, `new_terms`), on the AssumeRole event, never on the labelled policy attachment | **generic**: first time this user assumed this role |

`scoring.json` lists the four Elastic rule titles above under `generic_rules`, so the report counts those catches as caught but not as caught for the specific behaviour: 10 of 22 at low and above.

Missed, with the reason (A: no rule exists in the pinned release; B: our data differs from the real vendor log; C: harness bug; D: needs normalisation that normal setups add; E: a rule exists but does not cover this variant):

| scenario | class | why |
|---|---|---|
| `clickops_managed_resource` | E | The only prebuilt rule for new ingress rules, "Insecure AWS EC2 VPC Security Group Ingress Rule Added", tests `aws.cloudtrail.flattened.request_parameters.cidrIp` and `.fromPort`, the top-level `CidrIp`/`FromPort` request parameters. The console (and any IPv6 or multi-rule call) sends `IpPermissions` instead, so CloudTrail logs `requestParameters.ipPermissions.items[].ipRanges.items[].cidrIp`, which the rule does not read. AWS documents both forms: [AuthorizeSecurityGroupIngress](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html) ("To specify multiple rules and descriptions for the rules, use IP permissions instead"). The broader "AWS EC2 Security Group Configuration Change" lists other security group actions but not `AuthorizeSecurityGroupIngress`. The "Terraform-managed" part has no rule at all (A). |
| `iam_privilege_escalation` | A | No rule in the release alerts on `CreateUser` by an IAM user, on `AttachUserPolicy` of `AdministratorAccess` (the one `AttachUserPolicy` rule looks only for `AWSCompromisedKeyQuarantine`), or on `CreateAccessKey`. |
| `break_glass_used` (the labelled attachment, 3 of 3) | E | "AWS IAM Customer-Managed Policy Attached to Role by Rare User" excludes AWS managed policies (`not ...policyArn: arn:aws:iam::aws:policy*`), and `AdministratorAccess` is one. |
| `offboarded_user_active` | A | Knowing that a key belongs to someone who left needs HR or identity-provider context; no rule has it. |
| `story_offboarded_still_active` | A | Same, for both halves (the Okta deactivation and the later AWS key use). |
| `okta_user_deactivated` | A | No rule for `user.lifecycle.deactivate` (the release has rules for deactivating Okta policies, network zones and applications, not users). A notable change, not an attack. |
| `github_oauth_app_created` | A | No rule for `oauth_application.create`. Only the building-block rule "First Occurrence of IP Address For GitHub User" fired, which is hidden by default and not specific. |
| `workspace_offboarded_login` | A | No rule in the release reads Workspace login events (the only rule on `google_workspace.login` is "Google Workspace 2SV Policy Disabled"). |
| `workspace_suspicious_login` | A | Same. |

No miss was classified B, C or D. For the four sources Elastic covers with rules here, the misses are rules that do not exist (A) or do not cover the variant (E).

### Compared with the old emulation

The `emulated` fallback, on an earlier generator build, caught 13 of 22 scenarios at low and above, with 68 baseline FP events. That run is no longer kept in `eval/results/`; `siem_elastic.md` there now holds the detection engine run described above. It was not rerun for this build, so the two are not strictly comparable. The real engine catches the same 13 plus one incident of `break_glass_used`, through a `new_terms` rule the emulation skipped, and raises more noise (160 baseline FP events), mostly from `new_terms` rules such as "First Time Seen AWS Secret Value Accessed in Secrets Manager" (48 FP alerts).

## Deviations from a normal team's setup

These remain, and each is stated where it matters above:

1. The records are replayed, not live: `event.ingested` is set to `@timestamp`, and the rules see the night through a manual run instead of their live schedule. Kibana documents that manual runs do not fire actions; nothing else is documented as different.
2. 15 days of synthetic, attack-free history stand in for the team's real history.
3. Elastic Agent is not running; `ingest.py` reproduces what its inputs send (input table above). The `preserve_original_event` option is turned on so alerts can be traced back; no rule reads `event.original`.
4. Basic licence and machine learning off: the 5 `machine_learning` rules for these sources (Rare AWS Error Code, Spike in AWS Error Messages, Unusual AWS Command for a User, Unusual City For an AWS Command, Unusual Country For an AWS Command) are not run. A Platinum team with trained jobs could see more.
5. No threat intelligence integration, so the `threat_match` rules have nothing to match.
6. Building-block alerts are left out of the score, as the Alerts page hides them by default.
7. Two extra Kibana nodes with the `background_tasks` role run the manual runs faster; this does not change any rule.

## Outputs

In the run directory (`$WORK/runs/elastic`):

| file | content |
|---|---|
| `alerts.jsonl` | `{alert, rule, rule_id, level, event_id}` per alert and source event; read by `../score.py` |
| `building_block_alerts.jsonl` | the same for building-block alerts, which are not scored |
| `engine.json` | versions, each step's command and wall time, the night window, the history command, ingest counts and pipeline errors, setup counts, and per rule: type, interval, lookback, `max_signals`, executions by outcome, error and warning messages, alert count |
| `setup.json` | installed package versions, prebuilt install summary and errors, the enabled rules with their settings |
| `ingest.json`, `ingest-history.json` | per data stream: records, documents, indexed, duplicates dropped by the pipeline's fingerprint `_id`, bulk rejections, pipeline errors with samples |
| `detect.json` | the manual run, per rule execution records, alert counts and how alerts were mapped |

## How to run

You need Docker with the compose plugin, Python 3 (standard library only), curl, Go (to build simple-events), and about 6 GB of free memory (Elasticsearch 2.5 GB, Kibana 1 GB, plus 1 GB for each extra Kibana worker). One command does everything: start the stack, fetch the pinned packages if missing, build simple-events from this tree, generate the pinned night, run the engine, score, and remove the stack.

**Runtime:** about 2 hours on a 16-thread laptop with two extra Kibana nodes, almost all of it Kibana executing about 361,000 rule runs (about 57 per second); plus the stack start, which takes a few minutes on a fast disk.

```
eval/siem/elastic/run-elastic.sh
```

It runs `eval/siem/run.sh` with `ENGINES=elastic`, so the night is the pinned one in `run.sh`, and the scores come from the unchanged `score.py`. Results go to `$WORK/results/siem.{json,md}` unless `OUT_DIR` is set.

| variable | meaning |
|---|---|
| `ES_PASSWORD` | password of the `elastic` user. Default: a random one for this run, kept in memory only. It is passed to curl on stdin and in an HTTP header, never on a command line or in any output |
| `KEEP=1` | leave the stack running afterwards; remove it later with `ES_PASSWORD=... eval/siem/elastic/stack.sh down` |
| `ES_URL`, `KIBANA_URL` | use a running stack instead of starting one |
| `KIBANA_WORKERS` | extra Kibana nodes with only the `background_tasks` role (default 2). They share the manual-run work; Elastic documents this role for scaling alerting. With none, the manual runs take about three times longer |
| `ES_PORT`, `KIBANA_PORT`, `SEEVAL_PROJECT` | host ports (default 19200 and 15601, both on 127.0.0.1) and the compose project and container name prefix (default `seeval-elastic`), so the stack never collides with another one |
| `ELASTIC_PKG_DIR` | where the pinned package archives are (default `~/.cache/simple-events/elastic-packages`) |
| `ELASTIC_HISTORY` | a history file to use instead of generating one; `none` for no history |
| `NIGHT_START`, `NIGHT_END` | the manual run range, if not the night's own |
| `ES_DATA_DIR`, `KIBANA_HOME_DIR` | only for a host whose docker storage disk is slow: put the Elasticsearch data on another disk, and serve Kibana's JavaScript from an extracted official Kibana 8.17.0 tarball (`stack.sh` checks its version) |
| `SIEM_ALLOW_UNPINNED=1` | run with other versions; the results then record `pinned: false` |

The engine alone, against a running stack: `ENGINES=elastic eval/siem/run.sh` with `ES_URL`, `KIBANA_URL`, `ES_PASSWORD` and `ELASTIC_PKG_DIR` set. Without them it reports itself as skipped (exit 3). The engine talks only to `ES_URL` and `KIBANA_URL`; `run-elastic.sh` downloads missing archives from the Elastic Package Registry, and nothing else uses the network.

### Pinned inputs

The pins are in `pins.env`. `engine.sh` checks the Elasticsearch and Kibana versions and each archive's sha256, and refuses to run on a mismatch unless `SIEM_ALLOW_UNPINNED=1`.

| input | pin |
|---|---|
| Elasticsearch and Kibana | 8.17.0 |
| `aws` package | 2.45.2 |
| `okta` package | 3.4.2 |
| `gcp` package | 2.47.2 |
| `github` package | 2.14.0 |
| `google_workspace` package | 2.31.0 |
| `security_detection_engine` (prebuilt rules) | 8.17.14, the release the registry offers for Kibana 8.17.0 |

## The `emulated` fallback

`ELASTIC_MODE=emulated` (or `engine.sh ... emulated`) needs only Elasticsearch. `ingest.py` without `--fleet` installs the package pipelines and index templates itself, and `rules.py` runs `query` and `eql` rules once over the whole night with our own KQL to query DSL translation. It skips `new_terms`, `threshold`, `threat_match`, `machine_learning` and `esql` rules, and has no scheduler, lookback, `max_signals`, suppression or severity overrides. Its numbers are not Elastic's detection engine and must not be quoted as such.

## Caveats

- **Licence of the inputs.** The integration packages, the prebuilt rules, Elasticsearch and Kibana are Elastic's, under the Elastic License 2.0. This folder contains no copy of them.
- **Basic licence.** A self-managed stack starts on Basic. Every rule type used here runs on Basic. `machine_learning` rules need Platinum and are not run (listed in `engine.json`).
- **Manual run is beta in 8.17.** Kibana documents a known issue: a manual run of a custom query rule with suppression may overcount suppressed alerts. None of the 224 rules has suppression configured, so it does not apply here.
- **Threat intelligence.** The `threat_match` rules match events against indicator indices (`logs-ti_*`). This stack has no threat intelligence integration, so they cannot match; their executions fail or find nothing, as for a team without one.
- **Rules for data this night does not have.** Rules written for other Workspace data streams (Drive, groups) or other datasets fail with an unknown-field or missing-index error, as they would for a team without those streams. Those errors are listed per rule in `engine.json`.
- **Kibana's own default rule.** Installing prebuilt rules also enables "Endpoint Security (Elastic Defend)", as Kibana always does. It is not one of the 224 and its index has no data here.
