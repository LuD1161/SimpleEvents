# pySigma engine

This engine answers: if a security team takes the public Sigma rules for these five log sources and deploys them the usual way, what do the rules catch? "The usual way" means: convert the rules with `sigma-cli` and the official backend for the team's SIEM, using the processing pipelines that ship with that backend, then run the converted searches in the SIEM over vendor logs that the vendor's own integration has parsed.

It is the normal-deployment counterpart of the Zircolite engine in [`../sigma/`](../README.md#the-sigma-modes). Zircolite runs the rules over the raw JSON records with a field mapping this harness builds. Here nothing is built:
- no rule is edited;
- no field mapping is added;
- the SIEM parses the logs with its own published integration.

Where a rule and the parsed data disagree on a field name, the rule does not match, and that is recorded as a finding.

## Results

### v0.4.1 run (2026-12-22 UTC)

Released binary v0.4.1 (sha256 `1c178916f191...`), harness and engine scripts at tag v0.4.1, seed 1, the same pinned rule commits and tool versions as below, `elastic` mode against a local single-node Elasticsearch 8.17.0. Events sha256 `0059e0428513...`: 20,025 events (20,000 distinct ids), 34 detection scenarios, 102 incidents, 17 benign scenarios. Result file: [`eval/results/siem_pysigma.md`](../../results/siem_pysigma.md); its `siem_pysigma.json` records every command and version.

- **0 of 34 detection scenarios, 0 of 102 incidents, 0 alerts.** All 875 converted queries ran without an error and none matched a document.
- Conversion is unchanged: 875 rules converted, the same 9 fail (7 Suzaku correlations, 2 `fieldref` rules).
- `field_presence` again shows the converted queries test 59 distinct field names, and none exists in any indexed document.
- Ingest: 0 pipeline errors; 20,011 documents indexed of 20,025 records (12 exact duplicates dropped; 2 GitHub documents rejected by the bulk API with "timed out while waiting for a dynamic mapping update"). As in the earlier run, the lost documents cannot change the result, since no tested field exists in any indexed document.
- Same night, Zircolite over the raw records: `fair` 16/34 scenarios (14/34 for the specific behaviour), 48/102 incidents; `fair-alias` 17/34 (14/34), 51/102; `default` 14/34 (14/34), 42/102.

The per-scenario cause tables below are from the earlier run and cover its 22 detection scenarios. The 12 scenarios added since (ten GCP scenarios, `revoked_key_used` and `story_aws_admin_then_gcp_sa_key`) are missed here as well; their causes are not yet classified.

### Earlier run, measured before v0.1.0 (commit cc85ac7, 2026-11-24)

This run's result files are kept in [`eval/results/history/2026-11-24-cc85ac7/`](../../results/history/2026-11-24-cc85ac7/). The rest of this section describes it.

Measured on one run of the harness, `elastic` mode, against a local single-node Elasticsearch 8.17.0:

```
export PYSIGMA_VENV=... SIGMA_DIR=... SUZAKU_DIR=... ZIRCOLITE=... ELASTIC_PKG_DIR=... ES_URL=... ES_PASSWORD=...
ENGINES="sigma sigma-pysigma" HEADLINE=sigma-pysigma/elastic eval/siem/run.sh
```

Inputs of that run, from its `meta.json`: binary built from the tree at `cc85ac79cef8` with local changes (binary sha256 `ad616df455cf...`), events sha256 `c3275501d2ba102a5147ee7adcf935e8c9db88c16bec90b0eb8e597ede65cf66`, 20,030 events, the pinned versions above. The `splunk` mode was reported as skipped in that run: no Splunk was reachable (see [Splunk mode](#splunk-mode-not-yet-measured)).

#### Conversion

From `conversion/summary.json` (the `convert` step of `engine.sh`, `$PYSIGMA_VENV/bin/python -I eval/siem/sigma-pysigma/convert.py $SIGMA_DIR $SUZAKU_DIR OUT`). Rule counts, SigmaHQ then Suzaku:

| target and pipeline | converted | failed |
|---|---|---|
| `splunk`, no pipeline (also `splunk_windows`, identical) | 118 + 757 = 875 | 2 + 7 = 9 |
| `splunk`, `splunk_cim` | 0 | 120 + 764 = 884 |
| `lucene`, no pipeline (also `ecs_windows`, `ecs_kubernetes`, `ecs_zeek_beats`, identical) | 875 | 9 |
| `esql`, no pipeline | 875 | 9 |

Why the 9 fail, the same on every target except `splunk_cim`:
- **7 Suzaku correlation rules** (5 CloudTrail, 2 Workspace) refer to their base rules by title. pySigma resolves a correlation's `rules:` entries by rule `name` or `id`, and the base rules have no `name`, so the reference cannot be resolved ("Rule 'IAM CreateUser' not found in rule collection"). This is the failure Zircolite's `default` mode shows too. Because the correlations do not load, their helper rules (`generate: false`) are not attached to anything and convert as ordinary rules.
- **2 SigmaHQ CloudTrail rules** (`AWS IAM Backdoor Users Keys`, `AWS User Login Profile Was Modified`) compare one field with another (Sigma `fieldref`). The Splunk backend reports "ORing FieldRef matching is not yet supported", the Lucene backend "can't handle field references", and ES|QL "Field reference contains expression is not supported".

The deployable artifacts hold 875 Kibana rules (874 distinct `rule_id`: two Suzaku rules titled `Failed Console Login` share one) and 875 `savedsearches.conf` stanzas.

#### Detection, `elastic` mode

**0 of 22 detection scenarios, 0 of 66 incidents, 0 alerts.** All 875 converted queries ran without an error and none matched a document. Nothing fired on the baseline either.

The reason is in `field_presence` in `engine.json`: the converted queries test 59 distinct field names, and **none of the 59 exists in any document** of the six data streams. Elastic's integrations rename the vendor fields to ECS and package fields at ingest, and the Sigma rules use the vendor names. Examples, from the pinned packages' ingest pipelines:

| rule field (converted queries testing it, from `field_presence`) | where the Elastic integration puts it |
|---|---|
| `eventName` (815), `eventSource` (776) | `event.action`, `event.provider` (`aws-2.45.2`, `data_stream/cloudtrail/elasticsearch/ingest_pipeline/default.yml`) |
| `userIdentity.type` (10) | `aws.cloudtrail.user_identity.type` |
| `eventType` (18), `displayMessage` (2) | `okta.event_type`, `okta.display_message` (`okta-3.4.2`) |
| `action` (15) | `event.action` (`github-2.14.0`, `data_stream/audit`) |
| `gcp.audit.method_name` (14) | not set at all: `gcp-2.47.2` copies `protoPayload.methodName` to `event.action` only, although its field list still defines `gcp.audit.method_name` |

The ingest step itself worked: 0 pipeline errors on 20,030 records. 23 documents were rejected by the bulk API with mapping-update timeouts ("timed out while waiting for a dynamic mapping update"), because the host was heavily loaded during the run (load average above 30 on 16 threads; the ingest step took 1,986 s instead of the usual 30 s). That loss cannot change the result: no field any rule tests exists in any of the 19,996 indexed documents.

#### Missed scenarios, by cause

Classes: A no public Sigma rule (SigmaHQ or Suzaku; Elastic's own prebuilt rules catch some of these, see `eval/results/siem_elastic.md`); B our data differs from the real vendor log; C harness; D the pipeline lacks the mapping; E variant.

| scenario | class | why |
|---|---|---|
| `break_glass_used`, `clickops_managed_resource`, `cloudtrail_logging_disabled`, `iam_privilege_escalation`, `root_account_used`, `s3_bucket_made_public`, `offboarded_user_active`, `story_offboarded_still_active`, `story_okta_admin_then_aws_admin` (CloudTrail) | D | rules exist and match these events in Zircolite `fair`; they test `eventName`, `eventSource`, `userIdentity.*`, `requestParameters.*`, which the AWS integration renames |
| `okta_admin_role_granted`, `okta_mfa_factor_reset`, `okta_suspicious_session` | D | rules test `eventType`, `securityContext.isProxy`; the Okta integration renames them to `okta.*` |
| `github_offboarded_repo_destroyed` | D | `Github Delete Action Invoked` tests `action`; the GitHub integration moves it to `event.action` |
| `workspace_suspicious_login` | D | Suzaku's Workspace rule tests Reports API parameter names; the Workspace integration maps them to `google_workspace.*` |
| `gcp_firewall_open_to_world` | D | SigmaHQ's generic `Google Cloud Firewall Modified or Deleted` tests `gcp.audit.method_name`, which the GCP integration at this version does not populate |
| `gcp_logging_sink_deleted`, `gcp_service_account_key_created`, `gcs_bucket_made_public` | A | no rule in either repository names sink deletion, service account key creation or a public bucket binding |
| `github_oauth_app_created`, `github_protected_branch_destroyed` | A | no rule names OAuth application or protected branch events |
| `okta_user_deactivated` (a notable change, not an attack) | A | no rule names user deactivation |
| `workspace_offboarded_login` | A | needs HR state (who has left); no stateless rule can express it |

No miss was traced to B, C or E in this mode. The A list is the same as the Zircolite engine's, checked with `grep -rli` over the selected rule folders for the API names (sink, CreateServiceAccountKey, SetIamPolicy, allUsers, oauth_application, protected_branch, lifecycle.deactivate): no match.

#### Compared with Zircolite

Same night, same rule commits, same harness run (the `sigma/*` rows of that run's `siem.md`):

| run | scenarios | incidents | specific behaviour | why it differs |
|---|---|---|---|---|
| `sigma-pysigma/elastic` | 0/22 | 0/66 | 0/22 | rules see Elastic's ECS field names, which they do not use |
| `sigma/fair` | 14/22 | 41/66 | 11/22 | Zircolite over the raw records, with a full-path field mapping, correlations patched to load, Workspace parameters lifted to fields |
| `sigma/fair-alias` | 15/22 | 44/66 | 11/22 | `fair` plus one alias, `protoPayload.methodName` as `gcp.audit.method_name` |
| `sigma/default` | 12/22 | 36/66 | 11/22 | Zircolite with no setup |

(The earlier figures of 14/22 and 42/66 for `fair` came from an earlier build of the generator; on this night `fair` gives 14/22 and 41/66.)

The difference is entirely where the rules meet the data:
- Zircolite reads the raw vendor records, whose field names are the ones the Sigma rules were written for. So its result is close to "the rules as written", plus the setup the `fair` mode adds.
- A team on Elastic that follows the documented path (official integration, then `sigma convert -t lucene` with the published pipelines) gets queries in vendor field names against data in ECS field names, and nothing matches. There is no published pySigma pipeline that maps CloudTrail, Okta, GitHub, GCP or Workspace fields to ECS.
- Even on raw data, the pySigma route would lose 9 of the rules Zircolite `fair` loads: the 7 Suzaku correlations (Zircolite `fair` patches them with `patch_rules.py`; `default` cannot load them either) and the 2 `fieldref` rules. On this night that matters for one alert type: `IAM Persis Chain via User and Access Key Creation` (critical, 6 true positive alerts in `fair`), and `AWS IAM Backdoor Users Keys`, which also contributes to `iam_privilege_escalation`, `root_account_used` and `story_okta_admin_then_aws_admin`. Each of those scenarios is also caught by other rules in `fair`.

#### Kibana rule import

The Elasticsearch backend writes Kibana detection rules directly (`siem_rule_ndjson`), which is the most natural deployment path for an Elastic team: import the NDJSON in Security, Rules, Import. It was evaluated from the file, not by an import into a live Kibana in this run. Each rule is a custom query rule, language Lucene, with the same query string that `run_queries.py` runs, index patterns including `logs-*`, interval 5 minutes and look-back 5 minutes. A Kibana rule runs that query as a `query_string` with `analyze_wildcard`, so over the same data streams it matches the same documents: none. Importing them would add 875 enabled rules that never fire on this data. Their schedule (`from: now-5m`) also means they would only ever see data arriving live, not a replayed historical night.

### Splunk mode, not yet measured

The `splunk` mode is built and its plumbing tested against a local stub of the Splunk export API (`check_splunk_index.py` and `run_queries.py splunk` over 50 records), but no Splunk instance with the night loaded was reachable during this work, so it has no results. It needs the Splunk engine's index (`SPLUNK_KEEP=1 ENGINES="splunk sigma-pysigma" eval/siem/run.sh`).

What it will test is different from Elastic. The Splunk engine stores the raw vendor JSON in `_raw` under the add-on sourcetypes, so field names at search time are the vendor's own (dotted paths such as `userIdentity.type`, and `events{}.name` for list members). The converted SPL uses the rules' field names with no pipeline at all. Whether Splunk extracts those fields without the vendor add-ons, and how arrays such as the Workspace `events[].parameters[]` list are named, decides the result. No number is claimed here until it is measured.

## Deviations from a normal deployment that remain

- **No pipeline for these sources.** A team in this position would write its own pySigma pipeline (field mappings to ECS or to its Splunk add-on field names). This engine does not, by design: that would be our own mapping. The 0/34 (0/22 before v0.1.0) is the out-of-the-box result, not an upper bound.
- **No scheduler.** Each query runs once over the whole night, not every 5 minutes over a look-back window. On Elastic this changes nothing (no query matches anything).
- **The night is replayed, not live.** Kibana rules as converted look back 5 minutes; a team would see these events only if they arrived live.
- **Ingest without Elastic Agent.** `../elastic/ingest.py` installs the integration pipelines and mappings and sends records as each integration's input does, without Fleet and the agent. See [`../elastic/README.md`](../elastic/README.md).
- **Suzaku's do-not-load lists** are applied to the Suzaku files only. They also name one SigmaHQ rule id (`AWS CloudTrail Important Change`), which stays loaded from SigmaHQ, since a SigmaHQ user would not apply Suzaku's lists. Zircolite `fair` drops it from both.

## What runs

1. **Selection** (`convert.py`). The same rule folders as the Zircolite engine, at the same pinned commits.
   - SigmaHQ: `rules/cloud/aws`, `rules/cloud/gcp`, `rules/identity/okta` and `rules/application/github`, 120 files. The `gcp` folder includes SigmaHQ's Google Workspace rules (`gcp/gworkspace`).
   - Suzaku: `sigma/aws/cloudtrail`, `suzaku/aws/cloudtrail`, `sigma/gcp/gworkspace` and `suzaku/gws`, 755 files after two exclusions:
     - the rules in Suzaku's own do-not-load lists (`config/aws_ignore_rule_list.txt`, `filtered_sigma_rules.txt`, `gws_ignore_rule_list.txt`): 16 files;
     - Suzaku's `sigma/` folders are copies of SigmaHQ rules. 53 of them have the id of a SigmaHQ rule already selected and are loaded once, from SigmaHQ, because a SIEM keeps one rule per id (Kibana) or per name (a `savedsearches.conf` stanza).
   - `conversion/selection.json` in the run directory lists every file selected, and every file left out with the reason.
2. **Conversion** (`convert.py`, in the pinned virtualenv). For each backend it does what `sigma convert -t <target> [-p <pipeline>]` does, rule by rule, and records `converted`, `failed` (with pySigma's error) or `no_output` for each rule. Every published pipeline of both backends is tried:

   | target | pipelines tried | result |
   |---|---|---|
   | `splunk` | none, `splunk_windows`, `splunk_cim` | `splunk_windows` gives output identical to no pipeline: it only touches Windows log sources. `splunk_cim` refuses every rule here ("Rule type not yet supported by the Splunk data model CIM pipeline"). |
   | `lucene` (Elasticsearch) | none, `ecs_windows`, `ecs_kubernetes`, `ecs_zeek_beats` | all three give output identical to no pipeline |
   | `esql` (Elasticsearch) | none | recorded for the correlation rules, since the Lucene target has no correlations |

   Neither backend ships a pipeline for AWS CloudTrail, GCP audit logs, Okta, GitHub or Google Workspace. The pySigma plugin directory (`sigma plugin list`) lists none for any SIEM either. So the configuration that runs is the one `sigma-cli` offers for these sources, `--without-pipeline`: the converted queries use the field names the rules were written with.
3. **Deployable artifacts.** The run directory also gets the files a team would load, written as `sigma-cli` writes them:
   - `conversion/savedsearches.conf` (`-t splunk -f savedsearches`);
   - `conversion/siem_rules.ndjson` (`-t lucene -f siem_rule_ndjson`): Kibana custom query rules, language Lucene, interval 5 minutes, `max_signals` 100, and the index list `sigma-cli` writes by default, which includes `logs-*`.
4. **Search** (`run_queries.py`), against a live SIEM. Each converted query runs once over the whole night.
   - **`elastic` mode.** The night is loaded with [`../elastic/ingest.py`](../elastic/README.md) through the pinned Elastic integration packages: their ingest pipelines and field mappings, as a Fleet install does. The data streams are in the namespace `sigmapysigma` (`ES_NAMESPACE`). Each query runs the way Kibana runs a custom query rule with language Lucene: a `query_string` query with `analyze_wildcard: true`, over `logs-*-sigmapysigma`. The namespace only keeps other data in a shared cluster out; the rules' own index list would also cover these data streams.
   - **`splunk` mode.** `search index=<SPLUNK_INDEX> <converted SPL>` over the index the Splunk engine ([`../splunk/`](../splunk/README.md)) fills through SimpleEvents' own HEC output, under the sourcetypes the vendor add-ons document. Before any query runs, `check_splunk_index.py` checks that the index holds exactly the event ids of this night. If the index is empty or holds another night, the mode is reported as skipped.
   - Not reproduced: schedules and lookback windows, Kibana's per-run alert cap, Splunk alert throttling. Every matching event is one alert at the rule's Sigma level.
   - Each alert's event id comes from the stored original record (`event.original` in Elasticsearch, `_raw` in Splunk) through `../eventids.py`, never from the labels.
   - **Field presence** (`elastic` mode). For every field name the converted queries test, the number of documents in the data streams that have that field. This is the direct evidence for why a rule cannot match.

## Outputs

In the run directory (`$WORK/runs/sigma-pysigma/<mode>`):

| file | content |
|---|---|
| `alerts.jsonl` | `{alert, rule, rule_id, repo, level, event_id}` per alert and event, the contract `score.py` reads |
| `conversion/<target>__<pipeline>.json` | per rule: repo, path, id, title, level, status, and the queries or the error |
| `conversion/summary.json` | converted, failed and no-output counts per backend, pipeline and repo |
| `conversion/selection.json` | the selected files, and the files left out with the reason |
| `conversion/savedsearches.conf`, `conversion/siem_rules.ndjson` | the deployable artifacts |
| `queries.json` | per rule: hits and seconds; query errors; field presence (`elastic`) |
| `ingest.json` (`elastic`), `index_check.json` (`splunk`) | what was loaded, or what the index holds |
| `engine.json` | versions, each step's command and wall time, conversion summary, query summary, field presence; `siem.json` includes it |

## How to run

```
eval/siem/sigma-pysigma/fetch.sh DIR          # once: venv with the pinned packages, rule checkouts; prints the exports
export PYSIGMA_VENV=DIR/venv SIGMA_DIR=DIR/sigma SUZAKU_DIR=DIR/suzaku-rules
# elastic mode: any Elasticsearch 8.17.0 (eval/siem/elastic/docker-compose.yml starts one) and the package archives
export ES_URL=http://127.0.0.1:9200 ES_PASSWORD=... ELASTIC_PKG_DIR=/path/to/packages
ENGINES="sigma sigma-pysigma" eval/siem/run.sh
```

For `splunk` mode, the Splunk engine must fill its index first and keep it: `SPLUNK_KEEP=1 ENGINES="splunk sigma-pysigma" eval/siem/run.sh`, with `SPLUNK_URL` (default `https://127.0.0.1:18089`) and `SPLUNK_PASSWORD` set. `run.sh` runs engines in the order given in `ENGINES`. Without `ENGINES` it runs them in folder order, and `sigma-pysigma` comes before `splunk`, so on a fresh container the `splunk` mode is skipped.

| variable | meaning |
|---|---|
| `PYSIGMA_VENV` | virtualenv with `requirements.txt` installed |
| `SIGMA_DIR`, `SUZAKU_DIR` | rule checkouts at the pinned commits |
| `ES_URL`, `ES_USER`, `ES_PASSWORD`, `ES_INSECURE=1` | Elasticsearch; `ES_USER` defaults to `elastic` |
| `ELASTIC_PKG_DIR` | the package archives pinned in `../elastic/pins.env` |
| `ES_NAMESPACE`, `ES_KEEP=1` | data stream namespace (default `sigmapysigma`); keep the data streams after the run |
| `SPLUNK_URL`, `SPLUNK_USER`, `SPLUNK_PASSWORD`, `SPLUNK_INDEX` | Splunk management API, user (default `admin`), password, and the filled index (default `simple_events_eval`) |
| `SIEM_ALLOW_UNPINNED=1` | run with other versions; the results then record `pinned: false` |

Credentials are read from the environment only. They go to curl on stdin and to the Python helpers in their environment, and are never printed or written to any output. The engine makes no network requests except to the SIEM. `fetch.sh` is the only script that downloads anything, and only when you run it.

### Pinned inputs

`pins.env` and `requirements.txt`. `engine.sh` checks every version and commit, and that the rule checkouts have no local changes, and refuses to run on a mismatch unless `SIEM_ALLOW_UNPINNED=1`.

| input | pin |
|---|---|
| sigma-cli | 3.1.0 |
| pySigma | 1.5.1 |
| pySigma-backend-splunk | 2.1.0 |
| pySigma-backend-elasticsearch | 2.1.1 |
| other Python packages | exact versions and sha256 hashes in `requirements.txt` |
| SigmaHQ rules | commit `7228cccddc63a771924ab585e072f4fbb63690fb` (as `../sigma/`) |
| Suzaku rules | commit `59e6191bdcc009290a6466a7cb3f3f10121ef7f2` (as `../sigma/`) |
| Elasticsearch and integration packages | `../elastic/pins.env` |
| Splunk | `../splunk/pins.env` |

sigma-cli 4.0.1 is newer, but it needs pySigma 2.x, and neither backend supports pySigma 2.x at these versions. 3.1.0 is the newest sigma-cli that installs together with both backends (`uv pip install --dry-run sigma-cli==4.0.1 pysigma-backend-splunk pysigma-backend-elasticsearch` reports the conflict).

## Files

| file | purpose |
|---|---|
| `engine.sh` | the engine: pins, conversion, ingest or index check, queries, `engine.json` |
| `modes` | `elastic`, then `splunk` |
| `pins.env`, `requirements.txt`, `fetch.sh` | pinned versions, the hashed package lock, and the optional downloader |
| `convert.py` | rule selection and conversion with every published pipeline; writes the deployable artifacts |
| `run_queries.py` | runs the converted queries in Elasticsearch or Splunk and writes `alerts.jsonl` |
| `check_splunk_index.py` | checks that the Splunk index holds exactly this night |
