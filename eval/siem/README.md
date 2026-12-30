# SIEM evaluation harness

This harness answers one question: if you point public detection content at a week of SimpleEvents logs, what does it catch, and how much noise does it raise? It runs detection engines over one pinned generated night, then scores their alerts against the labels the generator writes. A run writes `siem.json` and `siem.md` to `OUT_DIR`. The committed results are `eval/results/siem.md` (Zircolite), `eval/results/siem_elastic.md` (Elastic) and `eval/results/siem_pysigma.md` (pySigma, with the Zircolite modes on the same night), each with its `.json`.

SimpleEvents itself emits only vendor-native records: CloudTrail, GCP audit log, Okta System Log, GitHub audit log and Workspace Reports API records. It has no SIEM-specific output and never will. Everything a SIEM needs on top of that lives here, as test and benchmark glue: parsers, field-mapping configs, rule patches and alert conversion. Nothing in this folder ships in the tool.

Engines present today:

| engine | what runs | modes |
|---|---|---|
| `sigma/` | SigmaHQ and Suzaku Sigma rules in Zircolite, statelessly, plus Suzaku's correlation rules | `fair` (headline), `fair-alias`, `default` |
| `elastic/` | Elastic's integrations installed through Fleet, then Elastic's prebuilt rules run by Kibana 8.17's detection engine as Manual runs over the night ([elastic/README.md](elastic/README.md)) | `kibana` (headline), `emulated` (fallback without Kibana, our own query translator; not Elastic's engine). `ELASTIC_MODE` chooses |
| `sigma-pysigma/` | SigmaHQ and Suzaku rules converted with sigma-cli and the official backends, run in a live SIEM ([sigma-pysigma/README.md](sigma-pysigma/README.md)) | `elastic`, `splunk` |
| `splunk/` | Splunk Enterprise 9.4.1 with CIM, the vendor add-ons and ESCU 6.11.1; 125 ESCU detections run as scheduled searches with their full SPL ([splunk/README.md](splunk/README.md)) | `addons` (headline; needs add-on files from Splunkbase), `noaddons` |

The Elastic engine needs Elasticsearch and Kibana; `elastic/run-elastic.sh` starts both, runs the engine and removes them again. The pySigma engine needs a virtualenv with its pinned packages and, per mode, Elasticsearch or the Splunk engine's filled index. The Splunk engine needs Docker, an ESCU download, and a password and HEC token for its container. Without these each engine is reported as skipped. Other engines (for example Wazuh) plug in through the same interface. See [Adding an engine](#adding-an-engine).

## What it measures

The data comes from one fixed command (seed 1, 20,000 events requested, five sources):

```
simple-events generate --scenarios all -n 20000 --seed 1 --end 2026-11-01T00:00:00Z \
  --sources aws=0.4,gcp=0.2,okta=0.2,github=0.1,workspace=0.1 --labels truth.jsonl > events.jsonl
```

With the v0.4.1 release this gives 20,025 events (20,000 distinct ids) over 7 days for a synthetic 16-person company. Most are ordinary activity (the baseline). 491 come from 51 planted scenarios. Of those, 34 should raise a detection (102 incidents, an incident being one planted occurrence). The other 17 are attribution-only scenarios that should not alert. The labels also hold 10 "no event" labels for planted changes that left no audit record; they are not scored. Runs before v0.1.0 had 22 detection scenarios (66 incidents) and 13 attribution-only scenarios.

For each engine and mode, the harness reports:
- **Recall:** detection scenarios and incidents caught.
- **False positives:** noise on the baseline.
- **Precision:** per severity level.

## How to run

You need Go, Python 3 (standard library only), and local copies of the engine's pinned inputs. The harness makes no network requests at run time.

```
export ZIRCOLITE=/path/to/Zircolite-4.8.0-linux-x64/Zircolite
export SIGMA_DIR=/path/to/sigma
export SUZAKU_DIR=/path/to/suzaku-rules
eval/siem/run.sh
```

`run.sh` does the following:
1. Builds the binary from this tree (`go build -o $WORK/simple-events ./cmd/simple-events`).
2. Generates the pinned night and saves `simple-events scenarios`.
3. Runs every `eval/siem/<engine>/engine.sh` once per mode.
4. Scores all runs with `score.py`.

Knobs (environment variables):

| variable | effect |
|---|---|
| `SIMPLE_EVENTS_BIN=/path` | use a prebuilt binary instead of building the tree (for example, when the tree is mid-change) |
| `ENGINES="sigma"` | run only these engine folders (default: every folder with an `engine.sh`) |
| `HEADLINE=sigma/fair` | the run listed first in the report |
| `WORK=/dir` | keep intermediate files (events, labels, raw engine output) there; the default is a fresh temporary directory |
| `OUT_DIR=eval/results` | where `siem.json` and `siem.md` go |
| `SIEM_ALLOW_UNPINNED=1` | let an engine run with versions other than its pins; the results then record `pinned: false` |

The engines refuse to run unless `SIMPLE_EVENTS_EVAL=1` is set. `run.sh` sets it, as the other harnesses under `eval/` do, so the harness never runs by accident as part of ordinary tests.

**Runtime:** about 10 seconds end to end for the Sigma engine on a 16-thread laptop (AMD Ryzen 7 8845HS). The Elastic engine takes about 2 hours, almost all of it Kibana executing about 361,000 rule runs (`harness seconds` 7,124 in `eval/results/siem_elastic.md`). The Splunk engine took 852 seconds for mode `noaddons` ([splunk/README.md](splunk/README.md)). The Sigma engine's pieces:
- Build: about 1 s.
- Generation: under 1 s.
- Zircolite: about 2.5 s per mode, plus 0.4 s for the Workspace run.
- Scoring: under 1 s.

Every result file records its own wall time and per-step timings.

The Splunk engine's headline mode, `addons`, has not run yet: it needs add-on files that Splunkbase serves only after a login, placed in `SPLUNK_ADDONS_DIR`. Mode `noaddons` has run, as a proof that the pipeline works end to end, not as a measurement of ESCU; its figures and the command that produced them are in [splunk/README.md](splunk/README.md). Earlier Splunk figures came from an engine that ran only the first pipe of each search; they are withdrawn and must not be quoted. That run was deleted; the first run of mode `addons` will write `eval/results/siem_splunk.md`.

### Obtaining the Sigma engine's inputs at the pinned versions

The pins are in `sigma/pins.env`.

| input | pin | where |
|---|---|---|
| Zircolite | release 4.8.0; archive sha256 for linux x64 `fc5af2d9437ae4abfa30d6711344c483c717e6ec605f491c10ab2534c9947463` | `https://github.com/wagga40/Zircolite/releases/tag/v4.8.0` |
| SigmaHQ rules | commit `7228cccddc63a771924ab585e072f4fbb63690fb` | `https://github.com/SigmaHQ/sigma` |
| Suzaku rules | commit `59e6191bdcc009290a6466a7cb3f3f10121ef7f2` | `https://github.com/Yamato-Security/suzaku-rules` |

To fetch them by hand:

```
curl -LO https://github.com/wagga40/Zircolite/releases/download/v4.8.0/Zircolite-4.8.0-linux-x64.zip
sha256sum Zircolite-4.8.0-linux-x64.zip        # must match the pin above
unzip Zircolite-4.8.0-linux-x64.zip            # ZIRCOLITE=.../Zircolite-4.8.0-linux-x64/Zircolite
git clone https://github.com/SigmaHQ/sigma && git -C sigma checkout 7228cccddc63a771924ab585e072f4fbb63690fb
git clone https://github.com/Yamato-Security/suzaku-rules && git -C suzaku-rules checkout 59e6191bdcc009290a6466a7cb3f3f10121ef7f2
```

Or run `eval/siem/sigma/fetch.sh DIR`. It does the same, verifies the checksum, and prints the three `export` lines. It is the only script here that uses the network, and only when you run it.

`engine.sh` checks the Zircolite version and both commits, and refuses to run if a checkout has local changes. Keep `config/` next to the Zircolite binary, as in the release archive: the engine builds its config from the shipped `config/config.yaml`.

## The Sigma modes

**`default`** is what you get by pointing Zircolite at the rule folders with no extra setup. It loads 860 rules:
- SigmaHQ `rules/cloud/aws`, `rules/cloud/gcp`, `rules/identity/okta` and `rules/application/github/audit`.
- Suzaku `sigma/aws/cloudtrail` and `suzaku/aws/cloudtrail`.

There is no config, no skip lists and no Workspace parser. Several defaults then break rules silently:
- **Leaf-name flattening.** Zircolite flattens an unmapped nested field to its leaf name and strips non-alphanumeric characters. `userIdentity.type` becomes `type`, `securityContext.isProxy` becomes `isProxy`, and `is_suspicious` becomes `issuspicious`. A rule that tests the documented vendor field name never matches, and nothing warns.
- **Correlations fail to load.** Suzaku's correlation rules refer to their base rules by title, and the base rules have no `name:`. Zircolite logs an error and skips the correlation. Its helper rules, meant never to alert on their own (`generate: false`), then alert on their own.
- **Workspace records are unreadable.** The Reports API puts the detail in `events[].parameters[]`, a list of name/value pairs. Zircolite stores the list as one string, so no Workspace rule can match.

**`fair`** is the headline. It changes only what a competent deployment would change, and leaves rule logic alone:
1. **Full-path field mapping** (`sigma/mkcfg.py`): an identity mapping for every field path in the data that contains a non-alphanumeric character. The rules then see the vendor field names they were written for.
2. **Correlations loaded** (`sigma/patch_rules.py`): each base rule gets `name: <its title>`, in a copy of the rules. Zircolite also gets `--timefield eventTime` (and `id.time` for Workspace).
3. **Suzaku's do-not-load lists applied:** `config/aws_ignore_rule_list.txt`, `filtered_sigma_rules.txt` and `gws_ignore_rule_list.txt`. Suzaku itself skips these rules, and so does this mode.
4. **Workspace parser** (`sigma/wsparse.py`): lifts each Reports API parameter to a field. Suzaku's `suzaku/gws` rules then run over the parsed records, and the matches are traced back to the original events.

In `fair`, rules see only the field names the raw logs carry. The GCP alias (`protoPayload.methodName` as `gcp.audit.method_name`) is **not** applied there.

**`fair-alias`** is `fair` plus that one field alias, passed to Zircolite by `mkcfg.py --alias protoPayload.methodName=gcp.audit.method_name`. SigmaHQ's GCP rules test `gcp.audit.method_name`, a field name Elastic's GCP integration defines in its field list. The pinned integration (`gcp-2.47.2`) does not actually set it: it copies the method to `event.action` only ([sigma-pysigma/README.md](sigma-pysigma/README.md)). No raw GCP audit log carries that field either, so in `fair` those rules cannot match anything. `fair-alias` shows what they catch once a pipeline supplies the name. Nothing in the pinned rule or engine sources ships such a pipeline, so `fair` stays the headline and `fair-alias` is reported next to it.

## Reading the report

All counts use distinct event ids. The generator emits a few exact duplicate deliveries on purpose (about 20 to 25 per night, all baseline); they share an id and count once. The ids come from the records themselves (`eventids.py`), never from the labels.

**Cumulative table.** One block per run, one row per minimum level. Each row counts every alert at that level or above.

| column | meaning |
|---|---|
| scenarios | detection scenarios where any alert touched any of the scenario's events, out of all detection scenarios. The denominator is the scenarios that list detections in `simple-events scenarios` and occur in the labels. |
| caught for the specific behaviour | the same, leaving out a scenario whose only catching rules are listed for it under `generic_rules` in `scoring.json` (see below) |
| incidents | the same, per planted incident |
| benign alerted | attribution-only scenarios (which should not alert) with any alert |
| FP events | distinct baseline events touched by any alert, and their share of all baseline events. This is coverage of noise, not triage load. |
| FP alerts | alerts whose events are all baseline: the false alerts an analyst would see |
| scenarios on labelled event | stricter recall: an alert touched the specific event that carries the scenario's detection label, not just another event of the scenario |

**Class table.** Catches at any level per scenario class, as `simple-events scenarios` gives it: `attack`, `misconfiguration` (a risky change made by an insider) and `notable_change` (a legitimate change a security team wants to see, such as a user deactivation). A missed `notable_change` scenario is not a missed attack. Columns: scenarios caught, caught for the specific behaviour, incidents caught, and the missed scenarios.

**Per-level table.** Each level counted on its own, not cumulatively.

| column | meaning |
|---|---|
| alerts | alerts at exactly this level |
| TP | alerts that touch at least one event of a detection scenario |
| baseline FP (per day; grouped per day) | false alerts, then per day over the data's time window, then per day after collapsing to distinct (rule, actor, day), the way a SOC queue usually groups alerts. Triage load is best read from the medium and high rows of this column. |
| benign-scenario alerts | alerts on attribution-only scenarios. They count against precision. |
| precision | TP / alerts at this level |

Below each run's tables:
- **Catches by scenario class** and **by scenario source** (the log source column of `simple-events scenarios`; a cross-source story shows as `okta.system_log+aws.cloudtrail`), and the **missed** detection scenarios.
- **Caught only by a generic rule:** each scenario counted as caught whose only catching rules are generic for it, with those rules.
- **Neutral**, when any: alerts on neutral events (see below), left out of every count.
- **Rules at medium and above:** per rule, the alerts, TP, baseline FP and precision. This is where rule-quality problems show up.

**`scoring.json`** holds the scoring inputs that are data, not code:
- `generic_rules`: per detection scenario, rule titles that match the scenario's API call whatever its content, for example `AWS S3 PutBucketAcl` for an offboarded person's key (any ACL write fires it) or `Google Cloud Firewall Modified or Deleted` for a firewall opened to the world (any firewall change fires it). A scenario caught only by such rules still counts in "scenarios"; it does not count in "caught for the specific behaviour". Add a rule title here when review shows it fires on the API call alone.
- `neutral_labels`: label markers of events that are neither a true nor a false positive, as `{"field", "values"}`; `"*"` matches any non-empty value. A neutral event is dropped from every alert before scoring, an alert left with no event is counted apart as a neutral alert, and a scenario whose events are all neutral is neither a detection nor a benign scenario. The entries are for internet noise such as credential stuffing once the generator marks it (today it is unlabelled baseline, so alerts on it count as false positives).

`--scoring PATH` reads another file, and `--scoring ''` none.

**Inputs from the generator.** `score.py` reads `simple-events scenarios` as the table current releases print (a `SCENARIO CLASS SOURCE DETECTION IDS` header, one row per scenario with its detection ids separated by commas or `-` for none, and the summary on indented lines below), and also the one-line-per-scenario form of releases before v0.4.1 (detections in `[brackets]` at the end of the line), so older result files can be re-scored. A label with `event_id: null` and scenario `no_event` is a "no event" label: a planted change that left no audit record, such as a call rejected at authentication with a revoked key (see `docs/scoring.md`). No engine can alert on it, so the scorer skips it when joining labels to events and reports the count apart (`no_event_labels` in `siem.json`); it is neither an event, nor a scenario, nor in any denominator. Any other label without an `event_id` (a `--poison` run) stops the scorer with an error. `TestScorerReadsCurrentOutput` in `siem_test.go` scores a small `generate --scenarios all` run of the current tree in CI, so a change to either format fails there first.

**Alert ids.** Lines of `alerts.jsonl` that share an `alert` value and a `rule` are one alert. Lines that share an `alert` value but name different rules are separate alerts, each with its own level. One alert (same id, same rule) with two levels stops the scorer with an error, since it fits no single level row.

`siem.json` holds everything in the report plus the inputs:
- Machine, Go and Python versions, and the repository commit.
- The binary's version and sha256.
- The sha256 of the events and labels.
- The exact commands, with local paths replaced by `$WORK`, `$ZIRCOLITE_DIR`, `$SIGMA_DIR`, `$SUZAKU_DIR`, `$PYSIGMA_VENV`, `$ELASTIC_PKG_DIR`, `$ESCU_DIR`, `$SPLUNK_ADDONS_DIR` and `$SIMPLE_EVENTS_BIN`.
- Per engine: tool versions, every step's command and wall time, rules loaded, and the engine's own errors and warnings.

## Caveats (read before quoting a number)

- **These are not marketing claims.** A number from this harness is evidence only for the versions it records: binary sha256, events sha256, engine version and rule commits. Quote a number only from a run whose `siem.json` you can point to. After any change to the generator, the rules or the engine, re-run before quoting. The data is synthetic, for a 16-person company, over 7 days.
- **Benign lookalikes are incomplete, so some precision is by construction.**
  - Lookalikes the generator documents were absent or nearly absent in earlier reviews: helpdesk MFA resets, Workspace mistyped-password sequences, business trips. Rules for those behaviours (for example Okta MFA reset, or Workspace suspicious login) can score precision 1.0 only because nothing benign resembles the attack.
  - Planted attack sign-ins have used network ranges and an ASN that baseline traffic never uses. A trivially tuned rule would look perfect on them.
  - The current tree has started to vary attack networks; see below.
- **High-severity precision is mostly rule quality.** Most high false positives come from a few rules:
  - Three Suzaku rules that match one read API each and are rated high: `GetSecretValue`, SSM `GetParameters` and Lambda `GetFunctionConfiguration`. These fire on routine reads all day, and their own `falsepositives` sections say so.
  - SigmaHQ's Okta anonymising-proxy rule, which tests `isProxy` with no other context and fires on corporate VPN and mobile-carrier sign-ins. Whether Okta flags a company's own VPN egress as a proxy is not established from a vendor source here.
  - The critical rules are much cleaner, but rest on few alerts.
- **Several catches match the API name, not the risky content.** For example, `AWS S3 PutBucketAcl` fires on any ACL write, whether or not it makes anything public.
- **"Caught" is generous.** A scenario counts as caught when any alert touches any of its events, including a lookalike event inside the scenario. The "scenarios on labelled event" column is the stricter reading.
- **Engine defaults change the answer silently.** Leaf-name flattening, underscore stripping, correlations that fail to load, and the Workspace parameter list are all engine artifacts, not data or rule problems. That is why `default` and `fair` are both reported. A difference between them is a deployment effect, not a property of the rules.
- **Some scenarios have no rule in a given rule set, or need state no single log line carries.**
  - No SigmaHQ or Suzaku rule: GCP sink deletion, GCP service-account key, public GCS bucket, GitHub OAuth app, GitHub protected-branch removal, Okta user deactivation. Elastic's prebuilt rules do catch the sink deletion, the service-account key and protected-branch changes, and the GCS bucket through a generic permissions rule (`eval/results/siem_elastic.md`, per-scenario table in [elastic/README.md](elastic/README.md)). None of the three rule sets measured has a rule for GitHub OAuth app creation or Okta user deactivation.
  - Needs HR state: Workspace sign-in by an offboarded person, and use of an offboarded person's key.
  - In the v0.4.1 run, none of the pinned SigmaHQ or Suzaku rules fired on any event of the ten GCP scenarios added since the earlier runs (BigQuery dataset made public, BigQuery extract to an external bucket, Cloud Run public invoker, Cloud SQL open to the world, GKE control plane open to the world, GKE legacy ABAC, KMS key destruction scheduled, bulk Secret Manager access, VPC flow logs disabled, VPC Service Controls perimeter probe), in any Zircolite mode or through pySigma on Elastic. Which of these lack a rule and which have one that does not match is not yet classified.
  - A rule set that lacks these rules cannot catch them. That is a content gap, not a harness bug.
- **Per-day figures** divide by the event time window, which is 7 days for the pinned night. Medium-level volume depends on the generator's change cadence, which has been reworked once already. Treat absolute per-day noise as indicative only.

## Verification against the earlier manual review

The rounds of manual review before this harness existed used Zircolite 4.8.0 and the same pinned rule commits. They ran on events with sha256 `b16b4f8a2c78f8198bfdbfd147a6ba29f86f4438cf428353aa52944b8d13ffd5`, 20,025 events, from an earlier build of the generator.

With that build passed as `SIMPLE_EVENTS_BIN`, the harness reproduces the review's three Zircolite outputs (fair main run, Workspace run, default run) rule for rule and match for match. The review's numbers follow from them:

| fair mode | scenarios | incidents |
|---|---|---|
| any level | 14/22 | 42/66 |
| high and above | 9/22 | 25/66 |

| fair mode, per level | precision |
|---|---|
| informational | 0.00 |
| low | 0.02 |
| medium | 0.15 |
| high | 0.04 |
| critical | 0.94 |

- `default` mode: 12/22 scenarios and 36/66 incidents.
- Alert counts per level are identical.
- Baseline FP *event* counts are lower by up to 6. The review counted rows, while the harness counts distinct ids, so a matched duplicate delivery now counts once.

Later builds generate different data, so their numbers differ from the review's; the setup is unchanged. The run measured before v0.1.0 (commit cc85ac7, 2026-11-24, kept in `eval/results/history/2026-11-24-cc85ac7/siem.md`) gave `fair` 14/22 scenarios and 42/66 incidents at any level and 9/22 and 25/66 at high and above, the same recall as the review, while per-level alert counts and precision differed (critical precision 0.83 instead of 0.94). The current figures are from the v0.4.1 release in `eval/results/siem.md`: `fair` catches 16/34 scenarios and 48/102 incidents at any level, 13/34 and 36/102 at high and above, with critical precision 0.88. On the 22 scenarios of the earlier runs it catches the same 14.

## Adding an engine

Create `eval/siem/<engine>/engine.sh`:

```
engine.sh EVENTS TRUTH WORKDIR [MODE]
```

The contract:
- **Exit codes.** Exit 0 after writing `WORKDIR/alerts.jsonl`. Exit 3 if a prerequisite is not installed: the run is then reported as skipped, not failed. Any other non-zero exit fails the harness.
- **alerts.jsonl.** One JSON object per (alert, event):

  ```
  {"alert": "<id unique within the file>", "rule": "<rule name>", "level": "informational|low|medium|high|critical", "event_id": "<id>"}
  ```

  An alert that covers several events, such as a correlation, repeats its `alert` value and its `rule` on one line per event, with the same level.
- **Event ids.** Get `event_id` from the matched record with `eventids.py` (or the same per-source rule it documents). Never take it from the labels: `TRUTH` is passed for the common interface, and detection must not read it.
- **engine.json** (optional). Versions and commands, which the report includes. See `sigma/engine.sh` for the shape: `versions`, and `steps` with each command and its seconds.
- **modes** (optional). A file listing modes, one per line. The first is the engine's main mode.
- **Pins.** Pin every tool and rule set by version or commit. Read local copies, make no network calls at run time, and put any download step in a separate script that is run explicitly.

## Files

| file | purpose |
|---|---|
| `run.sh` | entry point: build, generate, run engines, score |
| `score.py` | scorer (standard library, `python3 -I`); its docstring repeats the definitions above |
| `scoring.json` | generic rules per scenario and neutral label markers, read by `score.py` |
| `test_score.py`, `siem_test.go` | unit tests of `score.py` and `sigma/mkcfg.py` on synthetic fixtures; `go test ./eval/siem` runs them, so CI does (or `python3 -I -B -m unittest discover -s eval/siem -p 'test_*.py'`) |
| `eventids.py` | the per-source event id rule, shared by engines |
| `sigma/engine.sh` | Zircolite engine, modes `fair`, `fair-alias` and `default` |
| `sigma/pins.env`, `sigma/fetch.sh` | pinned versions, and an optional downloader |
| `sigma/mkcfg.py` | full-path field-mapping config for Zircolite, and field aliases with `--alias` (`fair-alias`) |
| `sigma/patch_rules.py` | gives correlation base rules the name their correlation uses |
| `sigma/wsparse.py` | Workspace Reports API parameter parser |
| `sigma/to_alerts.py` | Zircolite output to `alerts.jsonl`, applying Suzaku's skip lists |
| `elastic/run-elastic.sh` | one command for the Elastic evaluation: starts Elasticsearch and Kibana, fetches the pinned packages, runs `run.sh` with only this engine, removes the stack |
| `elastic/stack.sh`, `elastic/docker-compose.yml` | starts and stops the localhost-only Elasticsearch and Kibana stack |
| `elastic/docker-compose.kibana-files.yml` | optional overlay for a host with a slow docker disk: serves Kibana's files from the official tarball of the same version |
| `elastic/engine.sh` | Elastic engine: checks pins, then setup, ingest and detection in the chosen mode |
| `elastic/pins.env` | pinned versions and checksums |
| `elastic/setup.py` | installs the integrations and prebuilt rules through Fleet and Kibana, and enables the rules for the five sources |
| `elastic/ingest.py` | sends the records as each integration's input does, through the integration's ingest pipeline |
| `elastic/detect.py` | starts Kibana's Manual runs, reads the event log and the alerts, and writes `alerts.jsonl` |
| `elastic/client.py` | the HTTP client the Elastic scripts share |
| `elastic/rules.py` | `emulated` fallback only: our own translation of `query` and `eql` rules, run once over the night |
| `sigma-pysigma/engine.sh` | pySigma engine: checks pins, converts the rules, loads or checks the SIEM data, runs the queries |
| `sigma-pysigma/pins.env`, `sigma-pysigma/requirements.txt`, `sigma-pysigma/fetch.sh` | pinned versions, the hashed package lock, and an optional downloader |
| `sigma-pysigma/convert.py` | rule selection and conversion with every published pipeline; writes the deployable artifacts |
| `sigma-pysigma/run_queries.py`, `sigma-pysigma/check_splunk_index.py` | runs the converted queries in Elasticsearch or Splunk; checks the Splunk index holds exactly this night |
| `splunk/engine.sh` | Splunk engine: checks pins, starts the container, installs the apps, ingests, waits for acceleration, runs the detections |
| `splunk/pins.env`, `splunk/fetch.sh`, `splunk/docker-compose.yml` | pinned image, ESCU release and public CIM, the Splunkbase file list; an optional downloader for the public packages; the localhost-only Splunk container |
| `splunk/select_escu.py`, `splunk/splconf.py`, `splunk/escu_selected.json` | selects the 125 detections and 17 support searches from the released ESCU app, with every exclusion and its reason |
| `splunk/escu_local_macros.conf` | the data-source macro edits a team makes, installed as ESCU's local macros |
| `splunk/addon_inputs.py` | delivers the night the way each add-on's input does |
| `splunk/splunk_detections.py`, `splunk/extraction.py` | enables the saved searches, replays the scheduler, maps result rows to events and writes `alerts.jsonl` (Hunting detections to `alerts_hunting.jsonl`, scored as a separate run named `<run>-hunting`); reports events per sourcetype and field coverage |
