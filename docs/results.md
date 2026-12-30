# Accuracy and benchmarks

How record accuracy is checked, and the measured accuracy, reliability and SIEM results. Back to the [README](../README.md).

## Accuracy

Every source is checked in normal CI (`go test ./...`, no environment variable) by a test in its own package. The test generates 300 baseline records plus every scenario of that source (AWS: 20,000 events with every scenario twice) and fails on any unknown field or type mismatch. The vendor-typed checks live in each source's `conformance` folder (for example [`sources/okta/conformance`](../sources/okta/conformance)) and the evaluation harness ([`eval/accuracy`](../eval/accuracy)) runs the same code over whole generated data sets, so the allow-lists exist once. Every allow-list entry is path-aware, has a comment and cites the documentation behind it.

| Source | Reference | Test | Documented exceptions |
|---|---|---|---|
| `aws.cloudtrail` | The corpus: shapes of real, published CloudTrail records (Stratus Red Team and Splunk attack_data, anonymized) and botocore API models. Provenance and licenses: [corpus/SOURCES.md](../corpus/SOURCES.md) | `TestAgainstRealShapes` in `sources/aws` | Identity type `SAMLUser` is written from AWS docs and counted as unverified (`WebIdentityUser` and populated `webIdFederationData` are verified against a capture from a test account, see corpus/SOURCES.md). `AssumeRoleWithSAML.samlAssertionID` and `AssumeRoleWithWebIdentity.webIdentityTokenId` (logged instead of the assertion or token). Nine S3 and EC2 event names in no dataset or model |
| `gcp.audit` | `cloud.google.com/go/logging` v1.21.1 `LogEntry` through protojson, unknown fields not discarded, with `AuditLog` from `google.golang.org/genproto` (v0.0.0-20261110000943-09e21b237f2c) resolved in `protoPayload` | `TestSpecConformance` in `sources/gcp` (plus `TestProtoJSONRoundTrip`) | None |
| `github.audit` | `github.com/google/go-github/v89` v89.0.0 `AuditEntry`; the type moves unknown fields into `AdditionalFields`, so the test also fails on any left there | `TestSpecConformance` in `sources/github` | Top-level `repo`, `actor_ip` (people only; GitHub shows no address for bots), `user_agent` (documented by GitHub or, for `actor_ip`, Elastic's GitHub integration; not modelled by `AuditEntry`; must be strings) |
| `okta.system_log` | `github.com/okta/okta-sdk-golang/v2` v2.20.0 `LogEvent`, unknown fields rejected; the record structs' JSON tags compared with it ([ADR-0003](adr/0003-okta-workspace-typed-records.md)). Evidence level: **shape from vendor SDK model, not yet checked against a real tenant** | `TestSpecConformance` and `record_test.go` in `sources/okta` | `device`, `actor.detailEntry`, `authenticationContext.rootSessionId` (in okta-management-openapi-spec, not yet in the SDK; object, object, string, or null) |
| `google.workspace` | `google.golang.org/api` v0.315.0 `admin/reports/v1` `Activity`, unknown fields rejected at every level, and an unchanged round trip; the record structs' JSON tags compared with it ([ADR-0003](adr/0003-okta-workspace-typed-records.md)). Evidence level: **shape from vendor SDK model, not yet checked against a real tenant** | `TestSpecConformance` and `record_test.go` in `sources/workspace` | None |

Still unverified, and said so rather than assumed: GCP, Okta and Workspace have no captures of real records in the corpus yet, so for them "accurate" means "matches the vendor's own type", not "matches observed traffic". GitHub's REST audit-log entries are compared with a real captured organization (`corpus/github_real_shapes.json`). Run `eval/accuracy/run.sh` for the harness numbers (eval/results/accuracy.md).

## Benchmarks

Every number below is generated, reproducible and pinned: the harnesses record the commit, seed, arguments, machine and raw output they measured (house rule: no numbers, no claim). Machine for all of them: a 16-thread Linux workstation.

**Accuracy** (eval/results/accuracy.md, commit b70d258, seed 1): every generated record of every source checked field-by-field against its vendor reference: aws 4,684, gcp 3,165, github 3,061, workspace 3,062, okta 3,243 events, **0 violations**. Label integrity on a 30,034-event all-source run: labels equal events, 0 violations, with and without poison.

**Reliability** (eval/results/reliability.md, commit b70d258, full harness, 1655 s wall, all 12 checks pass):

| What | Result |
|---|---|
| Determinism | 504 runs (7 mixes × 4 profiles × 3 seeds × 3+3 with telemetry on/off), 20k events each: **0 mismatches**; different seeds always differ |
| Throughput (soak, 14 × 1M events, gzip + labels) | 29.1k events/s (gcp) to 63.7k events/s (github); default mix (aws 0.5 / gcp 0.25 / okta 0.25) 32-34k events/s |
| Delivery rates over 1M events | duplicates 0.00097-0.00102 of `--duplicates 0.001`; late 0.0097-0.0102 of `--late 0.01`, all within 5σ |
| Stream pacing | `--rate 200` → 199.8 delivered/s, `--rate 2000` → 2000.54/s; they finish in 20.04 s and 20.02 s against a nominal 20 s |
| Memory, stream | flat: peak RSS 38/37/47 MB at 100k/1M/3M events (`--rate 200000`; the 64-session CI pool is bounded, baseline times are generated lazily) |
| Memory, backfill | grows ≤ 25.1 bytes per added event (all profiles), against a 64 B bound (one timestamp per baseline event by design) |
| Replay | `.jsonl` and `.jsonl.gz` → stdout, file, gzip and HTTP: byte-identical, poison included |
| Hostile inputs | malformed, empty, binary and 20 MB-line files: no panics, clean one-line errors, non-zero exit |

**SIEM** (method, definitions and caveats in [eval/siem](../eval/siem/README.md)). Public detection content, run over one pinned generated week. Each row says what actually ran, and all counts are at any severity level. The current rows are from the v0.4.1 release; the rows measured before v0.1.0 are kept below as history.

*v0.4.1 run, 2026-12-22 UTC.* Released binary v0.4.1 (sha256 `1c178916f191...`) with the harness at tag v0.4.1, seed 1, events sha256 `0059e0428513...`: 34 detection scenarios (27 attack, 6 misconfiguration, 1 notable change), 102 planted incidents, and 17 benign scenarios that should not alert. Pinned inputs: SigmaHQ rules at `7228cccddc63`, Suzaku rules at `59e6191bdcc0`, Zircolite 4.8.0, sigma-cli 3.1.0 with pySigma 1.5.1 and pySigma-backend-elasticsearch 2.1.1, Elasticsearch 8.17.0 with the integration packages pinned in `eval/siem/elastic/pins.env`.

| engine, and what ran | scenarios | caught for the specific behaviour | incidents | benign scenarios alerted | baseline FP events | result file |
|---|---|---|---|---|---|---|
| **SigmaHQ and Suzaku rules converted with sigma-cli 3.1.0** and the official Elasticsearch backend (no published pipeline covers these sources), run in Elasticsearch 8.17.0 over data parsed by Elastic's integrations | 0/34 | 0/34 | 0/102 | 0/17 | 0 | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| **The same SigmaHQ and Suzaku rules in Zircolite 4.8.0** over the raw vendor records, `fair` setup | 16/34 | 14/34 | 48/102 | 9/17 | 5,070 (26.0%) | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| Zircolite, `fair-alias` (`fair` plus one GCP field alias) | 17/34 | 14/34 | 51/102 | 11/17 | 5,097 (26.2%) | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| Zircolite, `default` (no setup) | 14/34 | 14/34 | 42/102 | 9/17 | 5,358 (27.5%) | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| **Elastic 8.17.0 prebuilt rules** | not re-run on v0.4.1 (about 2 hours of Kibana rule runs); see the earlier run below | | | | | |
| **Splunk 9.4.1 with ESCU 6.11.1**, mode `addons` | not run yet: it needs add-on files that Splunkbase serves only after a login | | | | | [splunk/README.md](../eval/siem/splunk/README.md) |

How it ran: `ENGINES=sigma SIMPLE_EVENTS_BIN=<the v0.4.1 binary> eval/siem/run.sh` at tag v0.4.1, then the `sigma-pysigma` engine in mode `elastic` on the same work folder, with the inputs listed in [eval/siem/sigma-pysigma](../eval/siem/sigma-pysigma/README.md). The scorer at tag v0.4.1 could not read that release's own `scenarios` table and "no event" labels, so the saved outputs were scored by the fixed `eval/siem/score.py`; an earlier scoring of the same outputs through two format-only adapters gave identical numbers. Every command, version, timing and sha256 is in [siem_pysigma.json](../eval/results/siem_pysigma.json) (`meta`, and `engine` per run); the Zircolite modes alone are also in [siem.md](../eval/results/siem.md). The events (26 MB), labels and raw alerts are not committed: regenerate the events and labels with the recorded command and binary, and check them against the recorded sha256. Machine: a 16-thread Linux workstation (AMD Ryzen 7 8845HS, 28 GiB RAM, Linux 6.1).

What changed since the earlier run:
- On the 22 detection scenarios of the earlier run, every re-run engine catches exactly the same scenarios as before: Zircolite `fair` 14/22, `fair-alias` 15/22, `default` 12/22, pySigma on Elastic 0/22. "Caught for the specific behaviour" on those 22 is 12/22 in every Zircolite mode (11/22 before): `github_offboarded_repo_destroyed` now also fires `Outdated Dependency Or Vulnerability Alert Disabled`, which `scoring.json` does not list as generic.
- Of the 12 detection scenarios added since, Zircolite catches 2 in every mode (`revoked_key_used`, `story_aws_admin_then_gcp_sa_key`). The other 10 are new GCP scenarios, and no engine catches any of them: none of the pinned rules fired on any of their events. Which of them lack a public rule and which have one that does not match is not yet classified.
- The generator warned that `-n 20000` is too small for all the GCP routine changes and lookalikes its configuration plans, so some were left out of this night (recorded in `meta.generate_summary`). The pinned `-n` was kept so the night stays comparable with the earlier run; the GCP part of the night therefore has fewer routine changes and lookalikes than the configuration plans.
- By severity: Zircolite `fair` catches 13/34 scenarios (36/102 incidents) at high and above. Its low-severity rules carry most of its noise: at low and above it touches 1,090 baseline events (5.6%).

*Earlier run, measured before v0.1.0.* These rows were measured on commit cc85ac7 (2026-11-24), before the v0.1.0 changes to the baseline (more offboarded people, a root break-glass lookalike) and to the `generate` defaults: 22 detection scenarios (19 attack, 2 misconfiguration, 1 notable change), 66 planted incidents, and 13 benign scenarios. Every row is from the same night (events sha256 `c3275501d2ba...`). The Sigma rows' result files are kept in [eval/results/history/2026-11-24-cc85ac7](../eval/results/history/2026-11-24-cc85ac7/); the Elastic row has not been re-run and its file stays in place.

| engine, and what ran | scenarios | caught for the specific behaviour | incidents | benign scenarios alerted | baseline FP events | result file |
|---|---|---|---|---|---|---|
| **Elastic 8.17.0**, Basic licence: Elastic's integrations installed through Fleet, 224 prebuilt rules enabled unchanged, run by Kibana's detection engine as Manual runs over the replayed night | 14/22 | 10/22 | 40/66 | 7/13 | 160 (0.8%) | [siem_elastic.md](../eval/results/siem_elastic.md) |
| **SigmaHQ and Suzaku rules converted with sigma-cli 3.1.0** and the official Elasticsearch backend, run in Elasticsearch 8.17.0 over data parsed by Elastic's integrations | 0/22 | 0/22 | 0/66 | 0/13 | 0 | [siem_pysigma.md](../eval/results/history/2026-11-24-cc85ac7/siem_pysigma.md) |
| **The same SigmaHQ and Suzaku rules in Zircolite 4.8.0** over the raw vendor records, `fair` setup | 14/22 | 11/22 | 41/66 | 9/13 | 5,202 (26.5%) | [siem_pysigma.md](../eval/results/history/2026-11-24-cc85ac7/siem_pysigma.md) |
| Zircolite, `fair-alias` (`fair` plus one GCP field alias) | 15/22 | 11/22 | 44/66 | 10/13 | 5,233 (26.6%) | [siem_pysigma.md](../eval/results/history/2026-11-24-cc85ac7/siem_pysigma.md) |
| Zircolite, `default` (no setup) | 12/22 | 11/22 | 36/66 | 9/13 | 5,534 (28.2%) | [siem_pysigma.md](../eval/results/history/2026-11-24-cc85ac7/siem_pysigma.md) |

Commands of that run: the Elastic row comes from `eval/siem/elastic/run-elastic.sh` (about 2 hours, almost all of it about 361,000 rule executions in Kibana). The pySigma and Zircolite rows come from one run of `ENGINES="sigma sigma-pysigma" HEADLINE=sigma-pysigma/elastic eval/siem/run.sh`. Elastic by severity: 10/22 scenarios at medium and above, and no rule at high or critical alerted (0/22). Zircolite `fair` at low and above touched 971 baseline events (4.9%). Splunk's mode `noaddons` (no vendor add-ons, so the fields most ESCU detections test do not exist) ran only as a proof that the pipeline works end to end: 2/22 scenarios, 6/66 incidents, precision 0.50. That is a floor set by the missing add-ons, not a measurement of ESCU; its numbers and command are in [splunk/README.md](../eval/siem/splunk/README.md#mode-noaddons-pipeline-proof-not-a-measurement-of-escu), and its result file is not committed. Earlier Splunk figures, which ran only the first pipe of each search, are withdrawn.

**Caught for the specific behaviour** leaves out a scenario caught only by rules that match the API call whatever its content, listed per scenario under `generic_rules` in [eval/siem/scoring.json](../eval/siem/scoring.json). For example, any firewall insert fires "GCP Firewall Rule Creation", whether or not it opens the network to the world.

**Why scenarios were missed** (earlier run, 22 scenarios; the 12 added since are not yet classified). Each engine's README classifies every miss: **A** no public rule for this behaviour; **B** our data differs from the real vendor log; **C** harness or setup problem; **D** normalisation or field mapping (the rule exists, but tests a field name the parsed data does not have); **E** a rule exists, but does not cover this variant.
- Elastic ([elastic/README.md](../eval/siem/elastic/README.md#per-scenario)): of the 8 scenarios never caught, 7 are A (for example IAM privilege escalation, both offboarding scenarios, Workspace sign-ins, GitHub OAuth app creation) and 1 is E (a security group opened through `IpPermissions`, which the ingress rule does not read). `break_glass_used` is caught only by a generic rule; the rule that would catch its labelled policy attachment excludes AWS managed policies (E). No miss is B, C or D.
- pySigma on Elastic ([sigma-pysigma/README.md](../eval/siem/sigma-pysigma/README.md#missed-scenarios-by-cause)): 15 D and 7 A. None of the 59 field names the converted queries test exists in any parsed document; the v0.4.1 run shows the same: the same 59 field names, none in any indexed document.
- Splunk: pending mode `addons`.

**The main finding.** On v0.4.1, the same public Sigma rules catch 16/34 scenarios when they read the raw vendor field names (Zircolite `fair`), and 0/34 once Elastic's integrations have renamed those fields to ECS (14/22 and 0/22 in the earlier run) (`eventName` becomes `event.action`, `eventType` becomes `okta.event_type`, and so on). No published pySigma pipeline maps CloudTrail, GCP, Okta, GitHub or Workspace fields to ECS, so a team that follows the documented conversion path gets queries that never match, and nothing warns.

**"No public rule" depends on the rule set** (earlier run). SigmaHQ and Suzaku have no rule for GCP log sink deletion, GCP service account key creation, a public GCS bucket binding, GitHub OAuth app creation, GitHub protected branch removal or Okta user deactivation. Elastic's prebuilt rules catch four of those (sink deletion, service account key creation, protected branch changes, and the GCS bucket through a generic permissions rule), and Okta admin role grants, MFA factor resets and suspicious sessions as well.

**Where this differs from a team's live setup.** The night is replayed after the fact, not received live (Elastic uses Manual runs, Splunk replays its scheduler). Records are sent by scripts that reproduce what each vendor's agent or add-on input sends, not by the agents themselves. Elastic's `new_terms` rules get 15 days of synthetic, attack-free history in place of a team's real history, which favours them slightly. The Basic licence runs no machine learning rules (5 apply to these sources). Planted addresses are RFC 5737 documentation ranges, which have no geolocation, so geography-based detections cannot fire.

**Versions.** Every result file records the versions it measured: Elastic stack, integration packages and prebuilt rules release; sigma-cli, pySigma and backend versions; Zircolite and rule commits; the simple-events binary and events sha256. The numbers hold only for those versions. Re-run before quoting them for anything else.

**Code quality gates (CI on every push):** `gofmt`, `go vet`, golangci-lint, `go test -race` with a 90% total-coverage gate (97.3% today, as CI measures it) and an 80% floor for every package, `go generate` no-diff, golden-file byte checks, a telemetry-overhead gate (≤ max(3%, run-to-run noise), measured on/off in CI), and accuracy conformance per source.

Reproduce: `eval/accuracy/run.sh`, `eval/reliability/run.sh` (`QUICK=1` for a short pass), `SIMPLE_EVENTS_BENCH=1 go test ./internal/engine -run TestTelemetryOverhead -v`.
