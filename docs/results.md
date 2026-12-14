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

**SIEM** (method, definitions and caveats in [eval/siem](../eval/siem/README.md)). These SIEM rows were measured on commit cc85ac7 (2026-11-24), before the v0.1.0 changes to the baseline (more offboarded people, a root break-glass lookalike) and to the `generate` defaults; a re-run on v0.1.0 will replace them. Public detection content, run over one pinned generated week: 22 detection scenarios (19 attack, 2 misconfiguration, 1 notable change), 66 planted incidents, and 13 benign scenarios that should not alert. Each row says what actually ran. Every measured row is from the same night (events sha256 `c3275501d2ba...`), and all counts are at any severity level.

| engine, and what ran | scenarios | caught for the specific behaviour | incidents | benign scenarios alerted | baseline FP events | result file |
|---|---|---|---|---|---|---|
| **Elastic 8.17.0**, Basic licence: Elastic's integrations installed through Fleet, 224 prebuilt rules enabled unchanged, run by Kibana's detection engine as Manual runs over the replayed night | 14/22 | 10/22 | 40/66 | 7/13 | 160 (0.8%) | [siem_elastic.md](../eval/results/siem_elastic.md) |
| **SigmaHQ and Suzaku rules converted with sigma-cli 3.1.0** and the official Elasticsearch backend (no published pipeline covers these sources), run in Elasticsearch 8.17.0 over data parsed by Elastic's integrations | 0/22 | 0/22 | 0/66 | 0/13 | 0 | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| **The same SigmaHQ and Suzaku rules in Zircolite 4.8.0** over the raw vendor records, `fair` setup | 14/22 | 11/22 | 41/66 | 9/13 | 5,202 (26.5%) | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| Zircolite, `fair-alias` (`fair` plus one GCP field alias) | 15/22 | 11/22 | 44/66 | 10/13 | 5,233 (26.6%) | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| Zircolite, `default` (no setup) | 12/22 | 11/22 | 36/66 | 9/13 | 5,534 (28.2%) | [siem_pysigma.md](../eval/results/siem_pysigma.md) |
| **Splunk 9.4.1 with ESCU 6.11.1**, mode `addons` (CIM and the vendor add-ons) | not run yet: it needs add-on files that Splunkbase serves only after a login | | | | | [splunk/README.md](../eval/siem/splunk/README.md) |

Commands: the Elastic row comes from `eval/siem/elastic/run-elastic.sh` (about 2 hours, almost all of it about 361,000 rule executions in Kibana). The pySigma and Zircolite rows come from one run of `ENGINES="sigma sigma-pysigma" HEADLINE=sigma-pysigma/elastic eval/siem/run.sh` with the inputs listed in [eval/siem/sigma-pysigma](../eval/siem/sigma-pysigma/README.md). Elastic by severity: 10/22 scenarios at medium and above, and no rule at high or critical alerted (0/22). Zircolite's low-severity rules carry most of its noise: at low and above `fair` touches 971 baseline events (4.9%). Splunk's mode `noaddons` (no vendor add-ons, so the fields most ESCU detections test do not exist) ran only as a proof that the pipeline works end to end: 2/22 scenarios, 6/66 incidents, precision 0.50. That is a floor set by the missing add-ons, not a measurement of ESCU; its numbers and command are in [splunk/README.md](../eval/siem/splunk/README.md#mode-noaddons-pipeline-proof-not-a-measurement-of-escu), and its result file is not committed. Earlier Splunk figures, which ran only the first pipe of each search, are withdrawn.

**Caught for the specific behaviour** leaves out a scenario caught only by rules that match the API call whatever its content, listed per scenario under `generic_rules` in [eval/siem/scoring.json](../eval/siem/scoring.json). For example, any firewall insert fires "GCP Firewall Rule Creation", whether or not it opens the network to the world.

**Why scenarios were missed.** Each engine's README classifies every miss: **A** no public rule for this behaviour; **B** our data differs from the real vendor log; **C** harness or setup problem; **D** normalisation or field mapping (the rule exists, but tests a field name the parsed data does not have); **E** a rule exists, but does not cover this variant.
- Elastic ([elastic/README.md](../eval/siem/elastic/README.md#per-scenario)): of the 8 scenarios never caught, 7 are A (for example IAM privilege escalation, both offboarding scenarios, Workspace sign-ins, GitHub OAuth app creation) and 1 is E (a security group opened through `IpPermissions`, which the ingress rule does not read). `break_glass_used` is caught only by a generic rule; the rule that would catch its labelled policy attachment excludes AWS managed policies (E). No miss is B, C or D.
- pySigma on Elastic ([sigma-pysigma/README.md](../eval/siem/sigma-pysigma/README.md#missed-scenarios-by-cause)): 15 D and 7 A. None of the 59 field names the converted queries test exists in any parsed document.
- Splunk: pending mode `addons`.

**The main finding.** The same public Sigma rules catch 14/22 scenarios when they read the raw vendor field names (Zircolite `fair`), and 0/22 once Elastic's integrations have renamed those fields to ECS (`eventName` becomes `event.action`, `eventType` becomes `okta.event_type`, and so on). No published pySigma pipeline maps CloudTrail, GCP, Okta, GitHub or Workspace fields to ECS, so a team that follows the documented conversion path gets queries that never match, and nothing warns.

**"No public rule" depends on the rule set.** SigmaHQ and Suzaku have no rule for GCP log sink deletion, GCP service account key creation, a public GCS bucket binding, GitHub OAuth app creation, GitHub protected branch removal or Okta user deactivation. Elastic's prebuilt rules catch four of those (sink deletion, service account key creation, protected branch changes, and the GCS bucket through a generic permissions rule), and Okta admin role grants, MFA factor resets and suspicious sessions as well.

**Where this differs from a team's live setup.** The night is replayed after the fact, not received live (Elastic uses Manual runs, Splunk replays its scheduler). Records are sent by scripts that reproduce what each vendor's agent or add-on input sends, not by the agents themselves. Elastic's `new_terms` rules get 15 days of synthetic, attack-free history in place of a team's real history, which favours them slightly. The Basic licence runs no machine learning rules (5 apply to these sources). Planted addresses are RFC 5737 documentation ranges, which have no geolocation, so geography-based detections cannot fire.

**Versions.** Every result file records the versions it measured: Elastic stack, integration packages and prebuilt rules release; sigma-cli, pySigma and backend versions; Zircolite and rule commits; the simple-events binary and events sha256. The numbers hold only for those versions. Re-run before quoting them for anything else.

**Code quality gates (CI on every push):** `gofmt`, `go vet`, golangci-lint, `go test -race` with a 90% total-coverage gate (97.3% today, as CI measures it) and an 80% floor for every package, `go generate` no-diff, golden-file byte checks, a telemetry-overhead gate (≤ max(3%, run-to-run noise), measured on/off in CI), and accuracy conformance per source.

Reproduce: `eval/accuracy/run.sh`, `eval/reliability/run.sh` (`QUICK=1` for a short pass), `SIMPLE_EVENTS_BENCH=1 go test ./internal/engine -run TestTelemetryOverhead -v`.
