# Contributing to SimpleEvents

Read [AGENTS.md](AGENTS.md) first: the rules there (synthetic data only, deterministic output, evidence and telemetry, Go conventions) apply to every change.

## What you can contribute

Everything below is wanted. Open an issue before the big ones so we can agree the shape first.

- **New scenarios**: the incident stories are the product: today there are 40 across the five sources. A good one is a realistic attack path (evasion, persistence, privilege escalation, insider actions), labelled with what a perfect detection system would conclude (attribution, confidence, `planned_in_code`, `clickops`), with Stratus Red Team and ATT&CK ids where they exist. See "Add a scenario" below.
- **New sources**: anything with a real audit-log format: Azure Activity Logs, Kubernetes audit logs, CloudTrail data events, SaaS audit logs. The engine, mixing and scoring are source-agnostic; a source is one folder under `sources/` implementing `sdk.Source`. See "Add a source" below and the step-by-step guide in [docs/adding-a-source.md](docs/adding-a-source.md).
- **Record accuracy**: value-free shapes from real environments for [`corpus/`](corpus/SOURCES.md) (keys, types and nesting only, never values, never tenant data), and tighter conformance coverage (`sources/<name>/conformance`) so generated records stay vendor-exact.
- **Attack and baseline realism**: richer baseline traffic (more roles, tools, timing patterns), more believable user agents, IPs (synthetic ranges only) and session patterns, more cross-source stories (one incident, several logs).
- **Example detections**: rules that fire on the planted incidents: Sigma rules, SPL/ECS/KQL queries, one per scenario, validated against a generated file. These make the answer key concrete instead of a label list.
- **Performance**: backfill generate of the default mix is ≈34k events/s, so there is known headroom. Profile, don't guess; the telemetry harness gates regressions.
- **Scoring and integrations**: more output formats for `score`, adapters that turn the ground-truth labels into inputs your SIEM/detection pipeline actually consumes.
- **Docs and developer experience**: tutorials, a walkthrough video script, clearer errors, good-first-issue cleanups.
- **Bug fixes**: always welcome; include a generated file that reproduces the bug when you can.

## Setup

Go is pinned in `go.mod` (`go` and `toolchain` lines). Nothing else is needed to build or test: `go build -o simple-events ./cmd/simple-events` builds the binary from a checkout. Install [golangci-lint](https://golangci-lint.run/) v2 to run the linter locally.

## Checks (CI runs all of these)

```bash
gofmt -l .                                   # must print nothing
go vet ./...
golangci-lint run ./...                      # config in .golangci.yml
go test -race -cover ./...                   # CI gates total coverage at 90%
scripts/coverage-floor.sh                    # every package with statements at >= 80% by its own tests (COVERAGE_FLOOR to change)
go generate ./... && git diff --exit-code    # docs/cli.md, docs/config.md, docs/events.md, docs/*.schema.json and the generated tables in docs/scenarios.md and docs/scoring.md
SIMPLE_EVENTS_BENCH=1 go test ./internal/engine -run TestTelemetryOverhead -v   # telemetry on vs off
go test ./internal/engine -run '^$' -bench BenchmarkGenerate
eval/accuracy/run.sh                         # accuracy against real-world references (SIMPLE_EVENTS_EVAL=1; writes eval/results/accuracy.*)
eval/reliability/run.sh                      # reliability: determinism, soak, memory, stream pacing, replay, hostile inputs (~30 min; QUICK=1 for a short pass; writes eval/results/reliability.*)
```

`go generate` rewrites generated files. Never edit them by hand: change the code that defines them (command flags in `internal/cli`, scenarios in the source packages, the `Label` type in `internal/core`, the configuration structs and `default.yaml` in `internal/config`) and regenerate. `TestCommittedDocsAreFresh` catches staleness locally.

## Golden files

`internal/cli/testdata/golden/` holds the events and labels of small fixed-seed, fixed-`--end` runs: one per registered source, plus the default mix and the outage and spiky profiles. `TestGolden` fails on any byte difference, so seeded output cannot drift silently. A new source without golden files fails too. When a change to the output is deliberate (new scenario or source, shape fix):

```bash
UPDATE_GOLDEN=1 go test ./internal/cli -run TestGolden
git diff --stat internal/cli/testdata       # review what moved, then commit it with your change
```

Never regenerate to make a failure go away without understanding it. Resolve rebase conflicts in these files by regenerating after the merge.

## Records are plain JSON

`sdk.Ev.Record` must hold plain JSON values only: maps, slices, strings, numbers, bools, nil or `json.RawMessage`. `encoding/json` does not follow vendor conventions (a protobuf `Timestamp` becomes `{"seconds":..,"nanos":..}` instead of RFC 3339). A source that builds records from protobuf or SDK types marshals them with the vendor's own marshaller (`protojson` and so on) into a `json.RawMessage` or a decoded `map[string]any` first. `sources/all` tests every linked source with `sdktest.AssertSourcePlain`; call `sdktest.AssertPlainJSON(t, ev)` in your own tests for finer checks.

## Layout

| Path | What it holds |
|---|---|
| `cmd/simple-events` | The binary: signal handling and exit code only |
| `internal/cli` | Commands and flags (flags are data, so docs are generated from them) |
| `internal/core` | `Ctx` (seeded RNG), `Ev`, `Label`, `Scenario`, the `Source` interface and the registry; `coretest` has test helpers for sources |
| `internal/engine` | Plan, the delivery-order mixer (`Generate`) and the run loop (`Run`) |
| `internal/sinks` | JSONL, HTTP and bucket-layout sinks |
| `internal/telemetry` | Counters, phase sampling, the telemetry document |
| `internal/score` | The `score` command's metrics and gates |
| `internal/noevent` | Label-only records for real changes that leave no audit event |
| `internal/poison` | The injector behind `--poison`: deliberately broken records |
| `internal/fixtures` | Exporter for the curated ground-truth fixture set (`cmd/export-fixtures`) |
| `internal/provenance` | The `PROVENANCE.json` records of every fixture directory: parser, checks, review dates |
| `internal/config` | The configuration file: the embedded `default.yaml`, strict loading, validation and the generated reference |
| `internal/world` | The fictional company built from the configuration, and its Terraform state |
| `sdk`, `sdk/...` | The public, experimental API a source is written against: types, registration hooks, configuration, cadence, sanity and conformance helpers, test helpers |
| `sdk/ctmodel` | CloudTrail `requestParameters` and `responseElements` built from the embedded AWS API models (`models/`, written by `corpus-tools api-params`) |
| `sources/<name>` | One folder per event source: generator, sanity rules (`sanity.go`), event catalog (`catalog.go`) and, where there is a vendor type, its check (`conformance/`, shared by the source tests and `eval/accuracy`) |
| `sources/all` | Links every source; layout and whole-generator tests |
| `internal/gendocs` | The generator behind `go generate` |
| `eval/accuracy`, `eval/reliability` | Measurement harnesses; results land in `eval/results/` |
| `cmd/corpus-tools` | Dev command that rebuilds `corpus/` (needs the network) |
| `internal/corpus` | The corpus builders: Stratus and Splunk shapes, botocore API members, flaws.cloud statistics |
| `internal/shapes` | JSON skeletons (keys, types, nesting, no values), merge, and the order-preserving JSON reader and writer |
| `corpus/` | Shared fixtures: shapes of real, published records (shapes and counts only, never values) |

## Add a source

Start from the template: copy `sources/_template` and follow [docs/adding-a-source.md](docs/adding-a-source.md).

A source is a self-contained folder, `sources/<name>`, written against the public `sdk/...` packages (`sdk`, `sdk/cfg`, `sdk/cadence`, `sdk/sanity`, `sdk/conformance`, `sdk/sdktest`), the standard library and its vendor SDKs. It never imports `internal/...`; `sources/all` enforces this with a test. The `sdk` packages are experimental and may change before v1.0.

1. Create `sources/<name>` with a type that implements `sdk.Source` (see `sources/example` for the smallest one). Register it with `sdk.Register(...)` in `init`.
2. Implement `Baseline`, `Scenarios` and `Retime`. `Retime` must keep every timestamp in the record consistent; it is used for incidents of scenarios on the older `GenAt` contract and goes once every source uses `Gen`. Cross-source stories go through `sdk.RegisterStories`. Sources that re-shape records on output also implement `sdk.Renderer`.
3. Register the source's parts from its own folder: its event catalog for docs/events.md (`sdk.RegisterEventCatalog`), its record-value rules (`sanity.Register` from `sdk/sanity`), the call catalogs its configuration may name (`cfg.RegisterCatalog`), and its vendor-typed check (`conformance.Register` from `sdk/conformance`, in the test-only subpackage `sources/<name>/conformance`).
4. Add one blank import to `sources/all/all.go` (and, for a vendor check, to `sources/all/conformance/conformance.go`).
5. Run `go generate ./...` and commit the regenerated docs.
6. Test record shapes (and conformance with `corpus/` where a public corpus exists).

## Add a scenario

1. Write a `Gen` function returning the events of one incident at their final times, built with `sdk.NewLabel` so `planned_in_code` and `clickops` follow the definitions `score` expects. It gets an `sdk.Slot`: the first event goes at `At`, every gap is drawn at full length and multiplied by `Scale`, and nothing may fall after `Until`. Declare `MaxSpan` (the sum of the largest gaps), and `MinScale` when the incident cannot shrink (a real-time floor). A scenario that signs with a long-lived key, or changes one, does it in `Plan`: bind the planned key (it stays active until the incident's last use) or claim the subject, and pass what Plan secured to `Gen` (see `sources/aws/planned.go` and `revoked.go`). The engine places every incident, runs every `Plan`, then generates, and never moves an event. Sources not moved over yet use the older `GenAt`, which the engine retimes.
2. Add an `sdk.Scenario` to the source's `Scenarios()`, listing the detections it should trigger and, when they exist, its Stratus and ATT&CK ids.
3. Label what a perfect system would conclude: attribution and confidence, `planned_in_code`, `clickops`, `actor_is_platform`.
4. Run `go generate ./...`.

## Updating the corpus

`corpus/` holds shapes and aggregates of public datasets, never values (provenance and licenses in `corpus/SOURCES.md`). Rebuild it with the Go tool:

```bash
GH_TOKEN=... go run ./cmd/corpus-tools shapes        # corpus/aws_cloudtrail_shapes.json
go run ./cmd/corpus-tools api-params                 # corpus/api_input_members.json and sdk/ctmodel/models/
go run ./cmd/corpus-tools flaws-stats                # corpus/flaws_stats.json (streams ~250 MB)
git diff --stat corpus                               # explain every change in the PR
```

Upstream docs and datasets change, so a rebuild can legitimately differ. Say what moved and why in the PR. `go test ./internal/corpus` fails if any committed corpus file contains an IP, account id, ARN, access key or email.

## Fixture provenance

Every fixture directory (`sources/<name>/testdata/`, `sources/<name>/apidata/`, `sdk/<name>/models/`, `corpus/`) has a `PROVENANCE.json` that says where each file came from and when it is next due for review. When you add, rebuild or re-capture a fixture, add or update its record in the same change; `go test ./internal/provenance` names any file without one. The fields, the review cadence and the re-capture steps are in [docs/fixture-provenance.md](docs/fixture-provenance.md).

## Evidence

Choices that are not obvious from the code (a default rate, a dependency, a format) are recorded in [docs/decisions.md](docs/decisions.md): the decision, why, and the evidence or source. Add an entry when you make one, and read the existing ones before changing such a value.

The generator's code encodes mechanics; the configuration encodes realism. A new rate, weight, count, gap, network or behaviour rule is a key in `internal/config` (a doc tag, validation and its default in `default.yaml`), never a literal in a source. `TestNoMagicRates` in `sources/all` fails on a literal that looks like one; its allowlist names the few literals that are mechanics, each with the reason.

A claim of speed or accuracy in a PR links to measurements: the command, the machine, before and after, from the same harness. See "Evidence and telemetry" in AGENTS.md. Run telemetry (`generate --telemetry`) records inputs and counters for exactly this.

## Changelog and releases

- Every user-visible pull request adds one line under `## Unreleased` in `CHANGELOG.md` (group: Added, Changed, Fixed or Security; link the PR number). A change nobody can see (CI, refactor, tests only) gets the `skip-changelog` label instead. The `changelog` workflow fails a PR that does neither.
- Cutting a release (the maintainer approves each step that publishes):
  1. Move the `## Unreleased` content to `## vX.Y.Z - YYYY-MM-DD`, with a `### TL;DR` of 2-4 one-sentence bullets, each starting with a verb, above the `### Added / Changed / Fixed / Security` entries. Leave an empty `## Unreleased` on top.
  2. Optional: add a release summary SVG under `docs/releases/` in the `docs/brand/` style.
  3. Run `goreleaser check`. For a local dry run: `goreleaser release --snapshot --clean --skip=sign,sbom,publish`, then delete `dist/`.
  4. Tag `vX.Y.Z` and push the tag, only with the maintainer's approval.
  5. The `release` workflow reuses the CI result when `main` already passed on the tagged commit (otherwise it runs CI), then GoReleaser builds archives, `checksums.txt`, SBOMs and a keyless cosign signature, and creates a DRAFT GitHub release with the CHANGELOG section as notes. The maintainer reviews and publishes it by hand.
- Verify a download (with `checksums.txt`, `checksums.txt.sig` and `checksums.txt.pem` from the release):

```sh
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/LuD1161/SimpleEvents/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE), the project's license.
