# Contributing to SimpleEvents

Read [AGENTS.md](AGENTS.md) first: the rules there (synthetic data only, deterministic output, evidence and telemetry, Go conventions) apply to every change.

## Setup

Go is pinned in `go.mod` (`go` and `toolchain` lines). Nothing else is needed to build or test. Install [golangci-lint](https://golangci-lint.run/) v2 to run the linter locally.

## Checks (CI runs all of these)

```bash
gofmt -l .                                   # must print nothing
go vet ./...
golangci-lint run ./...                      # config in .golangci.yml
go test -race -cover ./...                   # CI gates total coverage at 90%
go generate ./... && git diff --exit-code    # docs/cli.md, docs/label.schema.json and the README scenario table
SIMPLE_EVENTS_BENCH=1 go test ./internal/engine -run TestTelemetryOverhead -v   # telemetry on vs off
go test ./internal/engine -run '^$' -bench BenchmarkGenerate
eval/accuracy/run.sh                         # accuracy against real-world references (SIMPLE_EVENTS_EVAL=1; writes eval/results/accuracy.*)
eval/reliability/run.sh                      # reliability: determinism, soak, memory, stream pacing, replay, hostile inputs (~30 min; QUICK=1 for a short pass; writes eval/results/reliability.*)
```

`go generate` rewrites generated files. Never edit them by hand: change the code that defines them (command flags in `internal/cli`, scenarios in the source packages, the `Label` type in `internal/core`) and regenerate. `TestCommittedDocsAreFresh` catches staleness locally.

## Golden files

`internal/cli/testdata/golden/` holds the events and labels of small fixed-seed, fixed-`--end` runs: one per registered source, plus the default mix and the outage and spiky profiles. `TestGolden` fails on any byte difference, so seeded output cannot drift silently. A new source without golden files fails too. When a change to the output is deliberate (new scenario or source, shape fix):

```bash
UPDATE_GOLDEN=1 go test ./internal/cli -run TestGolden
git diff --stat internal/cli/testdata       # review what moved, then commit it with your change
```

Never regenerate to make a failure go away without understanding it. Resolve rebase conflicts in these files by regenerating after the merge.

## Records are plain JSON

`core.Ev.Record` must hold plain JSON values only: maps, slices, strings, numbers, bools, nil or `json.RawMessage`. `encoding/json` does not follow vendor conventions (a protobuf `Timestamp` becomes `{"seconds":..,"nanos":..}` instead of RFC 3339). A source that builds records from protobuf or SDK types marshals them with the vendor's own marshaller (`protojson` and so on) into a `json.RawMessage` or a decoded `map[string]any` first. `internal/sources/all` tests every linked source with `coretest.AssertSourcePlain`; call `coretest.AssertPlainJSON(t, ev)` in your own tests for finer checks.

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
| `internal/speccheck` | Field-by-field checks of generated records against vendor types and corpus shapes (shared by the source tests and `eval/accuracy`) |
| `internal/noevent` | Label-only records for real changes that leave no audit event |
| `internal/poison` | The injector behind `--poison`: deliberately broken records |
| `internal/fixtures` | Exporter for the curated ground-truth fixture set (`cmd/export-fixtures`) |
| `internal/world` | The fictional company and its Terraform state |
| `internal/sources/<name>` | One package per event source |
| `internal/gendocs` | The generator behind `go generate` |
| `eval/accuracy`, `eval/reliability` | Measurement harnesses; results land in `eval/results/` |
| `cmd/corpus-tools` | Dev command that rebuilds `corpus/` (needs the network) |
| `internal/corpus` | The corpus builders: Stratus and Splunk shapes, botocore API members, flaws.cloud statistics |
| `internal/shapes` | JSON skeletons (keys, types, nesting, no values), merge, and the order-preserving JSON reader and writer |
| `corpus/` | Shared fixtures: shapes of real, published records (shapes and counts only, never values) |

## Add a source

1. Create `internal/sources/<name>` with a type that implements `core.Source` (see `internal/sources/example` for the smallest one). Register it with `core.Default.Register(...)` in `init`.
2. Implement `Baseline`, `Scenarios` and `Retime`. `Retime` must keep every timestamp in the record consistent. Cross-source stories go through `core.Default.RegisterStories`. Sources that re-shape records on output also implement `core.Renderer`.
3. Add one blank import to `internal/sources/all/all.go`.
4. Run `go generate ./...` and commit the regenerated docs.
5. Test record shapes (and conformance with `corpus/` where a public corpus exists).

## Add a scenario

1. Write a `Gen` function returning the events of one incident, built with `core.NewLabel` so `planned_in_code` and `clickops` follow the definitions `score` expects. The first event must be the earliest.
2. Add a `core.Scenario` to the source's `Scenarios()`, listing the detections it should trigger and, when they exist, its Stratus and ATT&CK ids.
3. Label what a perfect system would conclude: attribution and confidence, `planned_in_code`, `clickops`, `actor_is_platform`.
4. Run `go generate ./...`.

## Updating the corpus

`corpus/` holds shapes and aggregates of public datasets, never values (provenance and licenses in `corpus/SOURCES.md`). Rebuild it with the Go tool:

```bash
GH_TOKEN=... go run ./cmd/corpus-tools shapes        # corpus/aws_cloudtrail_shapes.json
go run ./cmd/corpus-tools api-params                 # corpus/api_input_members.json
go run ./cmd/corpus-tools flaws-stats                # corpus/flaws_stats.json (streams ~250 MB)
git diff --stat corpus                               # explain every change in the PR
```

Upstream docs and datasets change, so a rebuild can legitimately differ. Say what moved and why in the PR. `go test ./internal/corpus` fails if any committed corpus file contains an IP, account id, ARN, access key or email.

## Evidence

A claim of speed or accuracy in a PR links to measurements: the command, the machine, before and after, from the same harness. See "Evidence and telemetry" in AGENTS.md. Run telemetry (`generate --telemetry`) records inputs and counters for exactly this.
