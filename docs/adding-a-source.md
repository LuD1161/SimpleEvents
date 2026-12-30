# Adding a log source

This guide takes you from an empty folder to a new source that passes CI. You start from the template in `sources/_template`. It emits the audit log of "Acme", a fictional vendor, as event kind `acme.audit`. It compiles, its tests pass, and every place you fill in is marked `TODO`.

A source is one folder, `sources/<name>`. It imports only the public `sdk/...` packages, the standard library and the vendor's own SDK. It never imports `internal/...`. A test in `sources/all` enforces this. The `sdk` packages are experimental and may change before v1.0.

Read these first. They are short.

- [docs/decisions.md](decisions.md), "The generator encodes mechanics; the configuration encodes realism" and "Public sdk and one folder per source".
- [scoring.md](scoring.md), "Ground truth" (what each label field means), and [scenarios.md](scenarios.md), "Scenarios".
- `sources/example` (the smallest source) and `sources/github` (a full one).

In this guide, `<name>` is your source's `--sources` key, for example `jira`. `<kind>` is its event kind, for example `jira.audit`.

## 1. Copy the template

```bash
cp -r sources/_template sources/<name>
cd sources/<name>
sed -i 's/package acme/package <name>/; s/Package acme/Package <name>/' *.go
sed -i 's/"acme.audit"/"<kind>"/; s/const Name = "acme"/const Name = "<name>"/' source.go
sed -i 's/acme\./<name>./g; s/acme_/<name>_/g' *.go
```

Then read every file once and fix what the substitutions missed. Search for `acme`, `Acme` and `TODO`.

Why the template does not run: the go tool skips folders whose name starts with `_`. So `go build ./...`, `go vet ./...` and `go test ./...` never compile `sources/_template`, and `sources/all` does not link it. Only the parse checks in `sources/all` (`TestSourcesImportOnlySDK`, `TestNoMagicRates`) read its files. You can still compile and test it by naming it: `go test ./sources/_template`.

The folder name must equal the source's `Name()`. `TestMovedSourcesAreComplete` looks for `sources/<Name()>`.

## 2. Link the source

Add one blank import to `sources/all/all.go`, in sorted order:

```go
_ "github.com/LuD1161/SimpleEvents/sources/<name>"
```

Now `go build ./...` compiles your source, and `generate --sources <name>=1` can run it. The source is opt-in: it runs only when `--sources` names it (step 7 explains why).

## 3. Get the record shape right

Open `record.go`. The record must match what the vendor really sends, field for field: names, JSON types, nesting and timestamp format.

- Work from the vendor's own documentation: the audit log reference, the API that returns the records, and the streaming or export format. Link each page in the package comment of `source.go`.
- Never copy values from a real tenant's logs, not even "anonymized" ones. Every value is synthetic: `@example.com` addresses, RFC 5737 IP ranges, ids drawn from the context (`c.UUID()`, `c.Hex(n)`), people and networks from the world (`c.World`).
- Records are plain JSON: maps, slices, strings, numbers, booleans and nil. If you build records from vendor SDK types, marshal them with the vendor's own marshaller first, and store a `json.RawMessage` or a decoded `map[string]any`.
- Take every random choice from `c` (the `*sdk.Ctx`). Then the same seed gives the same output.
- `Retime` in `source.go` must rewrite every time field in the record. The engine calls it to fit incidents of scenarios on the older `GenAt` contract into the run window. Scenarios on `Gen` are placed before they are generated and never moved, so they need no `Retime` (see CONTRIBUTING.md, "Add a scenario").

## 4. Prove the shape with a conformance test

Open `conformance_test.go`. It decodes every emitted record into a reference type with unknown fields rejected, so a misspelled field, an invented field or a wrong JSON type fails.

Choose the reference type in this order:

1. The vendor's official SDK type for the record (for example go-github's `AuditEntry`). Put the check in a test-only subpackage `sources/<name>/conformance` that calls `conformance.Register` from `sdk/conformance`. Add its blank import to `sources/all/conformance/conformance.go`. This keeps the vendor SDK out of the generator binary and lets the evaluation harness run the check. See `sources/github/conformance`. Note that some SDK types accept unknown fields silently (they collect them in a map). Check for that, as the GitHub check does.
2. If no SDK type exists, keep `conformance_test.go` and write the local struct field by field from the vendor's reference. Link the reference on the struct.

Never write the reference type from the generator's own output. Keep `TestConformanceCheckCatches`: it proves the check rejects an unknown field, a wrong type and a missing field.

## 5. Add scenarios and labels

Open `source.go`, `Scenarios()`. A scenario is one planted incident: a script of events, each with a ground-truth label.

- Name it `<name>_<what happens>`. Write a one-sentence `Summary`. It is required: the scenario table in docs/scenarios.md is generated from it.
- List the detection ids a good rule should raise in `Detections`. Reuse an existing id when it means the same thing (for example `offboarded_still_active`). Add `Attack` (MITRE ATT&CK) or `Stratus` (Stratus Red Team) ids when they map.
- In `Gen`, the first event is at `Slot.At` and every gap is multiplied by `Slot.Scale`; declare `MaxSpan`. Every event carries `Scenario` and `Incident`. Only the step a rule should fire on carries the detection. Set `Class` (`sdk.ClassAttack`, ...; a test fails on a scenario without one). When the evidence that tells the attack from its lookalike sits on another step, or a sequence rule fires on a later step, list that step's event name (its row id in docs/events.md) in `Anchors`: `score --match event` then accepts an alert there as the hit. In the default incident mode an alert on any step of the incident counts. A benign lookalike of a scenario (a planned sequence that resembles the attack) wraps its `Next` with `cadence.Lookalike("<name>", next)`, so its labels carry `lookalike` and `score` can count the false positives that fall on it.
- Build labels with `sdk.NewLabel` and `sdk.LabelOpts`. Set `Write` for changes. Set `Attribution` to who really acted and how sure a tool can be. Set `Managed`, `CI`, `Console` and `Platform` where they apply: `planned_in_code` and `clickops` are derived from them. A platform action (`Platform: true`) never carries a detection.
- Routine traffic comes from `Baseline`. Its label has scenario `baseline` and no detections.
- Cross-source stories (one incident in several logs) register with `sdk.RegisterStories`. See `sources/stories`.

The timing inside a scenario script is part of the scenario. If you draw it with `c.Uniform` or similar, add `"<name>/source.go:<function>"` to the allowlist in `sources/all/magic_test.go` with the reason "planted attack script".

## 6. Write sanity rules, with citations

Open `sanity.go`. The conformance test proves the shape. Sanity rules prove the values: id formats, documented enums, fields that agree with each other, people and networks that exist in the configured world.

- Give each rule an id `<name>.<what>`, a description and a `Citation`: the URL of the vendor page the pattern comes from.
- `Event` checks one record. `Run` checks the whole run, for example uniqueness with `sanity.UniqueBy`.
- Prove each rule can fail. `TestSanityRules` in `source_test.go` shows how: a generated record passes, and a crafted bad variant is rejected.
- Today you also add one case per rule to `internal/sanity/rules_test.go` (`TestRulesPassGoodAndRejectBad` fails on a rule without one). That test draws its sample records from a fixed five-source run. Do not add your source to that run's mix, because it shifts the records the other cases pick. Instead add `<name>` to the list of sources that get their own small run in `samples`, then add your cases:

```go
{rule: "<name>.action_known", source: "<kind>", bad: []func(map[string]any){set("action", "project.teleport")}},
{rule: "<name>.id", source: "<kind>", badRun: true, bad: []func(map[string]any){set("id", "NOT-A-UUID")}},
```

## 7. Put realism in configuration

How often something happens, how many, how fast, from which network and by whom is realism. It belongs in configuration keys, never in code. `TestNoMagicRates` fails on a floating-point literal or a literal passed to a draw helper in your folder.

Per-source configuration sections are not pluggable yet. The configuration file is decoded strictly into one struct in `internal/config`, so a `<name>:` section or a `<name>` weight under `mix:` is rejected as an unknown key. Until that changes, you have two choices.

1. Ship without keys. The source has no `Available` method, runs only when `--sources` names it, and picks baseline actions uniformly with `sdk.Pick`. This is what the template does.
2. Add a section the way the five built-in sources do. These are the edits:
   - `internal/config/config.go`: a section type with `yaml`, `req` and `doc` tags, and a field `<Name> *<Name> yaml:"<name>,omitempty"` on `Config`.
   - `internal/config/validate.go`: validation for every key (finite, non-negative, in range, references resolve).
   - `internal/config/default.yaml`: the section with today's defaults, and a `<name>:` weight under `mix:` (0 keeps it opt-in).
   - `internal/config/traffic.go`: a field on `Mix` and an entry in `Mix.Weights()`.
   - `internal/world/world.go`: a `Has<Name>` flag and the fields your source reads, set where the world is built.
   - `sdk/cfg/cfg.go`: aliases for your section types.
   - Your source: `Available(w *sdk.World) bool { return w.Has<Name> }`, and read the keys from the world.

Choice 2 touches `internal/`, so discuss it in an issue first. The next step on the roadmap is for each source to declare its own section in its own folder (see `config.go` in the template and docs/decisions.md). Record the evidence for every default in docs/decisions.md.

## 8. Document every event in the catalog

Open `catalog.go`. It is your source's section of `docs/events.md`.

- `EventName` extracts the field that names what happened (for example `action`). It is the event name scenario anchors refer to, not the label's `event_id`. (`EventID` is its deprecated former name.)
- Add one row per event id the source emits, baseline and scenarios. `When` says when the generator emits it. `UI` is the click path in the real product. `Transitive` is what it implies or causes elsewhere.
- Link the vendor pages in `VendorRefs`.

The documentation generator fails on an emitted event without a row, and on a row nothing emits. `TestCatalogCoversEmittedEvents` in `source_test.go` catches this earlier.

## 9. Telemetry

You get most telemetry for free. `generate --telemetry run.json` counts events per source, scenario and detection without any code in your folder. Planned objects that follow the clock (sequences paced with `sdk/cadence` queues) report planned, started, finished, dropped and unreached counts in the `planned` section, also without extra code. If your source adds its own counters, keep them in memory, update them cheaply, and read them once at the end. Never write per event. Telemetry must not change the output: the same seed gives the same bytes with telemetry on or off.

A claim in your pull request ("realistic", "matches the vendor") links to evidence: the vendor page, the command you ran and its output.

## 10. Run the tests and regenerate

Run these from the repository root:

```bash
gofmt -l .                                         # must print nothing
go vet ./...
go test ./sources/<name> ./sources/all ./internal/sanity
go generate ./...                                  # docs/scenarios.md table, docs/events.md, docs/cli.md, README tables and badges, ...
UPDATE_GOLDEN=1 go test ./internal/cli -run TestGolden
git diff --stat                                    # review every generated change
go test ./...
go run ./cmd/simple-events generate --sources <name>=1 -n 20 --seed 1 --labels truth.jsonl --telemetry run.json
```

`TestGolden` fails until golden files exist for your source. `TestCommittedDocsAreFresh` fails until the generated docs are committed. Review the new golden files before you commit them.

Then update the hand-written text that counts things. `go generate` writes the README's source and scenario badges and its coverage table, but README.md and docs/scenarios.md also give scenario counts in their text (for example "62 scenarios across all five sources" and "plants 47 of the 62"). `TestProseScenarioCounts` in `internal/gendocs` fails until those numbers match the registry. Add a line under `## Unreleased` in `CHANGELOG.md`.

## 11. Open the pull request

The pull request description says which vendor pages the record shape and the rules rest on, which reference type the conformance test uses, what the scenarios plant and why, and which realism is still uniform or fixed and should become configuration. CI runs the checks listed in CONTRIBUTING.md. All of them must pass.

## Checklist

- [ ] `sources/<name>` exists, the package is renamed, no `acme` or `TODO` is left.
- [ ] One blank import in `sources/all/all.go` (and in `sources/all/conformance/conformance.go` for an SDK check).
- [ ] Record shape follows the vendor's documentation. Every value is synthetic.
- [ ] Conformance test decodes into the vendor's type with unknown fields rejected.
- [ ] Every scenario has a summary, labels on every event, and its detection on the right step.
- [ ] Sanity rules cite their sources and are proven able to fail, here and in `internal/sanity/rules_test.go`.
- [ ] Every emitted event has a catalog row.
- [ ] No rate, weight or count literal in code.
- [ ] Docs and golden files regenerated, README counts updated, changelog line added.
