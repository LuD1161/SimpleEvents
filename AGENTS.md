# AGENTS.md: SimpleEvents

**Scope:** Synthetic security events (AWS CloudTrail, GCP Cloud Audit Logs, Okta System Log, the GitHub audit log and Google Workspace) with ground-truth labels, used to test security detection and change-attribution tools.
**Boundary (fixed):** A test tool. It produces data; it never reads from or writes to a real cloud account, and no module depends on it at runtime.

## Rules for this repo

- **Synthetic only, always.** `@example.com`, AWS accounts `111111111111` / `222222222222`, GCP projects `example-*`, RFC 5737 IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and access keys containing `EXAMPLE`. Never paste or derive from real CloudTrail, audit logs or Terraform state. Write record shapes from public AWS and Google documentation.
- **Every scenario is labelled.** A new scenario declares the detections it should trigger, and the labels must say what a perfect system would conclude: attribution and confidence, planned in code, ClickOps, actor_is_platform.
- **Standard library first.** Each third-party dependency needs a written reason in its PR (see *Language and Go conventions*). Vendor-maintained types are the one expected exception.
- **Deterministic.** All randomness goes through `Ctx.RNG` (`math/rand/v2`, PCG, seeded by `--seed`); the same seed and arguments give byte-identical output. Tests enforce this. Never range over a map to produce output.
- **Stay fast.** 100k events must generate in seconds; CI runs a 100k smoke test and the telemetry overhead gate.
- **Go only.** Accuracy is checked against real-world references (the corpus, vendor types, real captures).

> This repository is built to be a public open-source repository: **write everything as if it goes public tomorrow.**

## Language and Go conventions

Decided in ADR-0001: every module is written in **Go**.

- **Toolchain:** pinned in `go.mod` (`go` + `toolchain` lines) and used by CI. One module per repo, module path `github.com/LuD1161/<Repo>`.
- **Quality gates (CI):** `gofmt`, `go vet`, golangci-lint, `go test -race -cover ./...` with a coverage gate, and `go generate ./... && git diff --exit-code`. Stale generated code or docs fail the build.
- **Types are the contract.** Use vendor-maintained types where they exist (Google API and protobuf types, official SDK types) rather than hand-written structs, so a wrong field is a compile error. The event envelope comes only from the generated `envelope` package (`envelope.v1.json`). Never redefine it.
- **Docs are generated.** CLI reference, config reference, and any table that lists scenarios, rules, topics or fields are produced by `go generate` from the code that defines them. Never hand-edit generated files; they say so in a header comment.
- **Telemetry the Go way:** `sync/atomic` counters and in-memory histograms, written locally at exit or on demand. `pprof` is available behind a flag for profiling. Prove the overhead with `testing.B` benchmarks run with telemetry on and off (see *Evidence and telemetry*).
- **Errors and logs:** wrap errors with context (`fmt.Errorf("…: %w", err)`). Use structured logs (`log/slog`) to stderr, never secrets in logs.
- **Dependencies:** standard library first. Each new module dependency is justified in the PR (and in an ADR if it is significant). Run `go mod tidy`. Licenses must be compatible with open source.

## Evidence and telemetry

We are big on telemetry. These rules apply to every change, PR, ADR and README in this repo.

1. **Claims are data-driven.** "Faster", "more accurate", "fewer false positives", "fixed", "improved": every such claim links to measurements. That means before-and-after numbers from the same harness, the exact command that produced them, and where the raw output lives. No numbers, no claim.
2. **Capture from day one.** Telemetry that was never captured cannot be recreated later. New components ship their counters, timings and outcome records in the **first** PR, not as a follow-up. If you can't measure it yet, say so explicitly in the PR.
3. **Transparent and local.** Telemetry is written where the run happens, as plain, documented files (JSONL, CSV) or stdout/stderr. Nothing is sent anywhere by default. Any export is an explicit, documented opt-in. Anyone can read exactly what was recorded.
   - One documented exception: release binaries run an update check on each run (docs/stability.md, "Network use"). It sends only the version and OS/arch in the User-Agent, and `SIMPLE_EVENTS_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, `CI` or `update_check: false` in the configuration turn it off. Any change to what it sends needs a new entry in docs/decisions.md.
4. **Never taint the measurement.** Telemetry must not change the process it measures. If a high-speed generator slows down because of its own telemetry, the numbers are wrong.
   - Keep it off the hot path: cheap in-memory counters and aggregates, sampling where needed, written once at the end or from a background thread. Never synchronous I/O per event.
   - Prove it: benchmark with telemetry on versus off. Overhead above the measurement noise is a bug.
5. **Reproducible numbers.** Every measurement records its inputs: version or commit, seed, arguments, data set, and machine. A number that can't be regenerated isn't evidence.

## House rules

1. Assume every file, commit, issue and fixture becomes public. Never include credentials, tokens, real account IDs or ARNs, or real names, emails, hostnames, endpoints or IPs.
2. Details of any real organization and its internal systems are **out of scope**: no code, config, comment or fixture may reference or copy them.
3. Secrets come from environment variables or a secret manager: never committed, never echoed in logs or CI output.
4. Commit messages explain the *why*. No internal ticket codes or agent-tool chatter.
5. License: Apache-2.0 (see `LICENSE`). Don't add per-file license headers.
6. Work is tracked in this repository's issue tracker; the repo keeps no separate todo list.

## Changelog and releases

- Every user-visible pull request adds one line under `## Unreleased` in `CHANGELOG.md` (group: Added, Changed, Fixed or Security; link the PR number). A change nobody can see (CI, refactor, tests only) gets the `skip-changelog` label instead. The `changelog` workflow fails a PR that does neither.
- Cutting a release (the maintainer approves each step that publishes):
  1. Move the `## Unreleased` content to `## vX.Y.Z - YYYY-MM-DD`, with a `### TL;DR` of 2-4 one-sentence bullets, each starting with a verb, above the `### Added / Changed / Fixed / Security` entries. Leave an empty `## Unreleased` on top.
  2. Optional: add a release summary SVG under `docs/releases/` in the `docs/brand/` style.
  3. Run `goreleaser check`. For a local dry run: `goreleaser release --snapshot --clean --skip=sign,sbom,publish`, then delete `dist/`.
  4. Tag `vX.Y.Z` and push the tag, only with the maintainer's approval.
  5. The `release` workflow runs CI, then GoReleaser builds archives, `checksums.txt`, SBOMs and a keyless cosign signature, and creates a DRAFT GitHub release with the CHANGELOG section as notes. The maintainer reviews and publishes it by hand.
- Verify a download (with `checksums.txt`, `checksums.txt.sig` and `checksums.txt.pem` from the release):

```sh
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/LuD1161/SimpleEvents/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```
