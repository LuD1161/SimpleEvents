# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Dates are ISO-8601. Every user-visible change adds a line under `## Unreleased`.

## Unreleased

### TL;DR

- **Generate** synthetic audit logs for AWS CloudTrail, Okta, GCP audit, GitHub and Google Workspace from one Go binary, with labelled ground truth.
- **Score** detector output against the labels, and check accuracy, reliability and throughput with the built-in evaluation harness.
- **Release** signed archives with SBOMs from a tag, as a draft GitHub release the maintainer publishes.

### Added

- Synthetic audit logs for AWS CloudTrail, GCP audit, the GitHub audit log and Google Workspace, with labelled ground truth.
- Okta System Log source and cross-source Okta and AWS stories.
- Stratus/ATT&CK technique mapping and load profiles.
- Poison records (`--poison`) and a `replay` subcommand.
- `score` command; golden, fuzz and benchmark tests; coverage in CI.
- `NoEvent` labels for real changes that leave no audit record.
- Curated CloudTrail fixture export with expected-attribution sidecars.
- Accuracy, throughput and reliability evaluation harnesses.
- Event catalog: when each event fires, the UI action behind it and its transitive events.
- Release automation: GoReleaser, signed archives with checksums and SBOMs as a draft release, and this changelog with a CI check.
- Apache-2.0 licence and a contributing guide.
- A goroutine-leak check that fails the build (Go 1.27 goroutineleak profile).
- Configuration file for the fictional company: a built-in `default.yaml`, `--config FILE` on `generate` and `world`, `config default|show|check`, strict validation with line numbers, and a generated reference (`docs/config.md`) and JSON Schema.
- The configuration now shapes the traffic too: the default source mix (`mix`), delivery defaults (`delivery`, still overridden by the flags), and every share behind each source's baseline (`<source>.baseline`), validated so share groups sum to 1. Baseline identities are stable: a person uses a few addresses (`identities.ips_per_person`, one per day in every source), an IAM user keeps one access key for the run, and an IAM Identity Center session keeps its key for `aws.baseline.session_hours`; scenario events keep fresh ones. Seeded output changes.
- Per-incident detection scoring: `score --match incident` unions truth and predicted detections across the events of an incident, so an alert on any step of an attack counts as one hit, and reports incident recall; event mode stays the default, and the result and table now name the match mode in use.
- HTTP sink options: a repeatable `--http-header`, `--http-format splunk-hec` and `elastic-bulk` envelopes with `--elastic-index`, and POST retries with backoff on server errors and connection failures.

### Changed

- Attribution edge cases covered: role chaining, cross-account access, federation and ambiguous users.
- The fictional company is diverse and spread across time zones: 17 people with home cities on five continents, baseline traffic that follows each person's local working hours instead of one UTC band, and impossible-travel sign-ins from a city at least 5000 km from the person's home.
- Always-on strict spec conformance for all five sources.
- AWS `WebIdentityUser` events verified against a real capture.
- Toolchain moved to Go 1.27.4, with Dependabot for modules and actions.
- README and diagrams reworked: planted-incident example, architecture and benchmarks, brand palette, logo header and badges.
- Documentation, help text and comments no longer use em dashes.
- Okta is in the default source mix (aws 0.5, gcp 0.25, okta 0.25); github and workspace stay opt-in. Seeded output of a run without `--sources` changes.

### Fixed

- AWS console sessions carry `tlsDetails` to match real records.
- AWS baseline: Auto Scaling reads use the service-linked-role identity.
- Stream mode clamps every delivery to the window end.
- Stream mode memory use: generate baseline times and cap the CI session pool.
- Out-of-range flags are rejected, and `score` refuses empty predictions.
- Docs state that byte-identical runs need a pinned `--end`.
- `score` reports a ratio with an empty denominator as `n/a` (`null` in JSON) instead of 1.000, and a `--fail-under` gate on it fails; it refuses a truth file with no label rows and predictions that match no labelled event.
- `generate -n` smaller than the default scenarios plants fewer incidents (or none) with a note on stderr instead of failing; with explicit `--scenarios` or `--per-scenario` the error says how large `-n` must be.
- `generate` exits 2 with a message naming the flag for every unusable flag value (`--profile`, `--format`, `--layout`, `--sources`, `--scenarios`, `--start`, `--end`), for `--layout bucket` without `-o DIR`, and for an unexpected argument; `scenarios`, `world` and `score` reject unexpected arguments the same way.
- Configuration type errors name the file, line and key path (`c.yaml:32: company.working_hours.outside_hours_weight: expected a number, got "lots"`) instead of the YAML decoder's message, and a misspelled required key is reported once, as the unknown key with its suggestion.
- Okta impossible travel: the sign-on policy event now allows the far sign-in (no MFA event answers a challenge) and carries the same proxy flag as the sign-in; baseline policy evaluations come from home and no longer report a new location and device. The baseline share `okta.baseline.new_geo_challenge` is renamed `okta.baseline.mfa_challenge` (a re-verification from the usual place). Seeded Okta output changes.
- `version` reports the module version for a `go install ...@vX.Y.Z` build instead of a hard-coded development version.

### Security

- No security fixes yet. Release archives are signed with keyless cosign and ship an SBOM, see "Changelog and releases" in CONTRIBUTING.md.
