# Stability, telemetry and network use

What you can build on, the local run telemetry file, and every outbound connection simple-events makes. Back to the [README](../README.md).

## Stability

What you can build on today, and what may still change. A stable item changes only in a release whose CHANGELOG entry says so, and a breaking change raises the version number named below.

Stable:

- **Label rows** ([docs/label.schema.json](label.schema.json), label schema version 1, recorded in the run manifest): field names, types and meanings, and the closed vocabularies `attribution.kind`, `attribution.confidence` and `class`. Growth rule: a minor release may add optional fields, so the schema is open (no `additionalProperties: false`) and a reader must ignore fields it does not know. Renaming or removing a field, changing its meaning, or adding a value to a closed vocabulary raises the label schema version.
- **The run manifest** (`<labels>.manifest.json`), under the same rule.
- **The prediction row**: `event_id`, `attribution` (`kind`, `value`), `clickops`, `detections`, `actor_is_platform`.
- **`score --json`** (`schema_version` 1), **`score-timeline --json`** (`schema_version` 2) and the metric names `--fail-under` and `--fail-over` accept (listed in [docs/cli.md](cli.md)).
- **Names**: detection ids, scenario names, scenario classes, source kind strings (`aws.cloudtrail`, `gcp.audit`, `okta.system_log`, `github.audit`, `google.workspace`), `--sources` names, and the incident id format `<scenario>-<n>` (unique within one run).
- **The CLI**: commands, flags and their defaults, and exit codes (0 success, 1 a failed run or gate, 2 a usage error, 10 `update --check` found a newer release).

Not stable yet:

- The Go packages under `sdk/` (marked experimental) and every exported symbol under `sources/`.
- The text report of `score`, log lines and warnings: parse `--json` instead.
- Record content beyond each vendor's schema: values follow the configuration and its realism defaults, which improve between releases. The same version, seed, arguments and configuration give byte-identical output; a new version may not.

## Run telemetry

`simple-events generate --telemetry run.json` writes one JSON document when the run ends (also on a closed pipe, Ctrl-C or SIGTERM). It is local only: nothing is sent anywhere, and nothing is written until the end. Counters are `sync/atomic` values and in-memory maps; no timer runs per event. `--cpuprofile FILE` writes a pprof CPU profile.

| Field | Meaning |
|---|---|
| `telemetry_version` | Format version (currently `1`). Fields may be added; a rename or removal bumps it. |
| `status` | `ok`, `broken_pipe`, `interrupted` or `error` |
| `inputs` | `package_version`, `git_commit` (from the build's VCS info, else `null`), `seed`, `args` (every flag, defaults included, plus `config_sha256`: the SHA-256 of the configuration in effect), `go`, `platform`, `cpu_count` |
| `timings` | `wall_seconds`, `cpu_seconds` (process CPU time), `phases_estimated_seconds` (`generation`, `rendering`, `sink_writes`, `unattributed`), `phase_sample_iterations`, `phase_method` |
| `throughput` | `events_per_second`: emitted events (duplicates and poison included) divided by wall seconds |
| `counts` | `events`, `by_source`, `by_scenario` (`baseline` and `poison` included), `by_detection`, `by_poison_class`, `duplicates`, `late_deliveries`, `no_events` and `no_events_by_reason` (label-only NoEvent changes, not counted in `events`) |
| `bytes` | `events_written` and `labels_written`: serialized, uncompressed bytes handed to the sink |
| `memory` | `peak_rss_bytes` (the process's resident-memory high-water mark from `getrusage`; 0 where the platform has none), `peak_heap_bytes` (largest heap-object bytes, live and not yet swept) and `peak_heap_live_bytes` (largest live heap marked by a garbage collection that finished during the run, 0 if none finished; `peak_heap_bytes` is never below it), both read every 50 ms from a goroutine of their own through `runtime/metrics` (no stop-the-world, nothing on the generate loop; a peak shorter than 50 ms can be missed), and `method`. The closing stderr line also gives the peak heap and peak RSS in MB |
| `planned` | Per source: `slots` (the events `-n` gave it), `used` (slots planned events took), `max_share`, `background` (slots background sequences such as the API coverage runs took, outside `max_share`; absent when 0), and in `kinds`, per planned object (`events.deploy`, `lookalikes.helpdesk_mfa_reset`, ...) `planned` (sequences due inside the window), `started`, `finished`, `dropped` (slots passed within `max_wait_minutes` of the first one the sequence could take, to other work or the `max_share` cap), `delayed` (started more than `max_wait_minutes` late because the source had no slot in between, such as at night; also counted in `started`) and `unreached` (the run ended first), and `events` emitted. Counted once per sequence step, read once at the end |
| `part` | Only with `--parts` above 1: `part`, `parts`, `from` and `to` (the delivery-time span the part wrote, RFC 3339; `null` for the first part's start and the last part's end), `skipped_records` (records generated but left to the other parts) and `stopped_early` (the part ended at the end of its span). See [sending.md](sending.md#a-long-run-in-parts) |
| `lifecycle` | The credential plan (`identities.lifecycle`): `principals`, `segments` and `transitions` planned, `table_bytes` and `build_seconds` of its tables, `pinned_records` placed in the window, `dead_uses` (calls signed with a key no longer active: a NoEvent label, no record), what incidents did with it (`binds`, `holds`, `claims`, `revokes`, `deletes`, `refusals`) and the offboarding counts (`people`, `leaves`, `deactivations`, `cleanups`, `missed_cleanups`, `owned_leaves`) |
| `placement` | Incidents `placed` and `left_out`, and in `left_out_incidents` each one left out with its reason (`min_scale`: the window is too short for the scenario; `no_subject`: no free person, key or resource) |
| `scenario_files` | Only with `--scenario-file`: per file, `path`, `sha256`, `scenario`, `events_compiled`, `check_seconds`, `incidents`, `records`, `no_events` and `render_seconds` |
| `http` | Only when `--out` is a URL: `format`, `requests`, `retries`, `responses_429`, `responses_503`, `bytes_sent` (every attempt), `batches_split_by_size`, `backoff_seconds`, `throttle_seconds` (waiting for the rate limit), the limits in effect (`limit_requests_per_second`, `limit_max_request_bytes`, `limit_max_retries`, `limit_max_retry_wait_seconds`), `timed_flushes` (partial batches sent by `--http-flush-interval`; absent when 0) and, for `--http-format elastic-bulk` only, `bulk_items_retried` and `bulk_items_rejected`. Counted per request, never per event |

Phase method: every 1024th loop iteration is timed with a monotonic clock and the other iterations make no timer call. Generation is the gap between a sampled iteration ending and the next one starting; rendering is format conversion plus poison injection; sink writes include the labels file. Each mean is scaled to all iterations, so phases are estimates. `unattributed` is wall time minus the three phases. Sampling uses a fixed stride and never touches the generator's RNG, so output is byte-identical with telemetry on or off (a test checks this).

Overhead is gated: `SIMPLE_EVENTS_BENCH=1 go test ./internal/engine -run TestTelemetryOverhead -v` generates with telemetry off and on (same seed, interleaved, medians) and fails if the median is slower by more than max(3%, the run-to-run noise of the off runs). CI runs it, and the measurements for each change are in its pull request.

## Network use

simple-events makes only these outbound connections:

- **`--out` is an `http://` or `https://` URL** (`generate`, `replay`): POST requests to that URL with the generated records and any `--http-header` you add, paced and retried as in [Rate limits](sending.md#rate-limits). Write to a file or stdout to avoid it.
- **The update check.** simple-events checks for a newer release when it runs and prints a notice when one exists. Turn it off with `SIMPLE_EVENTS_NO_UPDATE_CHECK=1` (or `DO_NOT_TRACK=1`). Apart from that one request, it collects no telemetry.
- **`simple-events update`**, only when you run it: `GET https://api.github.com/repos/LuD1161/SimpleEvents/releases/latest`, then (when a newer release exists, and not with `--check`) `checksums.txt` and the archive for your OS and CPU from `https://github.com/LuD1161/SimpleEvents/releases/download/v<version>/`, following GitHub's redirects to its download hosts (`*.githubusercontent.com`). It sends the same User-Agent as the update check and nothing else. Only HTTPS to those hosts is accepted; a redirect anywhere else is refused. Proxies come from `HTTPS_PROXY` and `NO_PROXY`. Because you asked for it, `SIMPLE_EVENTS_NO_UPDATE_CHECK`, `DO_NOT_TRACK`, `CI` and `update_check: false` do not stop it; they turn off only the background check.
