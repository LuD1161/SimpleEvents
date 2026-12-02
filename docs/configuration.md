# Configuration

How the fictional company and its traffic are configured, and how logging works. Back to the [README](../README.md).

## Configuration

Everything about the fictional company (people, networks, AWS accounts and resources, GCP projects and resources, the Okta org, the GitHub organization, the Workspace tenant) and the shape of its traffic comes from one YAML file. The generator's code only knows how to build a record and schedule a sequence; every rate, weight, count, gap, network and behaviour rule is a key, with today's realistic values in the built-in default. Each source has the same blocks: `baseline` (what fills the events `-n` gives the source: shares, and weighted read mixes such as `aws.baseline.reads`), `events.<object>` and `lookalikes.<object>` (planned objects that follow the clock, each with one rate key, `per_day`, `per_workday`, `per_week` or `per_month`, plus its own knobs), and `schedule` (how planned objects fit into `-n`). Shared blocks are `identities` (stable addresses, VPN and carrier days, business trips), `networks` and `network_owners` (each range and what IP intelligence says about it) and `attackers` (which networks planted attacks come from). For example, an invitation flood is a change to two keys of a copy of the default (`simple-events config default > flood.yaml`):

```yaml
github:
  schedule: {max_share: 1, max_wait_minutes: 120, counts: exact}
  events:
    org_invite_member: {per_day: 100000, accept_hours: {min: 1, max: 48}}
```

and `generate --config flood.yaml --sources github -n 400000 --start 2026-11-02T00:00:00Z --end 2026-11-03T00:00:00Z` writes exactly 100,000 `org.invite_member` events (a test checks this). The full list of knobs and why each default was chosen is in [docs/decisions.md](decisions.md). Without `--config`, the built-in default is used: it is compiled into the binary, and `simple-events config default` prints it. To change the company, start from that file and pass yours:

```bash
simple-events config default > company.yaml      # edit it
simple-events config check company.yaml          # strict validation: unknown keys, references, synthetic values
simple-events generate --config company.yaml -n 20000 --seed 1 > events.jsonl
```

A file passed with `--config` replaces the default entirely: nothing is merged, and no file is ever read implicitly. Leaving a source's section out makes that source unavailable. Values must be synthetic (example domains, RFC 5737 addresses) unless `--allow-real-values` is given. Each run names the configuration and its SHA-256 on stderr. Every key, the rules and the full default are in the [configuration reference](config.md); the JSON Schema is [docs/config.schema.json](config.schema.json).

### Logging

stdout carries only data (events, JSON, tables, the score report); everything else goes to stderr as log lines such as `simple-events: 20,016 events in 0.7s (29,463/s); 312 from 30 scenarios`. Every command takes `--log-level error|warn|info|debug` (default `info`), `-q`/`--quiet` (same as `warn`), `-v`/`--verbose` (same as `debug`) and `--log-format text|json`. Giving two of `-q`, `-v` and `--log-level` is a usage error. Errors always show. The text format prefixes warnings with `warning:` and debug lines with `debug:`; the JSON format writes one object per line with `time`, `level` and `msg`, plus any fields. Debug detail is logged once per run, never per event, so it does not slow the generator.

| Level | What it shows |
|---|---|
| `error` | fatal errors and failed `score` gates (`FAIL: ...`) |
| `warn` | a `-n` too small for every incident, a high share of planted events, unknown detection names in `score`, a telemetry file that could not be written, each HTTP retry and how long it waits |
| `info` | the configuration in use, the `generate` summary, `replay`'s line count, what an HTTP output sent, the files `world` wrote |
| `debug` | the seed, time window, count, source mix, scenario plan and output paths of a `generate` run |
