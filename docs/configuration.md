# Configuration

How the fictional company and its traffic are configured, and how logging works. Back to the [README](../README.md).

## Configuration

Everything about the fictional company (people, networks, AWS accounts and resources, GCP projects and resources, the Okta org, the GitHub organization, the Workspace tenant) and the shape of its traffic comes from one YAML file. The generator's code only knows how to build a record and schedule a sequence; every rate, weight, count, gap, network and behaviour rule is a key, with today's realistic values in the built-in default. The sources share the same blocks: `baseline` (what fills the events `-n` gives the source: shares, and weighted read mixes such as `aws.baseline.reads`), `events.<object>` and `lookalikes.<object>` (planned objects that follow the clock, each with one rate key, `per_day`, `per_workday`, `per_week` or `per_month`, plus its own knobs; `okta` has no `events` block), and `schedule` (how planned objects fit into `-n`). Shared blocks are `identities` (stable addresses, VPN and carrier days, business trips), `networks` and `network_owners` (each range and what IP intelligence says about it) and `attackers` (which networks planted attacks come from). For example, an invitation flood is a change to two keys of a copy of the default (`simple-events config default > flood.yaml`):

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

### Recipe: many short role sessions

A change-tracking tool has to join each change to the record that opened its session, so the number of sessions can cost it more than the number of events. This recipe writes three days with more than 50,000 pod sessions, one in ten of which makes a change. Start from `simple-events config default > sessions.yaml`. Add `generate_resources` under `aws`, and under `aws.baseline` replace `events` and add `eks`:

<!-- recipe: role-sessions (internal/cli/recipe_test.go runs it) -->
```yaml
aws:
  generate_resources:            # the state machines pods start
    - {account: prod, type: state_machine, count: 100, managed_share: 1}
    - {account: staging, type: state_machine, count: 100, managed_share: 1}
  baseline:
    events: {reads: 0.45, eks: 0.55}
    eks:
      workloads: 100
      namespaces: 12
      pods: 2
      session_minutes: 15        # the shortest STS allows: a pod opens a new session every 15 minutes
      run_share: 0.01            # calls that start a Step Functions execution
      write_share: 0.02          # calls that change a resource
      write_kinds: [aws_s3_bucket, aws_ssm_parameter, aws_instance]
      started_before_window: 0.05
```

```bash
simple-events generate --config sessions.yaml --sources aws=1 --seed 1 -n 600000 \
  --start 2026-12-14T00:00:00Z --end 2026-12-17T00:00:00Z -o events.jsonl --timeline-truth truth.jsonl
```

That run took 15 seconds on a shared 16-core machine and wrote 78,577 `AssumeRoleWithWebIdentity` records, 8,108 of them (10.3%) for a session that changes something. For more sessions, raise `workloads` or `pods` and `-n` with them; for more sessions with a change, raise `run_share` or `write_share`.

### Preset: a large company

[docs/examples/large-company.yaml](examples/large-company.yaml) is the built-in default with the AWS options of a large account turned on: hundreds of IAM roles and security groups, hundreds to thousands of instances, and up to a hundred Step Functions state machines per account (`aws.generate_resources`), Lambda functions with their own execution roles (`aws.workload_roles`), reads that touch a few resources often and the long tail rarely (`aws.resource_skew`), EKS pods calling through their service accounts' roles (`aws.baseline.eks`), more read calls in the shapes the API coverage runs captured (`aws.baseline.captured`), Step Functions executions (`aws.events.start_execution`) and machine traffic such as SSM Agent reports, Run Command, image pushes and KMS grants (`aws.events.machine_noise`). Every one of these keys is off in the default. `go generate ./...` writes the preset from the default, so it keeps every other key of the default. Its rates are set for about 1.2 million AWS events a day; six busy hours of it:

```bash
simple-events generate --config docs/examples/large-company.yaml --sources aws=1 -n 300000 --days 0.25 > events.jsonl
```

To take only part of it, copy the blocks you want into your own file; [config.md](config.md) describes each key.

### Preset: posture noise

[docs/examples/posture-noise.yaml](examples/posture-noise.yaml) is the built-in default with routine security-posture writes by CI turned on (`aws.events.posture_writes`, 48 a day): new buckets, default encryption, Block Public Access with all four settings on, versioning and access logging turned on, a new KMS key, key rotation turned on, an RDP rule open to the internet revoked, VPC flow logs, EBS encryption by default, snapshot block public access, trail log file validation, ten-year log retention, a secret rotated, a strong account password policy, point-in-time recovery on a table, and tags. Each is a successful write the API coverage runs captured, replayed with its captured request and response against one of the company's buckets, security groups or its KMS key where the call names one; the preset's comments say what each write does. None opens access or turns a control off, so a posture detection that fires on this traffic is a false positive to look at. A day of it:

```bash
simple-events generate --config docs/examples/posture-noise.yaml --sources aws=1 -n 200000 --days 1 > events.jsonl
```

### Every coverage call once

`generate --coverage-once` replays each captured API coverage run once (one per service, `aws.events.api_run_once`), so every call `simple-events calls --where coverage` lists is in a small output. Give the aws source enough slots for the runs and their pauses; a warning names a run that did not finish:

```bash
simple-events generate --coverage-once --sources aws=1 --days 1 -n 12000 > coverage.jsonl
```

### Which AWS calls you can name

`aws.baseline.reads` takes the hand-built reads, and `aws.baseline.captured` takes about a thousand more read-only calls in the shapes the API coverage runs captured. `simple-events calls` lists every call the `aws` source can emit and where each can be used: the read mix (`reads`, `captured` or both), the scenario file action that makes it, and whether a coverage run makes it. `--where mix`, `--where scenario` or `--where coverage` keeps only the calls usable there, and `--json` prints one object per call:

```bash
simple-events calls --where mix
```

### Logging

stdout carries only data (events, JSON, tables, the score report); everything else goes to stderr as log lines such as `simple-events: 20,022 events in 0.6s (35,825/s); 593 from 47 scenarios; 10 no-event labels; peak heap 42 MB, peak RSS 72 MB`. Every command takes `--log-level error|warn|info|debug` (default `info`), `-q`/`--quiet` (same as `warn`), `-v`/`--verbose` (same as `debug`), `--log-format text|json` and `--color auto|always|never` (styling for people; JSON, events and labels are never styled). Giving two of `-q`, `-v` and `--log-level` is a usage error. Errors always show. The text format prefixes warnings with `warning:` and debug lines with `debug:`; the JSON format writes one object per line with `time`, `level` and `msg`, plus any fields. Debug detail is logged once per run, never per event, so it does not slow the generator.

While `generate` or `replay` runs, it reports progress on stderr: events (or lines) written so far, of how many when the total is known, the rate over the last 10 seconds, the time elapsed, an ETA when the total is known, and for `generate` the planted scenario events so far. `--progress auto` (the default) redraws one line in place every second when stderr is a terminal, and clears it before the run summary, so the summary prints exactly as before:

```text
[#########...........]  45% 455,226 of 1,000,000 events, 5,001/s, 1m31s elapsed, ETA 1m48s, 3 planted
```

When stderr is a file or a pipe it writes a plain line every 10 seconds instead, so a CI log stays readable (a ten-minute stream writes 60 lines):

```text
simple-events: progress: 455,226 of 1,000,000 events (45%), 5,001/s, 1m31s elapsed, ETA 1m48s, 3 planted
```

With `--log-format json` the same line is an info record every 10 seconds, `{"msg":"progress","events":...,"total":...,"per_second":...,"elapsed_seconds":...,"eta_seconds":...,"planted":...}`. `--progress always` draws the in-place line even when stderr is not a terminal, and `--progress never` turns progress off. `-q` and `--log-level warn` or `error` turn it off too, and in `auto` mode it stays off when events are written to the same terminal. Progress is never written to stdout. It reads the counters the run keeps anyway from a separate goroutine once per interval, so it does not slow the generator.

| Level | What it shows |
|---|---|
| `error` | fatal errors and failed `score` gates (`FAIL: ...`) |
| `warn` | a `-n` too small for every incident or for every routine change and lookalike the configuration plans, a high share of planted events, unknown detection names in `score`, a telemetry file that could not be written, each HTTP retry and how long it waits |
| `info` | the configuration in use, progress while `generate` or `replay` runs, the `generate` summary, `replay`'s line count, what an HTTP output sent, the files `world` wrote |
| `debug` | the seed, time window, count, source mix, scenario plan and output paths of a `generate` run |
