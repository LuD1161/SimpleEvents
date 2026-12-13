# How it works

How `generate` builds its output, and how the code is organised. Back to the [README](../README.md).

## How it works

`generate` mixes **baseline traffic** (routine activity by the fictional company's people and automation) with **scenario incidents** (labelled attacks, mistakes and edge cases) and emits events in delivery order. The company is spread across time zones, and baseline traffic follows each person's local working hours (09:00 to 18:00 on weekdays in their home city by default): the busiest hours are those when the most people are at work, and who acts at a given moment is weighted by who is working then. Baseline identities are stable, as in a real company: each person uses a few addresses (one per day, the same in every source), a long-lived IAM user keeps one access key for the run, and an IAM Identity Center session keeps its key for `aws.baseline.session_hours`. Scenario events use fresh addresses and keys, so "new address" and "new key" detections fire on incidents, not on routine traffic. Changes follow the clock, not `-n`: each CI repository deploys a few times per working day (`<source>.events.deploy`: one CI session and a refresh read plus a write for each of a few resources it owns), people change resources outside Terraform about once a week (`events.hand_change`), and organization and admin changes such as GitHub invitations or Workspace renames happen a few times a month (`github.events`, `workspace.events.admin`), so a week holds the same changes at `-n 20000` as at `-n 2000000`, and more events add routine reads and sign-ins. Planned objects are spread over each day in proportion to the company's activity, with fractions carried from day to day (`<source>.schedule.counts: exact`), so any window holds the configured rate rounded. They take routine slots: if `-n` leaves a source too few (at most `schedule.max_share` of its slots, each sequence waiting at most `max_wait_minutes`), sequences are dropped, counted per object in the run telemetry (`planned`) and reported in a warning that names the `-n` that would carry them; nothing is dropped silently. Every write is a real change from the resource's current state (`<source>.writes.repeat_identical: false`): a policy is attached only while detached, each Lambda deploy ships new code, a parameter gets a new version. The baseline also holds benign lookalikes of the planted attacks (see [Lookalikes](scoring.md#lookalikes)). The reasons behind these numbers are in [docs/decisions.md](decisions.md). Delivery order is event time, except for events deliberately delivered late or twice, which real log pipelines do too. Load profiles change delivery timing only: `steady`, `spiky` (bursts at 10-50x), and `outage` (nothing delivered for a while, then the backlog floods out). Labels never change with the profile.

The same seed and arguments give byte-identical output. All randomness comes from one PCG generator seeded by `--seed`. The window ends at `now` unless pinned, so two runs that should be byte-identical must pin the same `--end` (or the same `--start` when `--rate` is set: the window is then start + count/rate and `--end` is ignored; the CI smoke test pins `--end`).

Outputs: JSON Lines to stdout, a file or a `.gz` file, HTTP batches (NDJSON POSTs), or `--layout bucket`, which writes the folder layouts the AWS CloudTrail S3 export, GCP log export and (as a plausible log-shipper shape) Okta use. Other sources have no bucket layout: a `--layout bucket` run that would include one (in `--sources` or through a scenario) is refused before anything is written. A file is written once its time window (5 minutes for CloudTrail, an hour otherwise) ended 20 minutes before the newest event, so memory stays bounded and a live stream lands files as it goes; a record later than that goes into a new file for the same window. CloudTrail files are named, as CloudTrail names them, by delivery time: the newest record in the file plus a lag (`delivery.bucket`), so the name is after every record in it, and records inside a file are not strictly time ordered.

## Architecture

One seeded RNG stream drives everything, so the output is a pure function of `--seed` and the flags. Sources generate records; the engine owns only delivery timing; nothing but `score` reads a file a consumer wrote.

```mermaid
flowchart TB
    subgraph gen["simple-events generate"]
        cli["internal/cli: flags → engine.Plan<br/>(window, mix, scenarios, profile, rates)"]
        eng["internal/engine.Generate: baseline + scenarios<br/>in delivery order: late, duplicate, outage, pacing"]
        run["internal/engine.Run: render, poison injection,<br/>sink writes, pacing, telemetry"]
        cli --> eng --> run
    end

    core["internal/core: Registry, Ev, Label;<br/>one seeded PCG stream (Ctx)"]
    subgraph sources["sources: one folder per vendor type"]
        aws["aws.cloudtrail"]
        gcp["gcp.audit"]
        gh["github.audit"]
        okta["okta.system_log"]
        wsp["google.workspace"]
        story["cross-source stories<br/>(aws + okta)"]
    end

    world["internal/world: the fictional company:<br/>people, accounts, resources, repos"] --> sources
    corpus["internal/corpus: real-record shapes<br/>(values stripped, skeletons only)"] --> sources
    core --> sources
    sources -->|"Ev + Label"| eng
    noev["internal/noevent: changes that leave<br/>no audit record (label-only)"] --> eng
    poison["internal/poison: broken records<br/>(truncated, oversized, mutated)"] --> run

    run --> sinks["internal/sinks<br/>stdout · file · .gz · http · bucket"]
    run --> tel["internal/telemetry → run.json"]
    run -->|"truth labels (JSONL)"| score

    score["simple-events score: internal/score:<br/>attribution, ClickOps, detection metrics + gates"]
    mut["detector under test<br/>(detections · attribution · exactly-once core)"] -->|"predictions (JSONL)"| score

    eval["eval/accuracy · eval/reliability<br/>→ eval/results/*.md"] -.->|measures| gen
```

- **Sources are plugins over one contract** (`sdk.Source`): `Baseline` for routine traffic, `Scenarios` for labelled incidents, `Retime` to keep timestamps consistent when delivery moves. Adding a source is one folder under `sources/` written against the public `sdk` packages, plus one blank import in `sources/all` (start from `sources/_template` and [docs/adding-a-source.md](adding-a-source.md)); the CLI, engine and harnesses pick it up without changes (the reliability harness discovers sources from `generate --help`).
- **The engine never invents content.** It places scenario events, decides what is delivered late, twice, or during an outage, and paces `--rate` streams; every byte of record content comes from a source.
- **Labels travel with events.** One label line per event, same order, generated in lockstep, including poison and NoEvent rows, which is what makes scoring exact rather than approximate.
- **The record shape is the contract.** Each source's output is checked field-by-field against the vendor's own Go type (or real recorded shapes, for AWS) in CI, so a schema drift is a build failure, not a surprise downstream (see [Accuracy](results.md#accuracy)).
