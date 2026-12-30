# How it works

How `generate` builds its output, and how the code is organised. Back to the [README](../README.md).

## How it works

`generate` mixes **baseline traffic** (routine activity by the fictional company's people and automation) with **scenario incidents** (labelled attacks, mistakes and edge cases) and emits events in delivery order. The company is spread across time zones, and baseline traffic follows each person's local working hours (09:00 to 18:00 on weekdays in their home city by default): the busiest hours are those when the most people are at work, and who acts at a given moment is weighted by who is working then. Baseline identities are stable, as in a real company: each person uses a few addresses (one per day, the same in every source), and an IAM Identity Center session keeps its key for `aws.baseline.session_hours`. Long-lived credentials follow a **credential plan** drawn from the seed before any event exists (`identities.lifecycle`): an IAM user's access key is created, rotated (new key, callers move, old key disabled, then deleted) and sometimes left active, at exact times, and every record, baseline or scenario, signs with the key the plan says is live then. The plan's changes are pinned CreateAccessKey, UpdateAccessKey and DeleteAccessKey records with timeline truth; a call signed with a key that is no longer live is rejected and leaves no record, only a NoEvent label (`auth_rejected`). Scenario events come from fresh addresses, so "new address" detections fire on incidents, but they sign with the user's real planned key: a stolen key is a key the user has. **Incidents are placed first and generated once:** every incident gets its slot (a start, and a scale below 1 only when the window is short), then each scenario's `Plan` binds the keys it signs with and schedules the changes it owns on the plan (a bound key stays active until the incident's last use; `revoked_key_used` disables the key it stole), the plan is frozen, and only then are incidents generated, at their final times, never moved. A scenario whose minimum scale a short window cannot hold, or that finds no free subject, is left out with a warning (and fails the run only when it was named). The design is [ADR-0001](adr/0001-credential-lifecycles.md) and [ADR-0002](adr/0002-credential-lifecycles-design.md). Changes follow the clock, not `-n`: each CI repository deploys a few times per working day (`<source>.events.deploy`: one CI session and a refresh read plus a write for each of a few resources it owns), people change resources outside Terraform about once a week (`events.hand_change`), and organization and admin changes such as GitHub invitations or Workspace renames happen a few times a month (`github.events`, `workspace.events.admin`), so a week holds the same changes at `-n 20000` as at `-n 2000000`, and more events add routine reads and sign-ins. Planned objects are spread over each day in proportion to the company's activity, with fractions carried from day to day (`<source>.schedule.counts: exact`), so any window holds the configured rate rounded. They take routine slots: if `-n` leaves a source too few (at most `schedule.max_share` of its slots, each sequence waiting at most `max_wait_minutes`), sequences are dropped, counted per object in the run telemetry (`planned`) and reported in a warning that names the `-n` that would carry them; nothing is dropped silently. Every write is a real change from the resource's current state (`<source>.writes.repeat_identical: false`): a policy is attached only while detached, each Lambda deploy ships new code, a parameter gets a new version. The baseline also holds benign lookalikes of the planted attacks (see [Lookalikes](scoring.md#lookalikes)). The reasons behind these numbers are in [docs/decisions.md](decisions.md). Delivery order is event time, except for events deliberately delivered late or twice, which real log pipelines do too. Load profiles change delivery timing only: `steady`, `spiky` (bursts at 10-50x), and `outage` (nothing delivered for a while, then the backlog floods out). Labels never change with the profile.

The same seed and arguments give byte-identical output. All randomness comes from one PCG generator seeded by `--seed`. The window ends at `now` unless pinned, so two runs that should be byte-identical must pin the same `--end` (or the same `--start` when `--rate` is set: the window is then start + count/rate and `--end` is ignored; the CI smoke test pins `--end`).

Outputs: JSON Lines to stdout, a file or a `.gz` file, HTTP batches (NDJSON POSTs), or `--layout bucket`, which writes the folder layouts the AWS CloudTrail S3 export, GCP log export and (as a plausible log-shipper shape) Okta use. Other sources have no bucket layout: a `--layout bucket` run that would include one (in `--sources` or through a scenario) is refused before anything is written. A file is written once its time window (5 minutes for CloudTrail, an hour otherwise) ended 20 minutes before the newest event, so memory stays bounded and a live stream lands files as it goes; a record later than that goes into a new file for the same window. CloudTrail files are named, as CloudTrail names them, by delivery time: the newest record in the file plus a lag (`delivery.bucket`), so the name is after every record in it, and records inside a file are not strictly time ordered.

## Architecture

One seeded RNG stream drives everything, so the output is a pure function of `--seed` and the flags. Sources generate records; the engine owns only delivery timing. Files a user writes are only ever inputs a command is given, for example a configuration (`--config`, `config check`), predictions and a truth file (`score`, `score-timeline`), scenario files (`generate --scenario-file`, `scenarios check`, `scenarios plan`) and a JSON Lines file to re-send (`replay`).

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

- **Sources are plugins over one contract** (`sdk.Source`): `Baseline` for routine traffic, `Scenarios` for labelled incidents, `Retime` to keep timestamps consistent for incidents of scenarios still on the older `GenAt` contract, which the engine squeezes and moves after generating them (scenarios on `Gen` are placed before they are generated and never moved; `Retime` goes once every source has moved over). Adding a source is one folder under `sources/` written against the public `sdk` packages, plus one blank import in `sources/all` (start from `sources/_template` and [docs/adding-a-source.md](adding-a-source.md)); the CLI, engine and harnesses pick it up without changes (the reliability harness discovers sources from `generate --help`).
- **The engine never invents content.** It places scenario events, decides what is delivered late, twice, or during an outage, and paces `--rate` streams; every byte of record content comes from a source.
- **Labels travel with events.** One label line per event, written in lockstep with it, including poison rows, plus label-only NoEvent rows; scoring joins them on `event_id`, which is what makes it exact rather than approximate. Line numbers of the labels file do not match the output: NoEvent rows sit between the others, and the bucket layout and HTTP outputs split records over files or requests.
- **The record shape is the contract.** Each source's output is checked field-by-field against the vendor's own Go type (or real recorded shapes, for AWS) in CI, so a schema drift is a build failure, not a surprise downstream (see [Accuracy](results.md#accuracy)).
