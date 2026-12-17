# ADR-0002: Credential and identity lifecycles, design note

Status: accepted. The design behind [ADR-0001](0001-credential-lifecycles.md). M1 (baseline key rotation) is built; M2 (people, place-first scenarios, dead use) is being built. Where the code differs from this note, the difference is listed under "Notes from the M2 build" at the end.
Targets: mainline (v0.2.0 and later; measured at 1b71850 and d80d8c2). The fix-branch registry (`internal/world/identity.go`: `AccessKeyAt` and `CreateAccessKey`, which exist only on `fix/aws-realism`) is retired. Its stable ids, scoped by account and user name, are folded into this design. On main, the random scenario key comes from `IAMUser` at `sources/aws/actors.go:137-140`.

**Scope.** The plan decides whether a credential is valid, not whether a call is allowed. Authorization failures (`AccessDenied`), MFA devices and console passwords are out of scope.

## Context

SimpleEvents builds a cast of people, users and roles, then generates events around it. Credentials have no lifecycle. Measured on main (3,000 events, 3 days, every AWS scenario 3 times; seeds 1 and 2 agree):

- `deploy-legacy` signs with 16 different access keys in one run. AWS allows two per user.
- The offboarded user `mateo-cli` has 3 keys, one per incident. Each is seen twice and never again.
- 150 keys are minted in the log, and 16 are never used afterwards (7 from `CreateAccessKey`, 9 from `AssumeRole`).
- The baseline IAM user's key id and principal id each appear under two accounts.
- Under squeeze 0.5, one `ci_terraform_apply` session shows three different `creationDate` values. Five of the seven other scenarios tried do the same. `Retime` shifts each event by its own delta (`sources/aws/aws.go:33-38`).

Structural causes in the engine:

1. **Incidents are generated in scenario-list order, not time order** (`internal/engine/engine.go:261-299`). An incident cannot see a change that a later-generated incident makes at an earlier time.
2. **Incidents are retimed after generation** (`engine.go:284-296`). Squeeze moves events but not durations, so a planned "use after revocation" can land before the revocation.
3. **Baseline work runs in cadence slots, which can start late or be dropped when `-n` is small** (`internal/cadence/cadence.go:82-90`). Clock-driven lifecycle changes cannot live there.
4. **Offboarding is a flag with no time**, so nothing in the log shows when access should have ended.

A detection team can spot all of this, and it blocks the most useful credential scenarios: a revoked key used after revocation, keys missed during offboarding, and a rotation that left the old key active.

## Decision

Lifecycle facts are planned from the seed alone, before any event exists, at exact times. The plan is then frozen. Events are still generated one at a time, and they only read the plan.

### 1. A provider-neutral model

```go
package lifecycle

type State uint8 // Absent, Active, Disabled, Deleted
type PersonID, PrincipalID, CredID uint32 // dense indexes into plan tables

type Principal struct {
    Provider Provider; Scope, Name string // Scope: AWS account, GCP project, GitHub org, Okta org
    Owner    PersonID                     // NoPerson for service identities
}
type Credential struct {
    Principal PrincipalID; Kind CredKind
    Ext      string // the id a log shows: AKIA..., GCP key id, token prefix
    NotAfter int64  // hard expiry in microseconds, 0 for none
}
type Transition struct {
    At     int64; Person PersonID; Cred CredID; To State
    Cause  Cause       // rotation, offboarding, cleanup, or scenario plus incident id
    Actor  PrincipalID // who performs the change
    Logged bool        // false when the provider writes no record
}
```

| Provider | Principal | Credential | Disable and delete |
|---|---|---|---|
| AWS | IAM user (keyed by account and name) | access key | UpdateAccessKey Inactive, DeleteAccessKey, DeleteUser |
| GCP | service account | service-account key | key disable, key delete |
| Okta | user | API token | suspend, deactivate, token revoke |
| GitHub | org member | PAT, deploy key | token revoke, member removal |

- **Sessions are not stored.** ASIA keys, Okta sessions and OAuth grants stay pure functions of seed, principal and time slot, as baseline SSO already is (`sources/aws/actors.go:66-80`). Storing them would make the plan grow with the event count.
- **Session validity comes from the Outcome table, not a blanket clip.** The capture (2026-12-13) showed that a GetSessionToken session kept working after its minting key was disabled, and after it was deleted, but failed once the user was deleted. That matches `docs/events.md:174` ("issued credentials keep working until expiry, and that gap is the story"). Each session kind names its parent: the IAM user for GetSessionToken, the role for AssumeRole, and none in the plan for SSO.
- **Resources are out of scope.** Main already tracks resource state and incarnations (`sources/aws/changes.go:283-308`, `internal/core/timeline.go:57-60`).
- **The plan is run state.** It never goes on `World`, which stays read-only.

### 2. Planning

- **Own random stream.** Each principal's history is drawn from a generator seeded with `Stable("lifecycle", principalKey)`, the same way NoEvent and trips are planned. The plan never draws from the main stream. Adding a principal or a scenario never changes another principal's history, and the plan doesn't depend on `-n` or the mix.
- **Window with lookback.** The plan covers `[Start - lookback, End]`. Changes before `Start` set the starting state and emit no events, so keys have a real age at the start of the window.
- **Rotation** is four transitions: create the new key, switch callers, disable the old key, delete it. Policy can leave the old key active. A configured share of callers switch late and so present a disabled key.
  - During the overlap, each caller is pinned to one key by a stable hash, so a script never alternates keys within seconds.
  - A user has at most two keys at once, enforced by the builder.
- **Offboarding is two facts, not one.** `left_at` is when the person left the company. The IdP deactivation is a separate, later action, either planned or owned by an incident. Cleanup of each principal the person owns counts from the deactivation, with a per-provider delay and a per-provider missed share. A missed cleanup is a planned fact and is labelled in the truth.
  - People marked `offboarded: true` in existing config get a `left_at` inside the lookback, before the window. Their deactivation can still fall inside the window, which keeps the six default Okta deactivations (`internal/config/default.yaml:57-60`), the offboarding story and `okta_user_deactivated` working. `offboarded: true` stays accepted, as the documented shorthand for "left before the window" (`docs/config.md:43`).
  - `ActivePeople(at)` uses `left_at`, so people who have left get no routine traffic, whether or not Okta has caught up.
- **Lifecycle records are pinned events.** The engine injects them at exactly `Transition.At` through the heap that already carries incidents, not through cadence slots. They count toward `-n`, as incidents do.

### 3. Scenarios: place first, generate once

```go
type Slot struct{ At, Scale float64; Incident string }

type Handles struct{ Cred CredID; Person PersonID; At int64 } // what Plan secured

type Scenario struct {
    // existing fields
    MaxSpan  float64                                    // upper bound on the incident's length, in seconds
    MinScale float64                                    // lowest allowed squeeze; default 0 (shrinks as today)
    Plan     func(b *lifecycle.Builder, s Slot) Handles // optional: lifecycle changes the incident needs
    Gen      func(c *Ctx, s Slot, h Handles) []Ev       // emits use events at final times
}
```

- The engine places every incident first, runs every `Plan`, freezes the plan, then runs every `Gen` with the `Handles` its `Plan` returned. This removes both the ordering bug and retime.
- `Plan` and `Gen` see the same `Slot`, so durations inside an incident are scaled consistently with its events.
- **Short windows keep working.** `MinScale` defaults to 0, so a scenario that only needs events in order shrinks as it does today and is never refused. A scenario with a session expiry sets a floor that keeps its shortest session at 900 seconds or more, the AWS minimum. When a floor can't be met, the incident is left out with a warning and a telemetry counter, the same path used today when `-n` is too small. The run fails only if that scenario was named on the command line. A test covers windows of 1 s, 10 s, 10 min, 1 h, 1 d and 7 d with `--scenarios all`, and all must exit 0.
- A scenario that needs existing state asks for it, for example `b.Need(RevokedCredential{Provider: AWS})`. A planned fact matches only if its dead interval contains the slot. Baseline keys are dead for days a few times a year, so most needs end up owned by the incident. That's expected.
- **Scenarios claim their subject.** The baseline plan is built first. Each incident then claims a subject that no other incident has claimed, and forces the fact it needs on that subject, such as a missed cleanup. It doesn't rely on `missed_share` happening to hit someone. Only three offboarded people own an IAM user today, while `--per-scenario 3` needs three subjects. If no subject is free, the builder creates one.
- An incident's own lifecycle change, such as the offboarding, is its first event, so the incident never starts before its cause.
- The engine asserts that no event is moved after `Gen`. `Source.Retime` is deleted once all sources have moved over.

### 4. The hot path

```go
type View interface {
    Signing(p PrincipalID, caller uint8, at int64) (CredID, State)
    PrincipalState(p PrincipalID, at int64) State
    ActivePeople(at int64) PeopleCursor // walks hires and leaves as deltas, no full list per change
    Ext(c CredID) string              // interned when the plan is built
}
```

- The data is columnar, one block of segments per principal. A lookup is two slice reads and a short scan, with no map and no allocation.
- Interned ids replace the SHA-256 that today's baseline runs on every IAM-user event (`sources/aws/actors.go:144-149`). Whether that's a net gain will be measured.
- Size estimate: 100k principals at 4 segments is about 5 MB. Today's world has tens of principals.
- Memory stays flat. Nothing per event is held. Measured today: 42,977 events/s and 53 MiB peak RSS at 1M events (`eval/results/throughput.md:56`).
- Parallelism later: the frozen plan is read-only, so time-chunk shards with their own `Stable` streams and an ordered writer can share it. That needs `c.Sessions` state and the single main stream removed first, and it changes output bytes once.

### 5. Using a dead credential

The outcome is data in a table keyed by provider, credential kind, state and API family:

```go
type Outcome struct {
    Logged    bool
    ErrorCode string
    Evidence  uint8  // Observed, Documented, Assumed
    Source    string // capture file or documentation URL
}
```

- **Observed in the capture (`dataset: AWS/simpleevents-deadcreds-2026-12-12`).** CloudTrail recorded every successful call (29 of 29), and none of the 39 calls rejected for a dead credential (disabled, deleted, never-existing, deleted-user key, or deleted user's session). So the AWS rows are `Logged: false`, and dead use renders as a NoEvent `auth_rejected` label. The one exception is the propagation window: IAM accepted the just-disabled key, and that success is logged like any other call.
  - A disabled, deleted, never-existing or deleted-user key fails with `InvalidClientTokenId` (STS and IAM), `InvalidAccessKeyId` (S3) and `AuthFailure` (EC2), all as HTTP 403.
  - Disabling a key took effect in about 7 s on STS, but IAM still accepted the key about 9 s after it was disabled. That's a short real window where a "dead" key works.
  - A GetSessionToken session survives its key being disabled or deleted. It dies when the user is deleted, and IAM always rejects it.
  - Expired sessions fail with `ExpiredToken` (STS, IAM, S3) or `RequestExpired` (EC2), and are not logged.
- A logged row renders a failure record with its error code. An unlogged row renders no event and writes a NoEvent label with a new reason, `auth_rejected`. It goes through `internal/noevent`, which already requires a citation for each template. A scorer then counts a visibility gap, not a miss.
- The sandbox capture matrix is a disabled key, a deleted key, a deleted user, an expired session, and a session whose minting key was disabled afterwards. Each is run against STS, IAM, S3 and EC2. For each, record whether a record is written, with which `errorCode` and `userIdentity`, and in which region and trail. Run this capture before building M2.
- Rows with `Assumed` evidence are off unless config opts in.
- **Truth for dead uses in ordinary traffic.** A stale caller still on a rotated-out key is a benign lookalike, so its failures carry a `noise` label and an alert on them isn't scored as a false positive. Dead uses inside `revoked_key_used` carry the scenario's detection.
- Lifecycle NoEvent labels carry the incident id when an incident owns the change, so they can be matched and attributed.

### 6. What shows the offboarding time

AWS has no record of someone leaving. So which record carries the time depends on the run:

- **Okta in the run:** the Okta deactivation event carries the deactivation time. `left_at` is earlier and lives in `world.json` and the truth. The person's timeline stays on the IdP side (Okta already tracks it per run, `sources/okta/scenarios.go:49`), and AWS reads the same planned time. Today's story places the deactivation 1 to 15 minutes before the first key use (`sources/stories/stories.go:65`). That stays, but it now comes from the plan.
- **AWS only:** the log has no offboarding evidence, only the cleanup records (UpdateAccessKey, DeleteAccessKey, DeleteUser) after the delay, or their absence. The times live in `world.json` (`left_at` and `deactivated_at`, alongside `offboarded`) and in the truth rows. The docs say so plainly.
- **In `offboarded_user_active`:** the key is still active only because cleanup was missed. The label carries `credential: {state, since}` and the offboard time.

### 7. Ground truth

- **No new file and no new row type.** Lifecycle changes go into the existing timeline truth. The entity is the IAM user, and a key is a collection member, the same way `AttachRolePolicy` is recorded. Pinned records carry `Ev.Changes`, so the existing scorer covers them.
- Rows gain a `cause` field (rotation, offboarding, cleanup, or incident id). They also gain a `pre_window` flag for state that existed before the window, and a NoEvent reason for unlogged changes.
- This ends the rule "only planted entities are in the truth" (`docs/timeline-truth.md:24`) once baseline rotations write rows. The doc changes in the same commit.

### 8. Invariants

These read output files only (events, labels and timeline truth), so they don't trust the plan that produced the output. They rebuild each key's intervals from the rendered `CreateAccessKey`, `UpdateAccessKey` and `DeleteAccessKey` records plus the pre-window rows. That's the log a detection team reads, so a render bug can't hide behind a correct flag. The checks count by `eventID`, because duplicates re-deliver a record. They skip poison and are checked before late delivery and outages are applied.

- **L1 No dead success.** No successful call names a credential or entity outside its lifetime. A failed call may name one: that is `revoked_key_used`.
- **L2 Log replay.** Replaying the lifecycle records in the log on top of the pre-window rows gives the truth state at every transition.
- **L3 One record per logged transition, for users and keys only in M1.** Each logged row matches one `eventID`. Each unlogged row matches one NoEvent label. Sessions are left out on purpose: in a 20,000-event baseline run, 601 of 786 SSO sessions and all 3,105 Auto Scaling sessions have no record that minted their key, and fixing that is separate work.
- **L4 Failures follow the table.** Each dead use matches its Outcome row, and no `Assumed` row is used without the opt-in.
- **L5 At most two keys per user** at any time.
- **L6 Determinism.** The same seed and config give the same bytes. Lifecycles are always on, so a change to output is allowed only at the two listed golden regenerations; every other change keeps the bytes identical to those before it. The plan is the same for any `-n` or mix.
- **L7 The rules can fail.** A mutation test corrupts one segment and requires L1 or L2 to report it.

These rules run as `sanity` rules in tests. A streaming `check` command for large runs (`sanity.Check` holds every event in memory) is not built in M2; it is a follow-up. They need the truth file, so they run only on runs that wrote `--timeline-truth`.

### 9. Config (mechanics in code, every number in config)

```yaml
identities:
  lifecycle:
    lookback_days: 400
    allow_unverified_outcomes: false
    credentials:
      long_lived_key:
        rotate: {per_month: 0.33}
        overlap_hours: {min: 1, max: 72}
        disable_to_delete_days: {min: 1, max: 14}
        left_active_share: 0.10
        stale_caller_share: 0.05
        stale_lag_hours: {min: 1, max: 48}
    offboarding:
      deactivation_lag_hours: {min: 0, max: 72}
      cleanup_delay_hours: {min: 1, max: 96}
      missed_share: {aws: 0.2, gcp: 0.1, github: 0.1, okta: 0.0}
aws:
  scenarios:
    revoked_key_used: {attempts: {min: 2, max: 6}}   # and its gaps; the full block is in internal/config/default.yaml
```

This is the block as built: there is no `enabled` switch, because lifecycles are always on (see the notes from the M2 build), and `pivot_share` was dropped.

`people[].left_at` and `people[].deactivated_at` are new optional times. `offboarded: true` still works and means "left before the window".

## Contract changes

- **`sdk.Scenario`** gains `MaxSpan` and an optional `Plan`. `Gen` takes a `Slot` (M2).
- **`sdk.Source.Retime`** is deleted after all sources have moved over (M3).
- **Outputs:** timeline truth gains `cause` and `pre_window` and holds baseline rows; labels gain an optional `credential` field (not built in M2; a follow-up); NoEvent gains the reason `auth_rejected`.
- **`world.json`:** `offboarded` (`internal/world/describe.go:29`) stays, and gains `left_at` and `deactivated_at`, since detectors read it.
- **Placement:** an incident whose `MinScale` can't be met is left out with a warning, and exit stays 0 unless the scenario was named. Exit codes are stable (`docs/stability.md:16`).
- **New command:** `check`, which streams L1 to L7 over output files. Not built in M2; a follow-up.
- **Events catalog:** `UpdateAccessKey` and `DeleteAccessKey` are new rows in `docs/events.md`, each with a citation and a record shape.
- **`auth_rejected`:** a constant in `core.NoEventReasons` (`internal/core/label.go:141`), a cited row in `docs/scoring.md`, and the regenerated text in `docs/label.schema.json:201`. No schema version bump is needed.
- **Template sources:** `sources/_template/source.go:73` and `sources/example/example.go:42` drop `Retime` when it's deleted.
- **Pre-window rows:** these get a fixed `source_event_id`, and tools aren't expected to output them.
- **Docs:** `docs/architecture.md:7` says scenario events use fresh keys, and `docs/timeline-truth.md:24` says only planted entities are in the truth. This design reverses both.
- **Config:** a new `identities.lifecycle.*` block, and `people[].left_at` and `people[].deactivated_at`.
- **Golden files** are regenerated once in M2 (incident placement) and once in M3 (if sharding lands). Each regeneration comes with an explained diff.

## Options considered

1. **Check key status wherever a key is picked.** Scattered, and still wrong after retime. Rejected.
2. **Mutate the shared world while generating** (the fix branch). Times disagree with final event times, and the world stops being read-only. Rejected.
3. **Plan intents for every event, retime them, then render** (draft 1). This moves retime instead of removing it, holds every event in memory (estimated 0.6 to 2 GB at 10M), and delays the first event of a stream. Rejected.
4. **Keep retime, and add a `Finalize` hook that fills credential slots after placement.** This is the smallest contract change, and it fixes M1-style baseline reads. It doesn't fix durations under squeeze or the scenario ordering bug. Kept as a fallback if place-first proves too costly in M2.
5. **A frozen lifecycle plan, with incidents placed first and generated once.** Chosen.

## Milestones

The perf harness for every milestone: 1M events, `--scenarios all`, `/dev/null` output, seed 1, CPU time from `--telemetry`, 8 interleaved before-and-after pairs after one warm-up. Publish the raw pairs, the commit and the command.

**The speed gate is 4%.** On unchanged code, the same binary run 16 times varied with a 1.90% stdev. A 2% gate failed 39% of the time on no change, while a 4% gate never failed in 40,000 bootstrap draws.

**Rollout.** M1 is a development stage, not a release, and its flag is hidden. The public flag ships with M2, because before that, background traffic and attacks disagree about the same keys. When the default flips to on is the owner's decision (question 6).

**M1: the plan, AWS access-key rotation, baseline only. Hidden flag.**
- Builds: the `lifecycle` package, the view, pinned Create, Update and DeleteAccessKey records, timeline-truth rows, L1 to L3 and L5 to L7, and telemetry (plan build time, segments, table bytes, pinned records) written once at the end.
- Done when:
  - with lifecycle off, the golden files are byte-identical;
  - with it on, `--scenarios none` and a high rotation rate, 50 seeds at 100k events show zero violations, and each run has at least 5 creates, 5 disables and 5 deletes;
  - median CPU time is within 4% of before, both off and on;
  - RSS is within 2 MiB of baseline;
  - `Signing` takes 20 ns/op or less with 0 allocs;
  - the plan builds in under 80 ms for 100k principals over 90 days plus the 400-day lookback on the `Builder.Grow` path the engine runs (restated from an unmeasured 50 ms estimate; measured about 60 to 63 ms after the leftover-key cleanup; measured by hand, CI has no such check).

**M2: people, scenarios, dead use.**
- Also in scope (from the scenario language): a person may leave inside the window when a scenario file owns that leave (`core.person.leave`). Routine traffic for that person stops at `left_at`, and the baseline schedules no cleanup for a person a file offboards: the file owns the cleanup, or the planned missed cleanup.
- Builds: `left_at` and planned deactivations, with fan-out and missed cleanup; `ActivePeople`; `MaxSpan`, `MinScale`, `Slot`, `Plan` and `Handles`; no retime for AWS scenarios, with the two AWS and Okta stories each converted whole (`sources/stories/stories.go:52,73`); the public flag; `offboarded_user_active` and `iam_privilege_escalation` on planned credentials; the Outcome table from a sandbox capture; `revoked_key_used`; L4.
- Done when:
  - 50 seeds show zero violations with every scenario;
  - the "no event moved after Gen" assert passes;
  - every Outcome row in use cites evidence;
  - the M1 perf gates still hold;
  - the memory gate is on anonymous memory, within 2 MiB of `main`: the highest `RssAnon` in `/proc/<pid>/status` during a 1M-event run of all scenarios, the median of at least 8 interleaved pairs of the two builds. Peak RSS is still reported.

**M3: other providers, then parallel rendering.**
- Builds: Okta, GitHub, GCP and Workspace codecs, with one offboard time per person across all sources; `Source.Retime` deleted; time-chunk shards.
- Done when:
  - output is byte-identical for 1, 2, 4 and 8 workers;
  - 8 workers reach at least 3 times the single-worker throughput at 10M events.

## Build notes (settled at approval, no new review round)

1. `Handles` is a struct each scenario defines (for example dead key plus pivot key for `revoked_key_used`), not three fixed fields.
2. `Plan` returns the incident's real span, and `Scale` is computed from it, so short incidents shrink exactly as today and not by `MaxSpan` slack.
3. The builder never invents people or IAM users: the World stays the only cast, so `world.json` stays complete. One person may carry several incidents (for example `offboarded_user_active` and the offboarding story); if a scenario still finds no subject, the incident is left out with a warning, as for an unmet `MinScale`.
4. A scenario's first dead use comes at least 60 s after the disable or delete, outside the observed 9 s IAM propagation window. L1 keeps treating the change as effective at its exact time.
5. Config gains `identities.lifecycle.offboarding.deactivation_lag_hours` (`left_at` to IdP deactivation).

## Open questions for the owner

1. **Base branch.** Can this land on mainline only, with the fix-branch registry retired?
2. **Sandbox capture.** Approved and run on 2026-12-13 (`dataset: AWS/simpleevents-deadcreds-2026-12-12`). Left: the CloudTrail side. If no dead-key call is logged, `revoked_key_used` ships with its visible steps (the disable record and the pivot) and a NoEvent label for the dead use.
3. **Count.** Pinned lifecycle records count toward `-n`, like incidents. Is that right, or should they be extra?
4. **Scale.** The perf gate assumes 100k principals. Is that the right target?
5. **Golden files.** Are two one-time regenerations acceptable, one in M2 and one in M3?
6. **Default.** When should lifecycles turn on by default? The recommendation is the first release after M2 passes. Until then, the default output keeps the five bugs measured in Context.

## Notes from the M2 build

- **Lifecycles are always on.** The owner chose to ship M2 without a switch: `identities.lifecycle.enabled` is gone, and the other lifecycle keys are public, documented keys in `default.yaml`. Question 6 is answered by this.
- **`MaxSpan` is a function of the configuration**, not a number: some incidents take their gaps from configuration (`revoked_key_used`, the change stories), so their bound can only be computed once the world is known.
- **The scale comes from `MaxSpan`, not from a span `Plan` returns** (build note 2). `Plan` binds keys and schedules disables at exact times, so it must run after the slot's time and scale are final; a span returned by `Plan` would decide the scale that `Plan` already used. `MaxSpan` is kept tight (the sum of the incident's largest gaps), so a short window shrinks an incident by at most that slack.
- **`Plan` can refuse.** It returns an error when no subject is free (build note 3). The incident is then left out with a warning and a telemetry counter, exactly like an unmet `MinScale`. Amended: a named scenario no longer fails the run for this, because whether a subject is free depends on the seed (seed 1107 over a one-year window with all 25 AWS scenarios lost the whole run to one incident). The run fails only when a named scenario plants none of its incidents, or with `generate --strict-subjects`. An unmet `MinScale` on a named scenario still fails: the window, not the seed, decides it.
- **Scenarios that still use the old contract** (`GenAt`, for sources not converted yet) are generated at their slot and retimed as before, until M3 deletes `Source.Retime`.
- **`revoked_key_used` pivots to a backup key the stolen key minted** for its own user, before the disable. The `pivot_share` setting is dropped: the pivot carries the detection, so it happens in every incident. The rejected tries are NoEvent labels carrying the incident id, and the detection rides the backup key's first write (only writes carry detections). Its timing is `aws.scenarios.revoked_key_used`; its minimum scale is 1, so short windows leave it out.
- **Incidents name keys by `KeyRef`** (principal and position), not `CredID`: owning a person's leave plans their principals again, which moves other principals' rows. An incident owns a leave through `OwnLeaveNow`, which settles that replan at once and refuses a person whose principals another incident already binds or claims.
- **Planted deactivations own their person's leave** (`okta_user_deactivated`, the offboarding story); the story's key stays active because the incident owns the cleanup. `offboarded_user_active` binds a live offboarded owner's key, or takes over one owner's offboarding. The default world gains a fourth offboarded IAM-user owner so these incidents do not compete for three people.

