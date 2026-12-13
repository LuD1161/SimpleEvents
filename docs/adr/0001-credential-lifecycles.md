# ADR-0001: Credential and identity lifecycles in SimpleEvents

## Status

accepted. The full design is in [ADR-0002, the design note](0002-credential-lifecycles-design.md).

## Context

SimpleEvents gave credentials no lifecycle, and a detection team can see it in the logs. Measured on main at 1b71850 (3,000 events, 3 days, every AWS scenario 3 times):

- `deploy-legacy` signs with 16 access keys, where AWS allows two.
- The offboarded user has a fresh key for each incident.
- 16 of 150 minted keys are never used.
- Under squeeze, one session shows three different `creationDate` values.

The causes are in the engine. Incidents are generated in list order rather than time order, retime moves events but not durations, and baseline cadence slots can start late or be dropped. Offboarding is a flag with no time. This blocks the most useful credential scenarios: a revoked key used after revocation, keys missed during offboarding, and a rotation that left the old key active.

## Options

- **Check key status wherever a key is picked:** quick, but scattered and still wrong after retime.
- **Mutate the shared world while generating:** simple, but mutation times disagree with final event times, and the world stops being read-only.
- **Plan an intent for every event, retime the intents, then render:** moves retime instead of removing it, and holds every event in memory (estimated 0.6 to 2 GB at 10M events).
- **Keep retime and add a `Finalize` hook that fills credential slots after placement:** the smallest contract change, but it doesn't fix durations under squeeze or the ordering bug. Kept as the fallback.
- **Freeze a lifecycle plan from the seed, place incidents first and generate them once:** fixes all of the above, with flat memory, but changes the scenario contract and regenerates the golden files once.

## Decision

Lifecycle facts for people and long-lived credentials are planned from the seed alone, at exact times, before any event exists. Incidents are placed first and generated once, and every event reads its credential state from that frozen plan.

## Consequences

- **Easier:**
  - dead-credential scenarios become possible: revoked key used, missed offboarding cleanup, and a rotation that left the old key active;
  - one offboard time per person across AWS, Okta, GitHub and GCP;
  - checks that replay the emitted log;
  - parallel generation later, since the plan is read-only.
- **Harder:**
  - `sdk.Scenario` gains `MaxSpan`, `MinScale`, `Plan` and a `Slot`;
  - `Source.Retime` goes away (M3);
  - `world.json` and the timeline-truth doc change;
  - golden files are regenerated once in M2.
- **Rollout:** M1 was AWS key rotation in the baseline only, behind a hidden flag, with byte-identical output when off, at most 4% more CPU when on (the measured noise is 1.9% stdev) and RSS within 2 MiB. From M2, lifecycles are always on: there is no switch, and the M2 speed gate compares the always-on build with the last build before it. Short windows keep working, because incidents shrink as before unless they declare a floor.
- **Revisit:**
  - if place-first costs more than the 4% gate, fall back to the `Finalize` hook;
  - the sandbox capture (2026-12-12) showed CloudTrail logs no dead-key use, so a dead use renders as a NoEvent `auth_rejected` label, and `revoked_key_used` is detected on its visible steps.
