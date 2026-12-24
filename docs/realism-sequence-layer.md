# Realism: sequence + rate/distribution layer (WS-40)

Our per-event realism tests (`sources/*/realism_test.go`) check one record's *shape* against
captured records. They say nothing about whether **related records form a plausible workflow**:
right order, shared correlation ids, plausible timing, and plausible *rates*. That cross-record
realism is what detection/SIEM evaluation leans on (an alert usually fires on a sequence, not a
single row). This note scopes a layer that tests it, and records what already exists so we don't
rebuild it.

## What the generator already does (recon, Okta)

The Okta sign-in generator already emits **linked, ordered episodes**, not independent rows:

- `sources/okta/mfa.go` builds one attempt as an `authnFlow` with a shared `authn` id written to
  `debugContext.debugData.authnRequestId` on every record of the attempt, and a shared Okta
  session (`authenticationContext.externalSessionId`, with `rootSessionId == externalSessionId`).
- `signInSteps` emits the attempt as a sequence — password(s) → second factor (passkey, or push
  sent → push answered/denied/unanswered) → `user.session.start` — with each step scheduled a
  configured gap after the previous one (`mfaPending`/`nextStep`), so `published` times rise
  through the attempt and `user.session.start` is terminal.

And some of this is **already tested**:

- `TestSignInFactorSequences` (mfa_test.go): per-attempt factor-label ordering under each MFA knob,
  plus shared `externalSessionId` and `actor.id`.
- `okta_test.go`: every event of one sign-in shares `externalSessionId`/`rootSessionId`.

So for Okta sign-ins the generator is **not** the gap; test-layer **breadth** is.

## Gaps this layer closes (and the order to close them)

1. **Published-timestamp monotonicity** — existing tests assert *emitted order* and shared ids, but
   nothing asserts the `published` timestamps within an episode are non-decreasing, or that
   `user.session.start` carries the maximum `published`. (This increment: done for Okta sign-ins.)
2. **A source-agnostic episode harness** — grouping is currently ad hoc (`attempts` in mfa_test).
   A reusable `episodesBy(records, keyFn)` lets gcp and workspace supply their own correlation key
   and reuse the same invariant checks. (This increment: seed in `episode_test.go`.)
3. **Prevalence / distribution** — nothing checks that episode outcomes (approved / denied /
   unanswered) or factor types appear in the configured proportions, or that episodes occur at the
   configured rate. (This increment: a light outcome-variety smoke only; full distribution testing
   with tolerance bands is deferred — it needs a statistics helper and per-source config wiring.)
4. **gcp / workspace episodes** — GCP (operation → done pairs sharing an operation id; audit records
   sharing `protoPayload.requestMetadata`) and Workspace (login → token → drive chains) have no
   sequence tests. Deferred to later WS-40 commits, reusing `episodesBy`.
5. **Cross-source episodes** — the offboarding / admin-grant stories (`story.go`) span Okta and AWS
   via a shared scenario id; nothing yet asserts the two halves line up in order and time. Deferred.

Nothing here changes generator output — it is a test-only layer, so determinism and the generator
hot path are untouched.
