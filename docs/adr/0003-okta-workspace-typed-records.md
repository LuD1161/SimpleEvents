# ADR-0003: Okta and Google Workspace records as typed structs, checked against the vendor SDK models

## Status

proposed (2026-12-14).

## Context

SimpleEvents emits Okta System Log records (`okta.system_log`) and Google Workspace Admin SDK Reports API records (`google.workspace`). Neither has been checked against a real tenant. Until this change the Okta builder wrote nested `map[string]any` literals, and the Workspace builder filled the vendor type `reports.Activity` and round-tripped it through `encoding/json` into a map for every record, so the Google API client was compiled into the generator.

The GitHub source already moved to typed structs (`sources/github/record.go`, commit 941655a): one struct per record shape, lowered to the same plain map the source emitted before, with a test that ties the structs to what is emitted and to the vendor reference. This record makes the same choice for Okta and Workspace, and writes down how our records compare with each vendor's model.

Both vendors publish typed models:

- **Okta:** `LogEvent` and its nested types in `github.com/okta/okta-sdk-golang`. v2.20.0 is already a test-only dependency (`sources/okta/conformance`). v5.0.6 is the current major version. Both are generated from Okta's Management API OpenAPI specification, `okta/okta-management-openapi-spec`; the current `dist/current/management-minimal.yaml` is version 2026.44.0, read on 2026-12-14.
- **Google Workspace:** `Activity` and its nested types in `google.golang.org/api/admin/reports/v1`, v0.315.0, already in `go.mod`.

## Field diff

Each table lists every field the source emits. JSON kinds: `str`, `num`, `bool`, `obj`, `arr`. `|null` means the key is always present and sometimes null. "Match" means the same name, nesting and a JSON kind the model decodes.

### Okta `LogEvent`

Compared against okta-sdk-golang v2.20.0, v5.0.6 and the current specification (spec).

| Path | Ours | v2 SDK | v5 SDK / spec | Result |
|---|---|---|---|---|
| `actor.id`, `.type`, `.alternateId`, `.displayName` | str | str | str | match |
| `actor.detailEntry` | null | none (v2 calls it `detail`) | `detailEntry`, obj | **renamed in v2 only.** The SDK lags the spec. We follow the spec |
| `client.userAgent.rawUserAgent` | str\|null | str | str | match (null when no client made the event) |
| `client.userAgent.os`, `.browser` | str | str | str | match |
| `client.zone` | str (`"null"`) | str | str; the spec example has YAML `null` | kind matches; the value is an open question (below) |
| `client.device` | str | str | str | match |
| `client.id` | null | str | str | match |
| `client.ipAddress` | str\|null | str | str | match |
| `client.geographicalContext` | obj\|null | obj | obj | match |
| `….geographicalContext.city`, `.state`, `.country`, `.postalCode` | str | str | str | match |
| `….geographicalContext.geolocation.lat`, `.lon` | num | num | num | match |
| `device` (top level) | obj\|null | none | none in either SDK. Not in the spec's `LogEvent` schema, but in its `ListLogs` example, with a `LogDevice` schema | **extra**, backed by the spec example and schema |
| `device.name`, `.id` | str\|null | none | `LogDevice` str | as above |
| `device.os_platform`, `.os_version`, `.disk_encryption_type`, `.screen_lock_type` | str | none | `LogDevice` str (the last two are enums) | as above |
| `device.managed`, `.registered`, `.jailbreak`, `.secure_hardware_present` | bool | none | `LogDevice` bool | as above |
| `device.device_integrator` | null | none | `LogDevice` obj | as above |
| `authenticationContext.authenticationProvider` | str\|null | str | enum str | match; values `OKTA_AUTHENTICATION_PROVIDER` and `FACTOR_PROVIDER` are in the enum |
| `authenticationContext.authenticationStep` | num | num (`*int64`) | num (`int32` in v5) | match |
| `authenticationContext.credentialProvider` | str\|null | str | enum str | match; `OKTA_CREDENTIAL_PROVIDER` on factor verifications (`user.authentication.auth_via_mfa`), as the captured records show |
| `authenticationContext.credentialType` | str\|null | str | enum str | match; values `PASSWORD` and `OTP` are in the enum |
| `authenticationContext.externalSessionId` | str | str | str | match |
| `authenticationContext.interface` | null | str | str | match |
| `authenticationContext.issuer` | obj\|null | obj | obj | match |
| `authenticationContext.issuer.id`, `.type` | str | str | str | match |
| `authenticationContext.rootSessionId` | str\|null | none | none in either SDK or the schema; in the spec's `ListLogs` example | **extra**, backed by the spec example |
| `displayMessage`, `eventType`, `uuid`, `version` | str | str | str | match |
| `legacyEventType` | str\|null | str | str | match; null on `system.push.send_factor_verify_push` and an unanswered `user.authentication.auth_via_mfa`, as the captured records show |
| `severity` | str | str | enum str | match; values `INFO` and `WARN` are in the enum |
| `published` | str, ISO 8601 with milliseconds | `*time.Time` (decodes RFC 3339) | str, date-time | match |
| `outcome.result` | str | str | str | match |
| `outcome.reason` | str\|null | str | str | match |
| `securityContext.asNumber` | num\|null | num | num, nullable | match |
| `securityContext.asOrg`, `.isp`, `.domain` | str\|null | str | str, nullable | match |
| `securityContext.isProxy` | bool\|null | bool | bool, nullable | match |
| `debugContext.debugData` | obj | any | obj, free-form ("not a data contract") | match |
| `transaction.type`, `.id` | str | str | str | match |
| `transaction.detail` | obj (always `{}`) | any | obj; the spec example has null | match |
| `request.ipChain[]` | arr of obj | arr | arr | match |
| `request.ipChain[].ip`, `.version` | str | str | str | match |
| `request.ipChain[].geographicalContext` | obj | obj | obj | match |
| `request.ipChain[].source` | null | str | str | match |
| `target[]` | arr of obj | arr | arr | match |
| `target[].id`, `.type`, `.alternateId`, `.displayName` | str | str | str | match |
| `target[].detailEntry` | obj\|null | any | obj | match |

Model fields we do not emit: `actor.detail` (v2 only); `target[].changeDetails` (v5 and the spec); and, in the current spec only, `securityContext.botProtection`, `.ipDetails`, `.risk`, `.userBehaviors` and `request.ipChain[].ipDetails`. v2 rejects the spec-only fields as unknown, which is one more way it lags the spec.

**Result: no field we emit is wrong.** No name, nesting or JSON kind disagrees with the specification. Three paths are absent from the v2 SDK, and all three are where the SDK lags the spec: `actor.detailEntry`, `authenticationContext.rootSessionId`, and the top-level `device`. They were already allow-listed, path by path, in `sources/okta/conformance`.

### Google Workspace `Activity`

Compared against `google.golang.org/api/admin/reports/v1` v0.315.0.

| Path | Ours | Model | Result |
|---|---|---|---|
| `kind` | str | str | match |
| `id.time`, `.applicationName`, `.customerId` | str | str | match |
| `id.uniqueQualifier` | str (an int64 in decimal) | `int64` with the `,string` option | match |
| `actor.email`, `.profileId` | str | str | match |
| `ipAddress`, `etag` | str | str | match |
| `events[].type`, `.name` | str | str | match |
| `events[].parameters[].name`, `.value` | str | str | match |
| `events[].parameters[].multiValue` | arr of str | `[]string` | match |
| `events[].parameters[].boolValue` | bool, `false` included on `is_suspicious` | bool, sent only when forced | match (the login activity reference's sample sends `false`) |

Model fields we do not emit: `actor.agentAttributionInfo`, `.applicationInfo`, `.callerType` and `.key`; `events[].parameters[].intValue`, `.messageValue`, `.multiIntValue` and `.multiMessageValue`; `events[].resourceIds`, `.sensitiveParameters` and `.status`; and `isAgenticAction`, `networkInfo`, `ownerDomain`, `resourceDetails` and `userDeviceInfo`.

**Result: no field we emit is wrong.** The records were already built with the vendor type, so names, nesting and wire forms could not drift. This change keeps that guarantee in a test instead of in the build.

## Options

- **Import the SDK types and build records with them at run time.** Names come from the vendor by construction. Workspace did this. But neither SDK type produces our wire form. Every Okta `LogEvent` field carries `omitempty`, so the explicit nulls real records carry cannot be emitted. `Published` marshals with nanosecond precision, not Okta's milliseconds. v2 lacks three fields the spec has. v5 hides unknown fields in `AdditionalProperties` with a custom `UnmarshalJSON`, so a strict decode passes anything. For Workspace, the type needs a JSON round trip per record (marshal, then decode into a map, because `core.Ev.Record` must hold plain JSON). It also pulls the whole Google API client into the binary.
- **Mirror the models in our own structs, and keep the SDKs as test-only references.** Field names and types are written once in `record.go`. A test ties them to the SDK in three ways: struct tags against the SDK's JSON tags, emitted keys against the structs, and a strict decode of every emitted record through the SDK type. This is the GitHub precedent.
- **Generate our structs from the OpenAPI spec or the discovery document.** No hand-written mirror. But it adds a code generator and its toolchain for about 20 Okta and 10 Workspace fields, and the generated types would carry the same `omitempty` problem unless the templates were customised.

## Decision

Mirror the models in our own structs: `sources/okta/record.go` (`logEvent` and its nested types) and `sources/workspace/record.go` (`activity` and its nested types). Both lower themselves to exactly the map the source emitted before. The vendor packages stay as test-only dependencies:

- `github.com/okta/okta-sdk-golang/v2` v2.20.0: **Apache-2.0** (`LICENSE.md` in the module).
- `google.golang.org/api` v0.315.0: **BSD-3-Clause** (`LICENSE` in the module: Google Inc., three clauses).

Neither is new to `go.mod`; nothing is added. v2, not v5, stays the Okta reference, because v5's `AdditionalProperties` makes `DisallowUnknownFields` a no-op. v5 and the current spec are listed above as comparisons.

Each source's `record_test.go` holds three checks:

- `TestRecordStructsMatchEmitted`: every key of every emitted record, at every depth, is a field of its struct with that field's JSON kind. Every field is emitted somewhere.
- `TestRecordStructsMatchSDK`: every field of our structs is a field of the SDK type at the same path, with a compatible JSON kind; Workspace also checks the `,string` option. Okta pins two lists: the three documented extras (`sdkExtras`) and the SDK fields we leave out (`sdkUnused`). A new difference fails until it is written down here.
- `TestRecordsDecodeThroughSDK`: every emitted record decodes into the SDK type with unknown fields rejected, through the shared check in `sources/<name>/conformance`. For Workspace, the vendor type's own marshalling of the decoded value must also give back the same bytes, which pins what we leave out (empty values) to what the vendor leaves out.

Each test runs over a broad sample of output: two weeks of baseline, every scenario, the story halves, the lookalikes, and every action a scenario file can render.

Why mirroring:

- **Our wire form is not the SDK's.** Okta records carry explicit nulls and millisecond timestamps, and the spec has fields the v2 SDK lacks. A mirror can say all of that exactly. A nil pointer is a JSON null in Okta; an empty value is left out in Workspace, as the API leaves it out.
- **The SDK remains the judge.** Drift in a name, nesting or type fails CI through the tests above, which is the guarantee building with the SDK type gave, without its run-time cost.
- **A smaller binary.** Measured on this commit against e3a20c5 (`go build ./cmd/simple-events`, go1.27.4, linux/amd64): 29,769,542 bytes before, 27,897,411 bytes after (−1.87 MB). Non-standard-library packages in `go list -deps ./cmd/simple-events`: 303 before, 187 after.

## Consequences

- **Output is unchanged.** No golden file moved. Byte for byte, before (e3a20c5) and after:
  - `generate --sources okta=1,workspace=1 --scenarios all --per-scenario 3 -n 15000 --end 2026-12-01T00:00:00Z --seed {1,2,3}`: events, labels and timeline truth, 45,043 events;
  - every one of 52 scenario files under `examples/`, `internal/scenario/testdata/valid` and `sources/stories/testdata/files`, with `--sources okta=1,workspace=1,aws=1,github=1 -n 3000 --seed 7`: identical output and identical stderr.
- **Speed.** Measured on a shared 16-thread Linux workstation, wall time of `generate --sources <src>=1 --scenarios none --end 2026-12-01T00:00:00Z --seed 5 -o /dev/null`, interleaved runs, median:
  - Workspace, `-n 300000`, 5 runs each: 8,818 ms before, 2,704 ms after (−69%). The per-record JSON round trip is gone.
  - Okta, `-n 200000`, 6 runs each: 5,946 ms before, 6,274 ms after (+5.5%). The structs add allocations before the map is built (184 against 164 per baseline event in a benchmark of `Baseline` plus `json.Marshal`). The default mix is a quarter Okta, so it costs about 1% there. It is a candidate for later work, not a blocker.
- **The tests have limits.** `encoding/json` matches keys case-insensitively, so a strict decode alone accepts `eTag` for `etag`. The exact-name checks (emitted keys against our tags, our tags against the SDK's) and the Workspace byte-identical round trip catch such a change. Mutation checks during this work confirmed it: renaming a key or dropping the `,string` option fails the tests. The tests check shape only, not values.
- **Evidence level**, stated in `docs/results.md` and `corpus/SOURCES.md`: Okta and Workspace shapes come from the vendor SDK models; they are **not yet checked against a real tenant**.
- **Open questions for a real-tenant capture.** Each is a value, not a shape, so none changed here:
  - `client.zone`: we send the string `"null"`; the spec example has a JSON null.
  - `device.os_platform`: we send `macOS` and `Windows`; the spec example has `OSX`.
  - `device.jailbreak`: we send `false`; the spec example has null.
  - `transaction.detail`: we send `{}`; the spec example has null.
  - `authenticationContext.credentialType` on token grants: we send `PASSWORD`; the enum also has `OAuth 2.0`.
  - The spec now types `securityContext.risk` and `.userBehaviors`, where we send `debugData.risk` and `debugData.behaviors` strings.
  - Workspace `actor.callerType` and `networkInfo`, which real records may carry.
