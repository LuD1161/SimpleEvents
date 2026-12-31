# Fixture provenance and review cadence

Some tests compare what the generator writes with checked-in reference data: scrubbed Okta and GCP captures, the AWS API run specs, the shape corpus. Those tests stay green for as long as the files stay the same, even if the vendor has since changed its log format. A green run says nothing about how old the reference is.

So every fixture directory carries a `PROVENANCE.json` that says where each file came from, what it covers and when someone last checked that it still matches the vendor. `go test ./internal/provenance` checks every one of them. The decision is in [ADR-0005](adr/0005-fixture-provenance.md).

## Where the records are

`internal/provenance` finds these directories on its own:

| Directory | What is in it |
|---|---|
| `sources/<name>/testdata/` | Per-source fixtures: scrubbed captures (`real/records.json`), pinned shapes, scenario files |
| `sources/<name>/apidata/` | AWS API run specs, one per service |
| `sources/<name>/posturedata/` | Synthetic, documented AWS posture-write specs used only by `--coverage-once` |
| `sdk/<name>/models/` | Data an SDK package embeds: the compact AWS API models of `sdk/ctmodel` |
| `corpus/` | Shapes and statistics of public datasets and one-off captures (see [corpus/SOURCES.md](../corpus/SOURCES.md)) |

A new directory that matches one of these patterns fails the test until it has a `PROVENANCE.json`. So does a new file in a directory that no record lists. Markdown notes (`README.md`) are not fixtures and need no record.

## The record

```json
{
  "schema": 1,
  "fixtures": [
    {
      "id": "okta-system-log-capture",
      "kind": "capture",
      "source": "okta",
      "files": ["real/records.json"],
      "summary": "What the files hold and which test reads them",
      "tenant": "The synthetic or dedicated tenant it came from, in general terms",
      "recipe": "What was done to produce it: the actions, runs and tools",
      "captured": "2026-12-23",
      "format_version": "Vendor API or log format version",
      "outcomes": ["outcome.result SUCCESS", "outcome.result FAILURE"],
      "scrub": "How identifying values were replaced",
      "reviewed": "2026-12-24",
      "review_every_days": 90,
      "next_review_due": "2027-03-24"
    }
  ]
}
```

| Field | Required for | Meaning |
|---|---|---|
| `id` | all | Unique within the file |
| `kind` | all | `capture`: from a dedicated test tenant or account. `public`: derived from a published dataset or API model. `synthetic`: written or generated in this repository |
| `source` | all | The log source (`aws`, `okta`, `gcp`, `github`, `stories`, …) |
| `files` | all | Paths or globs relative to the directory. Every fixture file must match exactly one pattern, and every pattern must match a file |
| `summary` | all | What the files hold and what reads them |
| `tenant` | capture | The tenant the capture came from, described in general terms. Never its real name, id or domain |
| `recipe` | all | How the set was produced, enough to produce it again |
| `captured` | all | Date of the capture or build (`YYYY-MM-DD`). For a synthetic set, the date of its last deliberate change |
| `format_version` | capture, public | The vendor API, SDK model or log format version the files reflect |
| `outcomes` | capture, public | The outcomes the set exercises: success, each kind of failure or denial, unlogged calls |
| `scrub` | capture, public | How identifying values were removed or replaced |
| `reviewed` | all | When someone last checked the set against the vendor's current format |
| `review_every_days` | all | The review interval, at most 90 for `capture`, 365 for `public`, 180 for `synthetic` |
| `next_review_due` | all | `reviewed` plus `review_every_days`; the test recomputes it, so the two cannot disagree |

The test also scans every string in the record for values that look real: emails outside `example.com`, `example.org` and `example.net`; IPv4 addresses outside the documentation ranges; 12-digit account ids other than the placeholders; UUIDs; AWS key ids; opaque tokens; host names outside the reserved example domains and the vendors' public domains; tenant subdomains such as `<name>.okta.com`; and GCP project ids that are not example names. The records describe real captures, so this is where a tenant name would most easily slip in.

## Cadence

| Kind | Sets today | Review every | Why |
|---|---|---|---|
| `capture` | Okta System Log, GCP Cloud Audit Logs, 33 captured AWS API run specs, the AWS test-account shapes, the GitHub audit-log shapes | 90 days | Vendors change their formats without notice: new fields, new event types, changed enumerations. A quarter is short enough to catch that before it misleads a detection |
| `public` | AWS CloudTrail shapes (Stratus Red Team and Splunk), botocore input members, flaws.cloud statistics | 365 days | Published datasets are frozen releases. The review asks whether a newer release or model exists |
| `synthetic` | AWS attribution shapes and drift scenarios, 11 AWS posture-write API-run specs, cross-source scenario files | 180 days | They only change with this repository, and their own tests fail when the generator moves. The review asks whether they still cover what they were written for |

## How the overdue check picks its date

The suite is deterministic, so a normal `go test ./...` never reads the wall clock for this check. By default a set is overdue when its `next_review_due` is before the **most recent `reviewed` date in the repository**. Nothing turns red overnight, but when some sets are refreshed and one is left behind, the test points at it.

To check against the real date, as the scheduled CI job does:

```bash
SIMPLE_EVENTS_PROVENANCE_ASOF=today go test -count=1 -run TestFixtureProvenance ./internal/provenance
```

`SIMPLE_EVENTS_PROVENANCE_ASOF=2027-03-01` pins any other date. Use `-count=1`: Go's test cache keys on the variable's value, not on the date it resolves to.

The workflow [`.github/workflows/provenance.yml`](../.github/workflows/provenance.yml) runs that command every Monday and on demand. A red run there means a set is due for review. It does not block changes.

`SIMPLE_EVENTS_PROVENANCE_DIR=<dir>` checks a single other directory in the same format, for example a private store of the full captures that the fixtures here were cut from.

## Reviewing or re-capturing a set

1. Read the vendor's changelog or release notes for the format named in `format_version` since `reviewed`. Look for new or renamed fields, event types and enumeration values.
2. If nothing relevant changed, set `reviewed` to today and move `next_review_due` on by `review_every_days`. Mention what you checked in the commit message.
3. If the format moved, or the set no longer covers the outcomes the generator emits, capture again in a dedicated test tenant by following `recipe`. Scrub as `scrub` describes: replace every identifying value with a deterministic placeholder, keep structure, key names, value types and enumerations. For AWS API runs, rebuild the spec with `go run ./cmd/corpus-tools api-spec` (see [corpus/SOURCES.md](../corpus/SOURCES.md)).
4. Update `captured`, `format_version`, `outcomes`, `reviewed` and `next_review_due`, run the realism and conformance tests of the source, and fix or list each new difference.
5. Never commit a raw capture. Only the scrubbed set and its record go in.
