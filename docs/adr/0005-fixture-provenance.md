# ADR-0005: A provenance record and a review cadence for every fixture set

## Status

proposed (2026-12-24).

## Context

The realism and conformance tests compare generated records with checked-in reference data: scrubbed Okta and GCP captures (`sources/<name>/testdata/real/`), the AWS API run specs (`sources/aws/apidata/`) and the shape corpus (`corpus/`). They pass as long as the files do not change. When the vendor changes its format (a new field, a renamed event type, a new enumeration value), the tests stay green against the old capture, and nothing says how old it is.

Where each set came from was written down, but in prose and in different places: `corpus/SOURCES.md`, the README next to each capture, commit messages. One API run spec had no capture date recorded anywhere. Nothing asked anyone to look at a set again.

## Options

1. **Keep prose notes.** No machine check, so a missing date or an old set goes unnoticed.
2. **Stamp the provenance into each fixture file.** The API run specs and the scrubbed captures are read by code that expects their current form. Adding fields there would touch every loader, and the scrubbed captures are meant to stay byte-for-byte the vendor's shape.
3. **A `PROVENANCE.json` next to the fixtures, checked by a test (chosen).** One record per fixture set with a fixed set of fields, and a test that fails on a missing record, a missing field, a file no record lists, a real-looking identifier, or a set past its review date.
4. **An overdue check against the wall clock in every run.** Simple, but the suite would turn red on its own on a date, which breaks the rule that the same commit gives the same result.

## Decision

- Every `sources/<name>/testdata/`, `sources/<name>/apidata/` and `corpus/` directory holds a `PROVENANCE.json` (schema 1, documented in [docs/fixture-provenance.md](../fixture-provenance.md)). A record names its files, kind (`capture`, `public` or `synthetic`), source, synthetic tenant, recipe, capture date, vendor format version, outcomes exercised, scrub method, last review and next review.
- `internal/provenance` holds the parser, the checks and the test. Every fixture file must belong to exactly one record. The records are scanned for real-looking identifiers with the same placeholders the house rules prescribe.
- Review intervals by kind: at most 90 days for captures, 365 for public datasets, 180 for synthetic sets. Every set starts on its kind's maximum.
- The overdue check compares with the most recent `reviewed` date in the repository by default, so normal runs are deterministic. `SIMPLE_EVENTS_PROVENANCE_ASOF=today` compares with the real date. A weekly scheduled workflow does that, and a red run there means a set needs review, without blocking changes.
- The loaders that read every `*.json` in `apidata/` and `corpus/` now read the lower-case data files only (`[a-z]*.json`), so the record is neither embedded in the binary nor parsed as a spec.

## Consequences

- Adding a fixture means adding or extending a record. The test says which file is unlisted.
- A capture is looked at again at least once a quarter. The review either moves the dates on or leads to a new capture.
- The records live in the public repository, so they describe tenants in general terms only. The identifier scan catches the common slips, not every one: a record is still reviewed like any other file.
- The AWS IAM Access Analyzer spec's capture date was not recorded. Its record uses the date the spec was added, an upper bound, and says so; the next review should record the exact date.
