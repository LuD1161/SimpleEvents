# Architecture decision records

Choices that are hard to reverse, or that other contributors build on, get a record here. Smaller choices go in [docs/decisions.md](../decisions.md).

- **Format:** `NNNN-short-title.md`, numbered in sequence from 0001, never reusing a number. Sections: Status, Context, Options, Decision, Consequences. A long design can sit next to its record as its own numbered entry.
- **Lifecycle:** `proposed`, then `accepted` after the owner's review. To reverse a decision, write a new record and mark the old one `superseded by ADR-NNNN`; never rewrite an accepted decision.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-credential-lifecycles.md) | Credential and identity lifecycles | accepted |
| [0002](0002-credential-lifecycles-design.md) | Credential and identity lifecycles, design note | accepted |
| [0003](0003-okta-workspace-typed-records.md) | Okta and Google Workspace records as typed structs, checked against the vendor SDK models | proposed |
| [0004](0004-aws-api-runs.md) | AWS API runs: every captured call replayed as baseline traffic | proposed |
| [0005](0005-fixture-provenance.md) | A provenance record and a review cadence for every fixture set | proposed |
