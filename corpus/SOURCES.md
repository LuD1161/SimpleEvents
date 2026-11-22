# Corpus sources

Everything in `corpus/` is **derived** data: shapes (keys, JSON types, nesting), API member names and aggregate counts. No value from any real record (name, IP, account id, ARN, key, timestamp) is stored. Rebuild with `go run ./cmd/corpus-tools <command>` (see below).

| File | Built by (`go run ./cmd/corpus-tools …`) | From | License |
|---|---|---|---|
| `aws_cloudtrail_shapes.json` | `shapes` | [Stratus Red Team](https://github.com/DataDog/stratus-red-team) attack-technique docs, "raw detonation logs": real CloudTrail captured with [Grimoire](https://github.com/DataDog/grimoire) and anonymized with [LogLicker](https://github.com/Permiso-io-tools/LogLicker) | Apache-2.0 (Stratus Red Team, Grimoire) |
| | | [Splunk attack_data](https://github.com/splunk/attack_data): raw CloudTrail datasets (`aws_cloudtrail_events.json`, `cloudtrail.json`) from attack simulations | Apache-2.0 |
| `real_test_account_shapes.json` | `lookup-events` (one-off, read-only; see below) | the maintainer's dedicated test account: `aws cloudtrail lookup-events` over its 90-day event history on 2026-11-17: 3,095 records (S3 550, EC2 543, STS 2,000 capped, SSO 2, misc), shapes only | Private to the maintainer; nothing written to the account |
| `api_input_members.json` | `api-params` | [botocore](https://github.com/boto/botocore) service models (the published AWS API definitions) | Apache-2.0 |
| `flaws_stats.json` | `flaws-stats` | [flaws.cloud CloudTrail dataset](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/) (Summit Route, 2020): 1,939,207 anonymized real events | **No explicit license**, so only aggregate statistics are kept |

## Rebuilding

```bash
GH_TOKEN=... go run ./cmd/corpus-tools shapes        # GitHub API rate limits: pass a token (any, no scopes needed)
go run ./cmd/corpus-tools api-params
go run ./cmd/corpus-tools flaws-stats                # streams the ~250 MB tar from the network, writes nothing but the JSON
go run ./cmd/corpus-tools flaws-stats -tar flaws_cloudtrail_logs.tar   # or from a local copy
```

Each command takes `-out` (default: the file in `corpus/`). Only the standard library is used. `flaws-stats` reads the tar one gzip member and one record at a time, so memory stays flat. `internal/corpus` tests scan the committed files and every generated output for IPs, 12-digit account ids, ARNs, access keys and email addresses.

## Caveats

- **flaws.cloud is a deliberately vulnerable training target.** Its traffic is attackers and learners probing one account: 78% errors, 94% IAM-user calls, mostly `RequestLimitExceeded` and `UnauthorizedOperation`. That is not how a normal company looks, so it is **not** used to tune the baseline mix. It is also 98% eventVersion 1.05 or older, which predates `tlsDetails`, `readOnly` on most records, and `sessionCredentialFromConsole`. Use it only as a reference for older trails.
- **Detonation and simulation data is attack-shaped**, not everyday traffic. It is used for record *shape*, never for frequencies.
- **The S3 and EC2 request parameters don't follow the API models** in CloudTrail. S3 uses its own names (`bucketName`, `Host`, sub-resource keys), and EC2 keeps legacy query names (`instancesSet`, `filterSet`, `…Set.items`). Those services are checked against real record shapes only, now including the maintainer's own records: the test-account capture confirms `GetBucketAcl` with `bucketName`/`Host`/`acl`, `ListBuckets` with `bucket-region`/`Host`, `DescribeRegions` with `regionSet`/`allRegions`, and `AssumeRole` with `roleArn`/`roleSessionName`/`policy`/`durationSeconds`/`externalId`.
- **No GCP corpus yet.** Stratus Red Team publishes no GCP detonation logs, and Splunk's GCP datasets are Splunk-flattened (`data.protoPayload.…` field paths), not raw `LogEntry` records. GCP conformance is pending captures from the real test account (owner will provide GCP keys).
- **`WebIdentityUser` is verified (2026-11-18).** the maintainer approved a one-shot harmless-write capture: a throwaway GitHub-OIDC provider + role + repo produced real `AssumeRoleWithWebIdentity` records and follow-on `AssumedRole` records, then every artifact was deleted. Findings, recorded in `real_test_account_shapes.json` (`web_identity_shape`): on the assume event itself `webIdFederationData` does not appear (`sessionContext` is absent; the provider rides in `principalId`/`userName`/`identityProvider` as `<provider-arn>:sts.amazonaws.com:<sub>`); the populated `webIdFederationData: {federatedProvider: <provider-arn>, attributes: {}}` shows up on **follow-on** records of that session: `federatedProvider` is the full provider ARN, which is exactly what the generator emits; GitHub `sub` claims carry `@<unique-id>` suffixes when org/repo names were reused, and STS logs `webIdentityTokenId` (a CloudTrail-logged id, not an API member). `SAMLUser` remains unverified: no SAML session exists in the account's history.
- **Console flag:** `sessionCredentialFromConsole` is top-level on the records that carry it. The public datasets show both variants (with and without a populated `tlsDetails`) and the test-account capture agrees on placement (`true` at top level with `tlsDetails` present on `ec2:DescribeRegions` and `sso:DescribeRegisteredRegions`), so the generator's placement is confirmed; the generator models console API calls without `tlsDetails`, which real data shows is one of two real-world variants.
- **Okta shapes are documentation-based.** There is no Okta capture in `corpus/`. The Go source (`internal/sources/okta`) follows the field names in Okta's current management OpenAPI specification (the `LogEvent` and nested schemas, plus the `ListLogs` example and `LogDevice` schema) and decodes every emitted record into okta-sdk-golang's `LogEvent` with unknown fields rejected; where the SDK lags the spec (`LogActor.detailEntry`, `rootSessionId`) the spec wins. Event type names were checked against Okta's event type catalog; `debugContext.debugData` keys are written from the documentation and are unverified until real captures exist , as are the `ROLE` target id, token-grant `detailEntry.issuer`, and the per-event `debugData` request URIs.
