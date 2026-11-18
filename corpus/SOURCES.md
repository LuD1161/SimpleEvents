# Corpus sources

Everything in `corpus/` is **derived** data: shapes (keys, JSON types, nesting), API member names and aggregate counts. No value from any real record (name, IP, account id, ARN, key, timestamp) is stored. Rebuild with `go run ./cmd/corpus-tools <command>` (see below).

| File | Built by (`go run ./cmd/corpus-tools …`) | From | License |
|---|---|---|---|
| `aws_cloudtrail_shapes.json` | `shapes` | [Stratus Red Team](https://github.com/DataDog/stratus-red-team) attack-technique docs, "raw detonation logs": real CloudTrail captured with [Grimoire](https://github.com/DataDog/grimoire) and anonymized with [LogLicker](https://github.com/Permiso-io-tools/LogLicker) | Apache-2.0 (Stratus Red Team, Grimoire) |
| | | [Splunk attack_data](https://github.com/splunk/attack_data): raw CloudTrail datasets (`aws_cloudtrail_events.json`, `cloudtrail.json`) from attack simulations | Apache-2.0 |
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
- **The S3 and EC2 request parameters don't follow the API models** in CloudTrail. S3 uses its own names (`bucketName`, `Host`, sub-resource keys), and EC2 keeps legacy query names (`instancesSet`, `filterSet`, `…Set.items`). Those services are checked against real record shapes only.
- **No GCP corpus yet.** Stratus Red Team publishes no GCP detonation logs, and Splunk's GCP datasets are Splunk-flattened (`data.protoPayload.…` field paths), not raw `LogEntry` records. GCP conformance is pending captures from the real test account.
- **Not seen in any public dataset yet:** `userIdentity.type = WebIdentityUser` (`AssumeRoleWithWebIdentity`) and populated `webIdFederationData`. Both are written from AWS's CloudTrail userIdentity reference and stay marked unverified in `internal/sources/aws/conformance_test.go` until a real capture confirms them.
- **Okta shapes are documentation-based.** There is no Okta capture in `corpus/`. The Go source (`internal/sources/okta`) follows the field names in Okta's current management OpenAPI specification (the `LogEvent` and nested schemas, plus the `ListLogs` example and `LogDevice` schema) and decodes every emitted record into okta-sdk-golang's `LogEvent` with unknown fields rejected; where the SDK lags the spec (`LogActor.detailEntry`, `rootSessionId`) the spec wins. Event type names were checked against Okta's event type catalog; `debugContext.debugData` keys are written from the documentation and are unverified until real captures exist , as are the `ROLE` target id, token-grant `detailEntry.issuer`, and the per-event `debugData` request URIs.
