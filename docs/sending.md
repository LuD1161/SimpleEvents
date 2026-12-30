# Sending to a SIEM

Sending events straight to Splunk, Elasticsearch or any HTTP collector: formats, rate limits, delivery behaviour and Splunk sourcetypes. Back to the [README](../README.md).

## Sending to Splunk or Elasticsearch

`--out` takes an `http(s)://` URL on `generate` and `replay`. The records themselves are never converted: each one stays the vendor's own log record. What changes is only the wrapper the receiving API needs around it, and it follows from the URL:

| URL | Body sent | For |
|---|---|---|
| a path containing `/services/collector` | `splunk-hec`: each record in a `{"time", "sourcetype", "event"}` object | the Splunk HTTP Event Collector |
| a path ending in `/_bulk` | `elastic-bulk`: an index action before each record, into the index the path names (`/INDEX/_bulk`), else `simple-events` | the Elasticsearch bulk API |
| anything else | `raw`: the records as NDJSON | any collector or webhook |

`--http-format` overrides the choice for a URL that does not follow these paths, for example behind a proxy. `--batch N` sets the records per request and `--http-header` adds headers such as the token:

```bash
simple-events generate -n 10000 --out https://splunk.example.com:8088/services/collector/event \
  --http-header "Authorization=Splunk 00000000-0000-0000-0000-000000000000"
simple-events generate -n 10000 --out https://elastic.example.com:9200/simple-events/_bulk \
  --http-header "Authorization=ApiKey <key>"
```

**Before you send.** Ask your Splunk or Elastic admin first. Use a dedicated test index and its own HEC token or API key, never a production index: the planted incidents are built to look like real attacks, so production correlation searches, notables and detection rules will fire on them and may page whoever is on call. Ingest also counts against your licence: `simple-events generate -n 20000 --seed 1 --end 2026-11-01T00:00:00Z | wc -c` measures 32,158,700 bytes (about 32 MB) for one default 20,000-event week, before the HEC or bulk envelope.

### Rate limits

The HTTP output never sends faster or bigger than the limits of the format: it starts at most `requests_per_second` requests per second (retries included, spaced evenly), and it sends a batch early when the next record would take the body past `max_request_bytes`, so one `--batch` may become several requests. It sends one request at a time. A 429 or 503 with a `Retry-After` header (seconds or an HTTP date) waits as long as the server asks; other transient failures (a network error, 408, 429, any 5xx) back off exponentially with jitter seeded from `--seed`, so the waits are reproducible. Every other 4xx fails at once. Each retry is a warning on stderr, the run summary counts the requests, retries and 429 answers, and the run telemetry has them in its `http` section. A request gives up after `max_retries` resends, or when the next wait would take its total past `max_retry_wait_seconds`.

Each format has its own limits in the configuration, under `delivery.http.raw`, `delivery.http.splunk_hec` and `delivery.http.elastic_bulk` ([reference](config.md)). `--http-rps` and `--http-max-bytes` override them for one run. Precedence: flag, then configuration, then the built-in default below. `replay` reads only `delivery.http` from its `--config`.

| Format | Requests per second | Largest request | Source |
|---|---|---|---|
| `raw` | 10 | 1048576 bytes (1 MiB) | Rate: our choice. Size: the default request body limit of nginx, a common front for a webhook: [`client_max_body_size 1m`](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size) |
| `splunk-hec` | 10 | 1000000 bytes (1 MB) | Rate: our choice; Splunk documents no HEC request rate. Size: [Splunk Cloud Platform service details](https://help.splunk.com/en/splunk-cloud-platform/get-started/service-terms-and-policies/10.8/information-about-the-service/splunk-cloud-platform-service-details), "HEC is enabled by default for your Splunk Cloud Platform environment with a 1 MB size limit on the maximum content length." Splunk Enterprise accepts up to 800 MB by default ([`max_content_length`](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/9.1/configuration-file-reference/9.1.9-configuration-file-reference/limits.conf)); raise the limit for it in the configuration |
| `elastic-bulk` | 10 | 10485760 bytes (10 MiB) | Rate: our choice; Elasticsearch answers 429 when it cannot keep up. Size: under the hard limit, "Elasticsearch limits the maximum size of a HTTP request to 100mb by default" ([bulk API](https://www.elastic.co/guide/en/elasticsearch/reference/current/docs-bulk.html)), and the advice "to avoid going beyond a couple tens of megabytes per request" ([tune for indexing speed](https://www.elastic.co/guide/en/elasticsearch/reference/current/tune-for-indexing-speed.html)) |

No vendor publishes a request-rate limit for these APIs, so 10 requests per second is a conservative choice of this tool, not a vendor number. Every format retries at most 3 times and waits at most 60 seconds in total per request. The reasons for each value are in [docs/decisions.md](decisions.md).

### Delivery details

- **Timeouts.** One request may take `--http-timeout` (default `30s`), response included. A request that times out is retried like a connection failure, within the limits above. The server may already have processed a request that timed out, so delivery is at least once: a retry can index a batch twice, and the labels do not mark that.
- **Redirects are not followed.** A 3xx answer fails the run with a message naming the `Location`. Following it would turn a 301 or 302 POST into a GET without its body (nothing delivered, yet counted as sent) and would send your `--http-header` token to whatever host the redirect names. Point `--out` at the final URL (often `https://` instead of `http://`, or with a trailing slash).
- **Elasticsearch item errors.** The bulk API answers 200 even when single items fail (`"errors": true`). Items answered 429 or 5xx are resent on their own within the retry limits; any other failed item (a mapping error, say) fails the run with the error Elasticsearch gave. The telemetry `http` section counts both, as `bulk_items_retried` and `bulk_items_rejected`.
- **A failed batch is sent once.** When a batch fails for good, the run stops and the batch is not POSTed again on the way out.
- **Live streams.** With `--rate` (and `replay --rate`), a partial batch goes out once its oldest record has waited `--http-flush-interval` (default `1s`, `0` for full batches only), so events reach the collector within about that time instead of once per `--batch` records. A backfill always sends full batches.
- **Secrets in the URL.** User info and query values of an `--out` URL (`https://user:password@host/?token=...`) are shown as `REDACTED` in every message, the `-v` debug lines and the run telemetry.
- **Stopping a run.** Ctrl-C or SIGTERM cancels a request or a wait in progress at once. What is still buffered gets one more attempt of at most 5 seconds, without retries, and the run exits 130 (Ctrl-C) or 143 (SIGTERM), after writing its labels and telemetry. A second Ctrl-C exits at once.

### Splunk sourcetypes

Splunk add-ons parse events by sourcetype, so the `splunk-hec` body sets the `sourcetype` field of each event to the one the source's Splunk-supported add-on documents. `replay` has no event metadata and recognises the source from the record's own fields; a line it does not recognise (a poison line, another log) gets no sourcetype, and the HEC token's default applies. No `source` field is set: none of these add-ons needs one for this data.

| Source | Sourcetype | Add-on documentation |
|---|---|---|
| `aws` | `aws:cloudtrail` | [Splunk Add-on for AWS, source types](https://splunk.github.io/splunk-add-on-for-amazon-web-services/DataTypes/) |
| `gcp` | `google:gcp:pubsub:audit:admin_activity`, `:data_access`, `:system_event` or `:policy_denied`, by the record's audit log (`logName`) | [Splunk Add-on for Google Cloud Platform, source types](https://splunk.github.io/splunk-add-on-for-google-cloud-platform/Sourcetypes) |
| `okta` | `OktaIM2:log` | [Splunk Add-on for Okta Identity Cloud, source types](https://splunk.github.io/splunk-add-on-for-okta-identity-cloud/Sourcetypes) |
| `github` | `github:cloud:audit` | [Splunk Add-on for GitHub, GitHub Cloud setup](https://splunk.github.io/splunk-add-on-for-github-audit-log-monitoring/CongfigureGitHubCloud) |
| `workspace` | `gws:reports:<application>` by the record's `applicationName` (for example `gws:reports:login`); none for an application the add-on lists no sourcetype for | [Splunk Add-on for Google Workspace, source types](https://splunk.github.io/splunk-add-on-for-google-workspace/Sourcetypes) |

`delivery.http.splunk_hec.sourcetypes` in the configuration replaces the sourcetype per source. The `aws` sourcetype is the same for `--format eventbridge` and `lookup`, whose shapes the add-on's CloudTrail extractions may not read; send `--format raw` to Splunk. For `elastic-bulk`, every record goes to the one index the URL names: Elastic's integrations read their own data streams through ingest pipelines that expect their own input, so a per-source index name alone would not make the records parse.

## A long run in parts

`generate --parts M --part N` writes part N of a run split into M parts, so a long feed can be written (or sent) one slice at a time, by separate commands or machines. The window is cut into M equal spans of delivery time; part N writes the records delivered in its span, the first part also takes anything delivered before the window and the last part everything delivered after it (late deliveries). Run every part with the same seed and the same other flags:

```sh
for n in 1 2 3; do
  simple-events generate --start 2026-12-01T00:00:00Z --end 2026-12-01T06:00:00Z -n 300000 --scenarios all \
    --parts 3 --part $n -o part$n.jsonl --labels part$n.labels.jsonl --timeline-truth truth$n.jsonl
done
cat part1.jsonl part2.jsonl part3.jsonl > feed.jsonl          # byte-identical to the unsplit run
cat part1.labels.jsonl part2.labels.jsonl part3.labels.jsonl > labels.jsonl
```

- **The parts add up to one run.** Every part generates the whole run from the seed, in the same order, and writes only its own span, so resource state, sessions and planted incidents are shared exactly. The engine delivers records in time order, so the parts' outputs and labels concatenated in part order are byte-identical to the run without `--parts`.
- **One answer key.** With `--timeline-truth`, every part writes the whole truth file, the same in each; keep any one of them. The labels files concatenate like the output. Each part's labels manifest records its own `--part`.
- **Cost.** A part without `--timeline-truth` stops at the end of its span; a part with it generates the rest of the run as well, because the truth is final only once the whole stream is out. Either way a part takes about as long as the run up to the end of its span, not a third of it.
- **Limits.** `--parts` splits a backfill only (not `--rate`), and needs the jsonl layout or an `http(s)://` URL: `--layout bucket` places records by its own random lag, so its files would not add up. The run telemetry has a `part` section: `part`, `parts`, `from` and `to` (the span; `null` for an open end), `skipped_records` (generated, but in another part's span) and `stopped_early`. The rest of a part's telemetry counts what that part wrote, with two exceptions. `planned` counts the sequences the part generated: the whole run, or for a part that stopped early the run up to the end of its span. `lifecycle` describes the run's credential plan, built before any event and the same in every part, except `dead_uses` (calls signed with a key no longer active), which is counted as events are generated, so a part that stopped early counts only those up to the end of its span.
