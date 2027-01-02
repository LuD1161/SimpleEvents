<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg">
    <img src="docs/brand/logo-light.svg" alt="SimpleEvents" height="72">
  </picture>
</h1>

<p align="center"><em>Synthetic security logs with planted attacks, to test your detections.</em></p>

<p align="center">
  <a href="https://github.com/LuD1161/SimpleEvents/actions/workflows/ci.yml"><img src="https://github.com/LuD1161/SimpleEvents/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/go-1.27-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.27">
<!-- BEGIN GENERATED: badges (go generate; do not edit) -->
  <img src="https://img.shields.io/badge/log%20sources-5-2443FF" alt="5 log sources">
  <a href="docs/scenarios.md#scenarios"><img src="https://img.shields.io/badge/scenarios-63-F5A300" alt="63 scenarios"></a>
<!-- END GENERATED: badges -->
  <a href="eval/results/accuracy.md"><img src="https://img.shields.io/badge/schema%20violations-0-2ea44f" alt="0 vendor schema violations"></a>
  <img src="https://img.shields.io/badge/data-100%25%20synthetic-57606a" alt="100% synthetic data">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2443FF" alt="Apache-2.0"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/scenarios.md">Scenarios</a> ·
  <a href="docs/results.md#accuracy">Accuracy</a> ·
  <a href="docs/results.md#benchmarks">Benchmarks</a> ·
  <a href="docs/cli.md">CLI reference</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#contributing">Contributing</a>
</p>

https://github.com/user-attachments/assets/611aecaa-3b34-4e76-a7ff-b524a59e1eb6

**Every detection works in the demo. Does yours work at 03:12?**

> `02:39` Kwame signs in to Okta from Accra.<br>
> `03:12` Kwame signs in again. From Singapore. Through a proxy.

`11,500 km in 33 minutes`. Either Kwame can **teleport**, or someone else has his password.

Your SIEM received both lines. **Did it say anything?**

SimpleEvents writes that night for you, in real AWS, GCP, Okta, GitHub and Workspace log formats, hidden among a fictional company's ordinary traffic. Then you find out, today, whether your detections work, not on the night it really happens.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/scenario-impossible-travel-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/scenario-impossible-travel-light.svg">
    <img src="docs/images/scenario-impossible-travel-light.svg" alt="Example scenario, impossible travel: kwame.mensah@example.com signs in to Okta from Accra at 02:39:14 and, 33 minutes later, from Singapore through a proxy, about 11,500 km away. Excerpts of both Okta records are shown; the second carries the label okta_impossible_travel." width="900">
  </picture>
</p>

## Why I built this

Writing a detection rule is the easy part. Knowing it fires is the hard part, because the attack you wrote it for almost never shows up in your logs. So most rules ship untested, and you find out they're broken on the night it matters (or worse, you never find out).

I wanted a way to throw a realistic night of logs at my rules and get a straight answer. Which attacks did they catch, which did they miss, and how much noise did they make along the way? That's SimpleEvents.

What you get:

- Logs in each vendor's own format, checked against their published schemas in CI, so they go through your parsers as they are.
- 63 scenarios you can plant: attacks and misconfigurations from impossible travel in Okta to someone switching off CloudTrail, and benign changes for tools that work out who changed what.
- Harmless lookalikes around every attack, so a rule that only matches an event name gets caught out.
- An answer key for every event, and a `score` command that grades your alerts against it.

Everything is fake. The people, accounts and IPs are all made up, so you can share the output with anyone.

## Install

```bash
curl -fsSL https://install.simplifiedsecurity.dev/simple-events.sh | sh
```

It grabs the right binary for your machine and checks it against the release checksums. If you'd rather read [install.sh](install.sh) first, go for it. You can also grab an archive from the [releases page](https://github.com/LuD1161/SimpleEvents/releases), or use Go:

```bash
go install github.com/LuD1161/SimpleEvents/cmd/simple-events@latest
```

To upgrade a release binary later, run `simple-events update`. It downloads the latest release for your machine, checks it against the release checksums and swaps it in place; `simple-events update --check` only tells you whether one is out (exit code 10 when it is). A binary from `go install` is upgraded with `go install` again, and `update` says so.

## Quick start

Start with a normal week. No attacks, just a company going about its day:

<!-- quickstart: the simple-events and jq lines run in internal/cli/readme_test.go -->
```bash
# a week of AWS, GCP and Okta logs for a fictional company: the week up to --end
simple-events generate -n 20000 --seed 1 --end 2026-12-01T00:00:00Z > events.jsonl
simple-events: 20,019 events in 0.6s (33,089/s); peak heap 37 MB, peak RSS 69 MB
simple-events: no attack scenarios planted (ordinary traffic only); add --scenarios all, or names from `simple-events scenarios`
```

Only care about CloudTrail? Or want a mix? `--sources` takes a name and a share:

<!-- quickstart: the simple-events and jq lines run in internal/cli/readme_test.go -->
```bash
# only AWS CloudTrail
simple-events generate -n 20000 --seed 1 --end 2026-12-01T00:00:00Z --sources aws=1 > cloudtrail.jsonl
# 70% AWS, 30% Okta
simple-events generate -n 20000 --seed 1 --end 2026-12-01T00:00:00Z --sources aws=0.7,okta=0.3 > mix.jsonl
```

The sources are `aws`, `gcp`, `okta`, `github` and `workspace`. Same `--seed` and `--end`, same bytes, every time. Without `--end` the week ends when you run the command, so the output changes with it.

Now the fun part. Nothing gets planted unless you ask for it, so pick a couple of attacks and keep the answer key:

<!-- quickstart: the simple-events and jq lines run in internal/cli/readme_test.go -->
```bash
# see what you can plant
simple-events scenarios
SCENARIO                     CLASS     SOURCE            DETECTION IDS
s3_bucket_made_public        attack    aws.cloudtrail    s3_bucket_public
    Public access block removed, then a bucket policy with Principal "*".
...
# plant two of each, and write the answer key
simple-events generate -n 20000 --seed 1 --end 2026-12-01T00:00:00Z --scenarios okta_suspicious_session,s3_bucket_made_public --per-scenario 2 --labels truth.jsonl > attack.jsonl
simple-events: 20,020 events in 0.5s (36,961/s); 10 from 2 scenarios; peak heap 38 MB, peak RSS 68 MB
```

`truth.jsonl` has one row per event. Normal traffic says `baseline`, and every planted event says which attack it belongs to and what a good detector should raise.

Then point your detector at the logs and let `score` grade it. Before you have a detector, you can check the plumbing by feeding the answer key straight back (it should score a perfect 1.0, anything real will score lower):

<!-- quickstart: the simple-events and jq lines run in internal/cli/readme_test.go -->
```bash
# every scenario, three incidents each
simple-events generate -n 20000 --seed 1 --end 2026-12-01T00:00:00Z --scenarios all --labels truth.jsonl > events.jsonl
simple-events: 20,023 events in 0.6s (35,825/s); 593 from 47 scenarios; 10 no-event labels; peak heap 42 MB, peak RSS 72 MB
# a fake detector that just repeats the answer key
jq -c 'select(.event_id != null and .duplicate != true) | {event_id, detections}' truth.jsonl > pred.jsonl
simple-events score --truth truth.jsonl --predictions pred.jsonl --fail-under detection_f1=0.9
...
GATES
  pass  detection_f1 1.000 >= 0.9
```

`--scenarios all` plants three incidents in each of the 47 scenarios of the default sources. The GitHub and Workspace scenarios join in when you add those sources to `--sources`, and a few scenarios, such as the change stories, are planted only when you name them ([docs/scenarios.md](docs/scenarios.md#scenarios)). The prediction format and how to get there from a SIEM export are in [docs/scoring.md](docs/scoring.md).

## Your first incident

Let's look at one attack up close. One hour of traffic, one public bucket:

<!-- first-incident: these commands and their output are checked by internal/cli/readme_test.go -->
```bash
simple-events generate -n 50 --seed 1 --start 2026-11-02T09:00:00Z --end 2026-11-02T10:00:00Z --scenarios s3_bucket_made_public --per-scenario 1 --labels truth.jsonl > events.jsonl
jq -c 'select(.eventSource == "s3.amazonaws.com" and .readOnly == false) | {eventName, bucket: .requestParameters.bucketName, who: (.userIdentity.arn | split("/") | last)}' events.jsonl
```

<!-- first-incident: output -->
```text
{"eventName":"DeleteBucketPublicAccessBlock","bucket":"example-prod-scratch","who":"kwame.mensah@example.com"}
{"eventName":"PutBucketPolicy","bucket":"example-prod-scratch","who":"kwame.mensah@example.com"}
```

Two lines in a sea of normal traffic. Someone with an admin session removes the bucket's public access block, then a few minutes later attaches a policy with `"Principal": "*"`, and now anyone on the internet can read it. The answer key agrees, and says which of the two your detector should flag:

<!-- first-incident: these commands and their output are checked by internal/cli/readme_test.go -->
```bash
jq -c 'select(.incident != null) | {incident, detections}' truth.jsonl
```

<!-- first-incident: output -->
```text
{"incident":"s3_bucket_made_public-1","detections":[]}
{"incident":"s3_bucket_made_public-1","detections":["s3_bucket_public"]}
```

Removing the block is just the setup. The policy is what actually makes it public, so that's the event with the label. Now write a tiny detector, one `jq` filter over the events, and grade it:

<!-- first-incident: these commands and their output are checked by internal/cli/readme_test.go -->
```bash
jq -c 'select(.eventName == "PutBucketPolicy" and any(.requestParameters.bucketPolicy.Statement[]; .Principal == "*")) | {event_id: .eventID, detections: ["s3_bucket_public"]}' events.jsonl > pred.jsonl
simple-events score --truth truth.jsonl --predictions pred.jsonl --fail-under detection_f1=0.9
```


<!-- first-incident: output -->
```text
match mode: incident   events scored: 50   unknown predictions: 0

ATTRIBUTION  not scored: no prediction carries an attribution or clickops field, so attribution,
             ClickOps and missing predictions are left out

DETECTIONS
  DETECTION ID      PRECISION  RECALL     F1    TP    FP    FN
  (micro avg)           1.000   1.000  1.000     1     0     0
  s3_bucket_public      1.000   1.000  1.000     1     0     0

INCIDENTS    1 of 1 incidents had at least one expected detection fire   recall 1.000

alerts on actor_is_platform events:  0   (must be 0)
repeated rows for one event_id:      0   (merged: detections joined, first attribution kept)

note: small samples: ratios of 1 detection id rest on fewer than 10 events or incidents (as few as
      1), so one event moves them by 1.00 or more. Raise --per-scenario (30 or more) or score
      several seeds before gating on them.

GATES
  pass  detection_f1 1.000 >= 0.9
```

One incident, one hit. Now make it harder: swap in another scenario, raise `-n` to bury it in more noise, or plant more incidents with `--per-scenario`. Your detector will start missing things, and `score` tells you exactly which ones.

## What's covered

One row per log source. "Everyday traffic" is what the fictional company does on an ordinary day, including some AWS calls the configuration can switch on that are off by default (Step Functions executions and package, tag and coverage reads), and "Planted scenarios" is what the attacks and misconfigurations you ask for with `--scenarios` add. For AWS, the services are CloudTrail `eventSource` values without `.amazonaws.com`; for GCP, the `serviceName` of each Cloud Audit Logs record; for Google Workspace, the activity's application; for Okta and GitHub, the first part of the event type or action. "Event names" counts the rows of [docs/events.md](docs/events.md). A cross-source story is one incident that spans several sources: it shows on each of their rows and counts once in the total. The scenarios are listed in [docs/scenarios.md](docs/scenarios.md). The table is generated from the code by `go generate ./...`, and CI fails when it drifts.

<!-- BEGIN GENERATED: coverage (go generate; do not edit) -->
| Source | `--sources` | Everyday traffic | Planted scenarios | Event names | Scenarios |
|---|---|---|---|---|---|
| AWS CloudTrail (management events)<br>`aws.cloudtrail` | `aws` | `backup`, `cloudtrail`, `codeartifact`, `ec2`, `ec2-instance-connect`, `elasticloadbalancing`, `iam`, `inspector2`, `kinesis`, `kms`, `lambda`, `logs`, `s3`, `secretsmanager`, `signin`, `ssm`, `states`, `sts`, `tagging`<br>API coverage replays: `access-analyzer`, `aoss`, `bedrock`, `cloudformation`, `cloudtrail`, `config`, `dynamodb`, `ec2`, `ec2-instance-connect`, `ecr`, `ecs`, `eks`, `events`, `firehose`, `guardduty`, `iam`, `identitystore`, `kms`, `lambda`, `logs`, `monitoring`, `organizations`, `rds`, `route53`, `route53domains`, `route53resolver`, `s3`, `s3express`, `secretsmanager`, `securityhub`, `signin`, `sns`, `sqs`, `ssm`, `sso`, `sso-oauth`, `sts` | `bedrock`, `cloudtrail`, `ec2`, `ecs`, `guardduty`, `iam`, `lambda`, `monitoring`, `rds`, `s3`, `signin`, `sns`, `ssm`, `sts` | 3067 | 26, plus 4 cross-source stories |
| Google Cloud Audit Logs<br>`gcp.audit` | `gcp` | Audit log streams: Admin Activity, Data Access, System Event, Policy Denied<br>Services: `appengine.googleapis.com`, `bigquery.googleapis.com`, `cloudfunctions.googleapis.com`, `cloudkms.googleapis.com`, `cloudresourcemanager.googleapis.com`, `cloudsql.googleapis.com`, `compute.googleapis.com`, `container.googleapis.com`, `iam.googleapis.com`, `iamcredentials.googleapis.com`, `logging.googleapis.com`, `run.googleapis.com`, `secretmanager.googleapis.com`, `storage.googleapis.com`, `sts.googleapis.com` | `bigquery.googleapis.com`, `cloudkms.googleapis.com`, `cloudresourcemanager.googleapis.com`, `cloudsql.googleapis.com`, `compute.googleapis.com`, `container.googleapis.com`, `iam.googleapis.com`, `iamcredentials.googleapis.com`, `logging.googleapis.com`, `run.googleapis.com`, `secretmanager.googleapis.com`, `storage.googleapis.com`, `sts.googleapis.com` | 84 | 20, plus 1 cross-source story |
| GitHub organization audit log<br>`github.audit` | `github` | `api.*`, `git.*`, `oauth_application.*`, `org.*`, `personal_access_token.*`, `protected_branch.*`, `pull_request.*`, `pull_request_review.*`, `repo.*`, `repository_vulnerability_alerts.*`, `required_status_check.*`, `team.*`, `workflows.*` | `oauth_application.*`, `protected_branch.*`, `repo.*`, `repository_vulnerability_alerts.*`, `team.*` | 33 | 3, plus 1 cross-source story |
| Okta System Log<br>`okta.system_log` | `okta` | `app.*`, `policy.*`, `system.*`, `user.*` | `application.*`, `group.*`, `policy.*`, `system.*`, `user.*` | 18 | 6, plus 4 cross-source stories |
| Google Workspace (Admin SDK Reports)<br>`google.workspace` | `workspace` | `admin`, `login` | `admin`, `login` | 9 | 3, plus 2 cross-source stories |

63 scenarios in all, 5 of them cross-source stories.
<!-- END GENERATED: coverage -->

## AWS API coverage

Besides the everyday traffic and the planted attacks, the `aws` source can replay a coverage run: a CI job in a test account that calls every operation of a service's API, once a week by default (`aws.events.api_run.per_week`). Each record keeps the shape CloudTrail gave the real call, including refusals and the records AWS writes after a call, with names, ids, accounts and times made up. Every record of a run carries `lookalike: api_run`, so a rule that alerts on it is alerting on noise.

| Service | Event source | Operations | Calls replayed per run |
|---|---|---|---|
| AWS IAM Access Analyzer | `access-analyzer.amazonaws.com` | 39 | 116 |
| Amazon RDS | `rds.amazonaws.com` | 193 | 292 |
| IAM | `iam.amazonaws.com` | 158 | 243 |
| AWS KMS | `kms.amazonaws.com` | 56 | 123 |
| Secrets Manager | `secretsmanager.amazonaws.com` | 26 | 111 |
| Amazon EC2 | `ec2.amazonaws.com` | 263 | 395 |
| Systems Manager | `ssm.amazonaws.com` | 154 | 279 |
| AWS Lambda | `lambda.amazonaws.com` | 99 | 179 |
| AWS CloudFormation | `cloudformation.amazonaws.com` | 95 | 188 |
| AWS CloudTrail | `cloudtrail.amazonaws.com` | 60 | 114 |
| AWS STS | `sts.amazonaws.com` | 15 | 48 |
| Amazon ECR | `ecr.amazonaws.com` | 62 | 196 |
| CloudWatch Logs | `logs.amazonaws.com` | 118 | 270 |
| Amazon S3 | `s3.amazonaws.com`, `s3express.amazonaws.com` | 112 | 234 |
| AWS Sign-In | `signin.amazonaws.com` | 12 | 21 |
| Amazon EventBridge | `events.amazonaws.com` | 57 | 119 |
| Amazon CloudWatch | `monitoring.amazonaws.com` | 59 | 151 |
| AWS Organizations | `organizations.amazonaws.com` | 60 | 61 |
| EC2 Instance Connect | `ec2-instance-connect.amazonaws.com`, `ec2.amazonaws.com` | 9 | 48 |
| Amazon Bedrock | `bedrock.amazonaws.com` | 282 | 607 |
| Amazon SNS | `sns.amazonaws.com` | 42 | 93 |
| Amazon SQS | `sqs.amazonaws.com` | 23 | 82 |
| Amazon DynamoDB | `dynamodb.amazonaws.com` | 66 | 177 |
| IAM Identity Center | `sso.amazonaws.com`, `identitystore.amazonaws.com`, `sso-oauth.amazonaws.com` | 105 | 198 |
| AWS Config | `config.amazonaws.com` | 102 | 213 |
| Amazon EKS | `eks.amazonaws.com` | 70 | 164 |
| Amazon Route 53 | `route53.amazonaws.com` | 83 | 168 |
| Route 53 Domains | `route53domains.amazonaws.com` | 36 | 51 |
| Route 53 Resolver | `route53resolver.amazonaws.com` | 73 | 134 |
| Amazon GuardDuty | `guardduty.amazonaws.com` | 103 | 179 |
| AWS Security Hub | `securityhub.amazonaws.com` | 127 | 191 |
| Amazon VPC | `ec2.amazonaws.com` | 377 | 784 |
| Amazon ECS | `ecs.amazonaws.com` | 88 | 145 |

More services follow, one at a time. [docs/events.md](docs/events.md) lists every event name the generator writes and what writes it.

## Updates

simple-events checks for a newer release when it runs and tells you if there is one. Turn it off with `SIMPLE_EVENTS_NO_UPDATE_CHECK=1`. Apart from that one request, it collects no telemetry.

## Documentation

| Page | What it covers |
|---|---|
| [Scenarios](docs/scenarios.md) | Every planted incident, its class, and which event carries the detection label |
| [Scenario language](docs/scenario-language.md) | Write an incident as a YAML scenario file: the full language reference |
| [Ground truth and scoring](docs/scoring.md) | The labels file, lookalikes, poison records, changes with no event, predictions and `score` |
| [Timeline truth](docs/timeline-truth.md) | Ground truth for change-timeline tools: the opt-in change stories, `--timeline-truth` and `score-timeline` |
| [Configuration](docs/configuration.md) | The fictional company's YAML file, and logging |
| [Sending to a SIEM](docs/sending.md) | Splunk HEC, Elasticsearch bulk and raw HTTP output, rate limits, sourcetypes |
| [How it works](docs/architecture.md) | How traffic, incidents and delivery are generated, and the code layout |
| [Accuracy and benchmarks](docs/results.md) | Vendor schema checks, reliability numbers and SIEM results |
| [Fixture provenance](docs/fixture-provenance.md) | Where each capture and reference fixture came from, and when it is next reviewed against the vendor |
| [Stability, telemetry and network use](docs/stability.md) | What is stable, the local `--telemetry` file, outbound connections |
| [CLI reference](docs/cli.md) | Every command and flag |
| [Configuration reference](docs/config.md) | Every configuration key and the built-in default |
| [Event catalog](docs/events.md) | Every event each source emits |
| [Design decisions](docs/decisions.md) | Why each default and design choice is what it is |
| [Adding a source](docs/adding-a-source.md) | How to write a new log source |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Setup, checks and what to work on |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |
| [llms.txt](llms.txt) | A one-page guide for coding agents and LLMs: commands, file formats, the generate, detect, score loop |

## Contributing

New scenarios, new log sources and example detections are all very welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the setup.

## License

[Apache-2.0](LICENSE).
