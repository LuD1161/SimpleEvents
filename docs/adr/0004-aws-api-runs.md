# ADR-0004: AWS API runs, every captured call replayed as baseline traffic

## Status

proposed (2026-12-20).

## Context

The AWS source emitted the calls its baseline, lookalikes and scenarios need: a few hundred event names over
S3, EC2, IAM, STS, KMS, Lambda, CloudTrail, Logs, SSM, Secrets Manager, SNS, ECS, EKS and Auto Scaling. A
detection written against any other call of those services, or against any call of the other AWS services, had
nothing to match in a generated timeline.

Since 2026-12-12 the maintainer has captured coverage runs against a dedicated test account, one per service:
a script that calls every operation of the service's API once (a create, a describe, a modify, a delete, a
call with invalid input, and the same calls from a role without permissions), with CloudTrail recording every
one. The captures hold real account ids, ARNs, ids and addresses, so they cannot be committed, and the
records cannot be pasted into the source: the repository's rule is synthetic data only, with shapes taken
from captures and documentation (corpus/SOURCES.md).

The goal (owner's words): "when rds is created, we should be generating the corresponding cloudtrail logs in
SimpleEvents ... eventually all actions for all of these services and their CT log should be covered."

## Options

1. **Hand-written builders per call**, as the baseline does for its own calls: exact control, but hundreds of
   operations per service, each with a request and response shape that would be typed from the capture by
   hand and could drift from it.
2. **Replay the captured records with values replaced** at generation time: the most faithful shapes, but the
   captured values would live in the repository (inside the records) and the replacement would be a rule
   applied to real data at run time.
3. **A derived spec per service, built from the capture once and embedded, replayed by one engine** (chosen).

## Decision

- `corpus-tools api-spec` builds `sources/aws/apidata/<service>.json` from a capture: the calls in the
  captured order with the pauses between records, each record's top-level key set, the shape of its
  `requestParameters`, `responseElements`, `resources`, `serviceEventDetails` and `additionalEventData`
  (lists cut to three items), the `responseElements` a failed call keeps when the service logs one (KMS names
  the key, Secrets Manager the secret), the template of a requestID the service composed (Secrets Manager's own
  events name the secret and the time; the children of a batch call, the KMS read EC2's frontend makes for
  the caller and the network interface EC2 deletes after an instance carry the call's own requestID, and a
  record carrying it follows that call whatever record comes before it in time), the endpoint a call to
  another service's API logs when it is not the service it came through (AWS Internal for EC2's frontend),
  the host a record's `tlsDetails` names when it is not its service's own endpoint (an instance agent's
  channels open on SSM's message gateway, `host`; a task role's data channel on the same; a call's too, under `amazonaws.com`, `api.aws` or `signin.aws`:
  the Sign-In API's dual-stack and OAuth endpoints), the eventName a call is logged under when it is not its
  operation's (`name`, when the capture's operations table does not already key the operation by its logged name, as
  Sign-In's does for `CreateOAuth2TokenWithIAM`, logged as `CreateOAuth2Token`; a denial's `{action}` names the logged one), the service that
  assumes a role for a record of another service (an EC2 instance profile and the roles ECS assumes for a
  task, `assumed_by`, with the `inScopeOf` of the instance or the task in the identity, its `issuerType`
  telling the two apart, `ec2RoleDelivery` for the instance, and the issuer the agent registers the instance
  under before the profile's credentials reach it; one entry per role when a service assumes several, named
  by the service and the role's what, with the API that logs the role's records when it is not the run's own
  service (`source` on the service: SSM's for a task's roles)), the source a record comes from (AWS Internal
  for an agent's control channel), a service assuming a role as itself (`identity: service` with `api` STS,
  as AWS Config does; its `via` may be AWS Internal), the service a record is logged as made through (`via`: a
  service's name, or the host AWS names
  for a call a service makes on its own behalf, `aws-called-via-override.<service>`, which is then the
  source address and the user agent too), the records logged before the run's first call (`before`: the
  registration and the agent's first reports, or the network the harness set up in another service's API, a
  service event's too, with the spec's source, Region and account those of the run's first logged call's own record), a
  session's name per record (`session`: a constant, the caller's own, a name the capture gives it, or an id
  the run draws), the identity that is the scope alone (`identity: scope`), a record the service makes as itself
  (`identity: service`: userIdentity is the type AWSService and `invokedBy` alone, as CloudWatch Logs creates the
  log stream that validates a delivery), the host a call's own record names in `tlsDetails` when it is not the
  service's own endpoint (Logs' live tail on `stream-logs`), a name
  that is a path (a hierarchical name behind a slash, `hierarchical`; its ARN drops the slash), a data event
  (`data`: EventBridge's `PutEvents`, with `eventCategory` Data and `managementEvent` false, as S3's object
  calls and SSM's `CreateControlChannel` are),
  the `read_only` of a record that is not one of the spec's own operations (another service's API, a service
  event's own action), the eventName a service logs a call under when it is not the operation's name
  (`event_name`: Lambda's API version suffixes, `CreateFunction20150331`, and a denied `Invoke` logged as
  `Invoke20150331`), a data event (`data`: `eventCategory` Data and `managementEvent` false, Lambda's
  `Invoke`; Bedrock's model invocations, whose management and data copies share the call's requestID; an SNS `Publish` or an SQS `SendMessage`), a record the service logs as made by itself (`identity: service`: userIdentity is the type
  AWSService and `invokedBy` alone, Lambda's `InvokeExecution` after an asynchronous invocation, SNS delivering a message to a subscribed SQS queue), the API a call of the run went to when it is another service's (`api` on a call: EC2
  Instance Connect's run turns EC2's serial console setting on and off and calls the EC2 Instance Connect
  Endpoint operations on EC2's API), and the template of its error message, when the service logs one. The
  review file also names the spec's caller of each session label of the harness's own (`callers`: ci or
  restricted) and the operations of another service the harness called only to set up and tear down what its
  calls need (`setup`: a VPC and an instance to push a key to), which the spec leaves out with the records AWS
  logged of them, as that service's own run replays them; the spec's eventSource, Region and account are read
  from the first record of the service's own API. A service whose API is several (IAM Identity Center: the admin API, the identity store and the OIDC API, with three botocore models, `-models`) has one spec: the build names its own eventSource (`-source`, sso.amazonaws.com), and a call whose record names another (identitystore.amazonaws.com, sso-oauth.amazonaws.com) carries it as its `api`, its denial's action naming that API; the models are read together, each operation's members in its own model. A response that names the caller's session by its principalId (the identity store's `createdBy`) holds `{caller-id}`. An id is hex,
  base32, a UUID, or what the service makes of a digest (the base64 of a key pair's fingerprint, the hex pairs
  of a MAC, a long base64url token such as EC2's encoded authorization failure message); a time the service
  logs as a JSON number of milliseconds is `{epoch-ms}` and one of seconds `{epoch-s}` (the window of a
  Logs Insights query), under a member that says when (`...Time`, `...Date`, `...At`, an export's `from` and
  `to`), and the expiration of credentials a call returned, 15 minutes to 36 hours after its record, is
  `{time+N}`, N seconds after the record's own time (an AssumeRole's `durationSeconds`, or the six hours ECS
  Tasks gets without asking). A caller's STS session
  call (AssumeRole, GetSessionToken, GetFederationToken and the others) must return credentials that expire the
  lifetime it asked for after its record (its `durationSeconds`, else the API's default: an hour for a role,
  twelve hours for a session or federation token), or the build fails. Every string and number of the capture is placed before
  the file is written: names, ids,
  accounts, Regions and times become placeholders (`{r1}`, `{i2}`, `{account}`, `{region}`, `{time}`, ...),
  the free text of the capture becomes reviewed replacements, and only reviewed public constants stay
  (engine names, enum values, parameter names). The review file that names them, and the capture, stay
  outside the repository; a leak scan refuses to write a spec with an account id, UUID, address or capture
  name in it, and a test reads the embedded files the same way.
- A capture may cover several services in one run (SNS and SQS, since a notification SNS publishes is
  delivered to a subscribed SQS queue): calls.jsonl names the service of each call and labels its callers by
  it (`sns`, `dsns` for the role without permissions), operations.csv prefixes each operation with its service
  (`sns:CreateTopic`), and the builder keeps the calls, the operations and the records of the service it
  builds. A record of another service's call, or one another service logs on its own (its eventSource), is
  that service's. A flat ARN's child (an SNS subscription, `topic:subscription-id`) leaves the parent's name a
  name, not a resource type.
- `sources/aws/apirun.go` embeds the specs and replays them. One run is a CI job (`aws.events.api_run`, a
  background sequence in the cadence queue: it takes only the slots the routine changes leave and is not
  counted against the planned share): an OIDC session (`AssumeRoleWithWebIdentity`), then each record
  in order, the calls of the role without permissions after an `AssumeRole` into `<service>-smoke-denied`,
  the calls the capture made as an IAM user (IAM's actor, with the user the run created itself and that
  user's own key), and the records AWS services logged after a call with the identity the capture shows
  for them (Resource Explorer through its service-linked role, RDS logging its proxy calls as made through
  itself, KMS rotating a key as its own event and synchronizing the replicas of a multi-region key through
  its service-linked role, under its own path and in a session named by a UUID; Secrets Manager logging its
  replication, deletion and rotation as its own events with a requestID it composed, invoking its rotation
  function, whose execution role is a role of the account and whose session is the function's name, and
  having KMS decrypt or generate a data key for the caller in the caller's own session under `invokedBy`;
  EC2 reading an instance back for the caller under AWS Internal, its image service deleting a snapshot
  for the caller, KMS describing the EBS key for the caller in the caller's own session through EC2's
  frontend, and EC2 deleting the instance's network interface as its own event under the
  `TerminateInstances` call's requestID; the agent of an EC2 instance registering the instance before the
  run's first call under the pseudo-role `aws:ec2-instance` and reporting on it under the instance profile
  EC2 assumes for it (one actor for the run, `inScopeOf` naming the instance, `ec2RoleDelivery` 2.0, the
  instance's id as the session; its control channel from AWS's network, its channels' `tlsDetails` naming
  SSM's message gateway, a data channel's identity the scope alone); ECS and ECS Tasks assuming roles as
  themselves (`userIdentity.type` AWSService, `invokedBy`, the source address and the user agent all naming
  the service, no session and no `tlsDetails`; once from AWS Internal), among
  them the two roles of a task, which read SSM from the task's own address with `inScopeOf` naming the task
  (`issuerType: AWS::ECS::Task`) and the task's id as the session, their data channel's identity the scope
  alone; IAM logging the service-linked role ECS asked for as made through
  `aws-called-via-override.ecs.amazonaws.com`; EC2's and ECS's own events under the calls, with a requestID
  of their own when the key set has one; SSM's service-linked role sending
  commands in two sessions; KMS generating a data key, encrypting and decrypting for the caller under AWS
  Internal; the caller reading a document and updating a setting through the service, and making its own
  KMS key; the caller of a CloudFormation run creating its stack roles through IAM before the run's first
  call and reading and deleting them through IAM and SSM between and after the calls, all in the caller's
  own session, while CloudFormation's own internal orchestration — its stack-set execution and
  administration roles, the stack service role, and the AWS-service `AssumeRole` records CloudFormation and
  its hooks make — is not replayed (a stated simplification, because the builder keys one assumed role per
  event source and CloudFormation's execution and service roles both act on SSM); CloudWatch Logs creating, as itself, the log
  stream that validates a delivery to a log group, and having OpenSearch Serverless make an integration's
  data access policy in the caller's own session; CloudWatch's job making the SNS topic, log group and Firehose stream its alarms and streams name in its
  own session before its first call and tearing them down at the end, its metric APIs logged as data events, and
  CloudWatch Logs making a log alarm's scheduled query for the caller under CloudWatch's override name
  `aws-called-via-override.cloudwatch.amazonaws.com`; a record logged in another Region than the run's own takes
  the next Region of the world; AWS Organizations refusing nearly every call of the run's own caller, the role
  of a member account; Amazon VPC's flow-log service assuming the flow-log delivery role, a role of the account
  it is passed, as an `AWSService` caller and then creating the log stream under it with `invokedBy` and a
  session named by the account, the log delivery service reading the bucket's ACL under its own identity
  (`identity: service` with `api`, no role and no session), and EC2 Instance Connect's service-linked role
  calling EC2 directly in a session that names the network interface it makes (`CreateCustomerENI-<id>`),
  under AWS Internal). The run begins with the records the
  capture logged before its first call: the harness's own calls, in the caller's session with `tlsDetails`,
  and another service's event. The records under a role in a session carry the id and the key that the
  service's last `AssumeRole` (as itself) for that role and session returned, and their session begins with
  it (no look-ahead: a record before the session's first keeps its own draw, a session per record for a
  service-linked role as before). A second task is another session, with another key and address, and both
  roles of a task call from the task's address. AWS Config's recorder role and VPC Flow Logs'
  delivery role follow the same rule. A role whose
  capture shows no AssumeRole response draws its id and key per role (and per session past its entry's own).

  Names are drawn from the seed alone and are the same in every run of a seed (the job reuses its
  resources), a secret's name in its ARN being the name asked for with the suffix AWS adds, a private
  address one of the default VPC (`172.31.x.y`), its block the default VPC's own (`172.31.0.0/16`) and a
  subnet's one of that block's (`172.31.<n>.0/20`), the DNS name EC2 gives an instance extending it, a
  hierarchical name (an SSM parameter's) behind a slash; ids are new in every run (an ECR image's and layer's
  digests among them, so a manifest the run pushes names the layers it uploaded), and an id of IAM's, a
  role session's temporary key (`ASIA`) included, carries the `EXAMPLE` marker; times are moments of the
  run. A time placeholder under a member that says when something was created is between the start of the
  run and the record, and a time logged as a JSON number of milliseconds is the record's own moment. A
  denial keeps the service's form: IAM's `AccessDenied` with no request parameters, EC2's
  `Client.UnauthorizedOperation` with them, AWS Organizations' `AccessDenied` saying no resource-based policy
  allows the action, with no request parameters and the target in `resources` alone. A global service's
  records are logged in us-east-1 whatever the run's Region (IAM; AWS Organizations, whose one endpoint is
  `organizations.us-east-1.amazonaws.com`).
- A capture may cover two APIs of one service (ECR's private registry, `ecr.amazonaws.com`, and ECR Public):
  calls.jsonl and operations.csv then name the API of each call and row, and the builder keeps the calls, the
  operations and the records of the API it builds. A service-linked role's session that an SDK named with a
  random number (ECR's pull-through cache: `aws-go-sdk-<digits>`) is an id the run draws, one a run, as a
  session named by a UUID is; a repository's name is a path (`namespace/name`) and one name in its ARN.
- Amazon VPC is part of EC2's API (`ec2.amazonaws.com`, the botocore model `ec2`) and has a spec of its own,
  `vpc.json`, built with `api-spec -service vpc -model ec2`. Of the VPC run's 377 operations, 9 are in
  `ec2.json` too (security groups, `DescribeVpcs`, flow logs); the other 368 are new. Specs are keyed by
  service and catalog rows by event name, so the 9 shared names have one row each that names both runs.
  Merging the two captures into `ec2.json` would need a builder of several captures and would change EC2's
  run, its README row and its byte-identical rebuild; a second spec needs neither.
  The run's caller also reads EC2 operations that VPC's list does not hold (`DescribeSubnets`,
  `DescribeRouteTables` before it deletes its VPC): such a step names `api: ec2.amazonaws.com`, the spec's own
  event source, which a spec accepts only for an operation it does not list. The builder takes the spec's
  event source, Region and account from the first call's own record, not the first record of the capture
  (the harness's setup in IAM comes first).
- What else the VPC capture needed of the engine: EC2's own events for the VPC resources it makes and deletes
  (`CreateVpcResourceCreation`, `DeleteVpcResourceDeletion`) carry a requestID of their own, neither the call's
  nor one EC2 composed, which the run draws; a record of CloudWatch Logs writes its `apiVersion` (20140328);
  EC2 Instance Connect's service-linked role calls over EC2's public endpoint, so its records keep
  `tlsDetails`. An operation the VPC run calls and the EC2 run logs as EC2's own event
  (`DeleteNetworkInterface`) has a catalog row for each. The builder places the session ARN an `AssumeRole`
  returns for a service-linked role (role name kept, session placed as the role's session is), and finds an
  id glued after a word and a hyphen (`CreateCustomerENI-eice-<hex>`).
- A session's name may be a template: constant text around `{caller-session}`, `{account}` or one name or id
  placeholder (`CreateCustomerENI-{i2}`, `vpc-flow-logging+{account}`).
- The leak scan refuses an address a network routes: any IPv4 or IPv6 address that is global unicast and
  not private, outside the documentation blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
  and the benchmarking block 198.18.0.0/15, standing on its own (not inside a word such as `AWS::S3::Bucket`
  or a longer colon-separated run such as a key's fingerprint). A coverage run's private ranges (its VPC's
  CIDR, its subnets) are the harness's own constants and stay.
- The spec lives in `sources/aws/apidata/` and not in `corpus/` because the source embeds it, and a source
  cannot import `internal/`. It is still derived data under the corpus rules, and `corpus/SOURCES.md`
  lists it with its capture date.
- The documentation sweep (`internal/gendocs`) drives the runs directly through the source's `Sweep`, outside
  the queue: the coverage check needs every operation of every service in a short run, and a generated run
  holds one service's run a week. Every operation has a row in `docs/events.md`; the UI column names the
  coverage run, because the services do not document the console page behind each call. A row names every
  way a run has of logging the operation (the run's own call, the service's own as itself, a role the service
  assumes, a service's own event, a call to another service's API), and an operation the caller itself makes
  before the run's first call keeps the console-or-SDK page it has without the run.
- A run's callers other than the job's session and the role without permissions are the spec's `users`, by
  kind: an IAM user with its own key (IAM's, which the run creates; STS's, which the harness made before the
  run), the same user with the temporary credentials `GetSessionToken` gave it (`token`: an `ASIA` key and a
  `sessionContext`), a session of a role the run assumed itself (`role`: the role, its id, the session's name
  and key and the `sourceIdentity` of its first hop, so a chained session is the one the `AssumeRole` before it
  returned) and a SAML user (`saml`: the assertion's NameID, an email address under the capture's domain, and
  the provider's hash, with no ARN and no key). A call to a service's global endpoint names it in `tlsDetails`
  (a call's `host`). STS's own run logs to STS as the job's session does: the session's records (the OIDC
  `AssumeRoleWithWebIdentity`, the `AssumeRole` into the role without permissions) are told apart from the
  run's by what they are (`apiSessionRecord`: the web identity caller, the role without permissions), never
  by their eventSource, and STS's spec has neither (its own `AssumeRoleWithWebIdentity` calls failed unlogged).
- One commit per service, in the order the captures were taken, RDS first: a `corpus:` commit for what the
  builder and the format learn, then the `aws:` commit with the spec.

## Consequences

- Every logged operation of a captured service is in the timeline in its real record shape, success,
  error and denial alike, and the rows in `docs/events.md` say which ones exist.
- The records are the captured shapes, not the API models: where CloudTrail logs a shape that differs
  from the model (S3 and EC2 request parameters, services that log a null response), the capture wins,
  and a record of a run keeps the form its capture shows even where the baseline writes another (EC2's
  `requestId` inside the API's envelope rather than at the top level).
- The world's Regions are not the capture's: a value tied to the capture's Region stays as captured
  (EC2's `use1-az1` and `ec2.internal` are us-east-1's) while the run's Region is one the world configured.
- A record of a run attaches to the call whose record precedes it in the capture, where the service does not
  say that the call caused it: SSM's service-linked role sends its commands on its own schedule (after a
  document is created, a resource policy is deleted and an automation execution started) and KMS generates
  the data key just before the `PutParameter` it serves. The records of an instance's agent carry the Go
  SDK's user agent as the engine configures it (the capture's is the SDK's, with `amazon-ssm-agent/<version>`
  on most of them), `tlsDetails` as every external call's (TLSv1.3 in the engine; the capture has TLSv1.2 on
  25 of the agent's 26 TLS records) and one access key for the instance (the capture's: one session, two
  keys); the registration's session creationDate is drawn on its own; a maintenance window's schedule is
  `at({time})` in place of the capture's, and the made-up setting id drops the harness's folder. The sanity
  rules read SSM's capture as it logs itself: `aws.read_only` writes `Resume`, `Label`, `Unlabel` and `Open`
  and logs `GetDeployablePatchSnapshotForInstance` readOnly false, `aws.error_fields` accepts SSM's codes
  alone, `aws.user_identity_type` the scope alone, and the ARN syntax SSM's other resource types, AWS's
  public parameters and the pseudo-role `aws:ec2-instance`.
- CloudTrail's run (the eighth) needs no new shape: every record is the caller's own call, none is logged after
  a call, and its denials are IAM's form, the trail's ARN only inside `errorMessage`. What its capture could not
  show stays out, stated as simplifications: CloudTrail Lake no longer accepts new customers, so no event data
  store, channel, import, query or federation exists and every Lake call is the refusal a new account gets (no
  Lake write succeeds in the run); the S3 bucket and bucket policy the harness made for the trail, and the data
  events the trail delivered, are S3 records outside the capture, so the run's trail names a bucket the run's own
  records never create; the account's own trail that `GetInsightSelectors` reads is a name of the run, not a
  trail of the world's configuration; the change of event selectors takes effect at once (the capture saw S3
  writes 29 seconds after `PutEventSelectors` go unlogged and later ones logged, which matters only for data
  events the run does not emit); the one `UpdateDashboard` CloudTrail did not log and the call the SDK refused
  before sending it are not replayed. The ARN rule accepts CloudTrail's event data stores, channels (AWS's own
  under `aws-service-channel/<service>`), dashboards and imports besides trails.
- STS's run is the capture's 48 logged calls (57 made; the failed web identity and SAML federations,
  `GetDelegatedAccessToken`, `GetCertificate` and `IssueWorkloadIdentityContext` left no record, and 4 of
  its 15 operations are never logged). What it does not model, stated: a session's creationDate is its first
  record's moment (the capture's is the `AssumeRole`'s, seconds earlier); a call to the global endpoint is
  logged in the run's Region (AWS logs it in us-east-1); session tokens, `ExtendedRequestId` and the encoded
  message `DecodeAuthorizationMessage` is given are random tokens of the captured length and alphabet (the
  capture's tokens start with the format's own prefix, and its `ExtendedRequestId` encodes a Region and a
  time); the copy of a cross-account `AssumeRole` AWS writes to the role's account (`userIdentity.type`
  AWSAccount, a `sharedEventID`) is not in the run, which makes no cross-account call; the callers call from
  the job's address with its user agent, as the other runs' do.
- ECR's run is the capture's private-registry calls alone: the 50 calls to ECR Public are not replayed (another
  eventSource, for another spec), and the harness's own IAM setup and cleanup (its throwaway role, the
  deletion of the service-linked roles) is left out of the copy the spec is built from, as no other capture
  held it. The pull-through cache's records attach to the call before them (the `docker pull` that caused
  them is no call of the run), its three SDK sessions are one session a run, and the records of the cache
  are the capture's, about 390 a run. The digests the harness made up to fail a call (all zeros, all ones) are
  drawn like the others; the public image the cache pulled keeps its public annotations (Docker Hub's
  `hello-world`, its source repository and its platforms), and the names are drawn as the other runs' are
  (`ecr-smoke-<what>-<4 characters>`), so a repository no longer sits under the run's label. The sanity
  rules read ECR's capture as it logs itself: `aws.read_only` logs `PutAccountSetting` read-only (a write of
  an account setting) and `ValidatePullThroughCacheRule` as a write, and `aws.arn_syntax` accepts the
  resource `"*"` ECR names for a call on the whole registry. Built with the builder that keeps a call's own
  host (STS's), every call names ECR's API endpoint `api.ecr.<region>.amazonaws.com` in `tlsDetails`, as the
  capture does, the replication Region's for the calls logged there.
- CloudWatch Logs' run keeps the capture's order: the record of OpenSearch Serverless making an integration's
  access policy follows the call before it in time (`GetIntegration`), not the `PutIntegration` that caused it,
  and the log stream Logs creates as itself to validate a delivery follows `GetDeliverySource`; the harness's
  polls of `ListIntegrations` are the caller's own reads, up to three in a row. A time Logs logs as a JSON number
  (the window of an Insights query in seconds, an export's `from` and `to` in milliseconds) is the record's own
  moment, so the window has no width. A log record's pointer and an access policy's version are synthetic
  constants of the spec (AWS's are base64 of the account, the log group and times), and the marker the harness
  searched for is a made-up string. The names are drawn as the other runs' are (`logs-smoke-<what>-<4
  characters>`): a lookup table's name has hyphens where Logs' own has underscores, and a delivery's id and the
  OpenSearch Serverless collection Logs names are drawn as names rather than AWS's ids. A lookup table's body
  keeps the harness's own rows, whose addresses are in the documentation range 192.0.2.0/24 (RFC 5737): the
  specs' leak test allows the three RFC 5737 ranges and no other address. Logs refuses an Insights query
  (`StartQuery`) in its own words, naming the account and the log groups rather than the caller's ARN. The sanity rule
  `aws.read_only` reads Logs' `StartQuery`, `StopQuery` and `StartLiveTail`, as Logs logs them.
- S3's run is the first with data events and the later harness's capture layout (`runlog.jsonl` and
  `.matches.json` in place of `raw/calls.jsonl`; the builder reads either). Its operations are keyed by the
  eventName CloudTrail logs (the SDK's `ListObjectsV2` and `ListObjects` are one `ListObjects`;
  `PutBucketLifecycleConfiguration` is `PutBucketLifecycle`; the account's Block Public Access calls go to the
  `s3control` client and log as `s3.amazonaws.com`). The spec gains what S3 logs and the earlier captures never
  showed: a data event (`data`, the shared field); a request with no credentials (caller `anonymous`, logged
  under the AWSAccount `anonymous` with an empty principalId); a client that is no AWS SDK (`agent`: curl,
  for a presigned URL and the anonymous request); a host that names a name of the run or the account (the
  bucket's virtual host, the account's `s3-control` endpoint); the expiry of a presigned URL (`{epoch}`, an
  hour after the record by the SDKs' default); S3's upload and version ids (`token`); S3's own event in the
  caller's session, one per key of a `DeleteObjects` call, naming the call's requestID as its
  `parentRequestID` (`{call}` in `additionalEventData`); a record carried over an AWS host (`transport.amazonaws.com`
  as the endpoint of the replication S3 makes under the bucket's replication role). Simplifications, stated:
  S3's requestIDs are drawn in the baseline's form (16 hexadecimal characters; the capture's use the whole
  alphabet); `tlsDetails.keyExchange` is dropped, as for KMS; a request's span (`startTime` before `endTime`)
  is drawn as the baseline draws it; the replication records and the copy's read of its source attach to the
  call before them in time; the bucket `test` of another account is kept as the literal name it is, so the
  replay asks for the same taken name; the two `HeadBucket` calls and the harness's teardown of its trail
  bucket, which CloudTrail did not log, are not replayed. The sanity rules accept S3's anonymous requester and
  its `NotImplemented` refusal with the response header it sent.
- EventBridge's run replays the `events` API alone (issue #25's event source). Its capture also called
  EventBridge Scheduler (`scheduler.amazonaws.com`) and EventBridge Pipes (`pipes.amazonaws.com`), which are
  other event sources with their own botocore models: they are left for specs of their own. The Secrets Manager
  secret EventBridge keeps for a connection (`CreateSecret`, `PutSecretValue` and `GetSecretValue` made through
  `events.amazonaws.com` in the caller's session, `DescribeSecret` and `DeleteSecret` by the API destinations
  service-linked role, Secrets Manager's own version-delete events and the KMS data keys behind them) is not
  replayed: its session is a hex digest, its version ids upper-case UUIDs and its name holds slashes, shapes the
  builder does not place yet. `PutEvents` is replayed as the capture logged it once its trail had a data event
  selector on the event bus: six earlier calls (one of them denied) were made before the selector took effect and have no record,
  so a run logs 9 of its 15 `PutEvents`. The partner and endpoint calls keep their error paths only, as the
  account had no partner source and no Route 53 health check.
- CloudWatch's capture is replayed with three values made up rather than drawn: an anomaly detector's id, a
  digest AWS makes of the detector's metric, is one fixed made-up digest; the one-off mute rule's schedule is
  `at({time})`, a time of the run in the record's form rather than the capture's minute; and the harness's
  namespace is `Custom/<the run's label>`. Its 13 calls that left no record (2 refused PutInsightRule calls, which
  CloudTrail does not log, and 10 metric calls made before the trail's data event selector took effect, and 1
  never sent) are not replayed, and the 7 calls the harness repeated through the AWS CLI carry the job's SDK user
  agent like the others. The sanity rule `aws.error_fields` accepts the codes CloudWatch logs alone for an
  alarm or a mute rule that does not exist (ResourceNotFound, ResourceNotFoundException).
- AWS Organizations' capture was made from a member account (its administrator role), so a run replays a
  member's view, from the CI role of the run's account: Organizations refuses 48 of its 61 logged calls
  (`AccessDenied`, the target in `resources` under the management account with `accountId`
  `HIDDEN_DUE_TO_SECURITY_REASONS`), lets the member describe its organization and list its handshakes, and
  answers the handshake and effective-policy calls with its own exceptions. The management account is one of
  the documentation's example accounts, as another account is in the other runs; the organization is the
  documentation's `o-exampleorgid`, the same in every run (the review replaces it, and a reviewed replacement
  now wins over an id's shape in an ARN, so the organization's own ARN and the ARNs that name it in their path
  agree); the root, OU, policy and handshake the harness named were made-up ids it sent in every run, so the run
  names constant example ids in their place (`r-examplerootid`, `ou-examplerootid-exampleouid`,
  `p-examplepolicyid`, `h-examplehandshakeid`). Every record carries a `sharedEventID`, as the capture's do:
  CloudTrail delivers each one to the management account too, and the run emits the member's copy alone. The
  12 calls that failed input validation (`InvalidInputException`) left no record and are not replayed; the 4
  operations that take an account out of the organization or close it were never called. The sanity rule
  `aws.arn_account` accepts, on Organizations' records alone, the documentation's example accounts in an ARN
  (as `cross.synthetic_values` does) and a hidden `resources[].accountId`; every other service's records are
  held to the configured accounts as before. `aws.global_service_region` holds Organizations to us-east-1;
  `aws.read_only` writes `Accept`, `Decline`, `Move` and `Resend`. Organizations' run changes nothing (all 27
  of its write calls fail), so the realism test counts a refused write as a write for Organizations' run alone,
  and holds that run alone to its own 61 records: every other service's run keeps the floor of the shortest
  other spec.
- EC2 Instance Connect's run holds the service's two operations and the seven EC2 operations its capture
  called beside them (the serial console setting's three, the Instance Connect Endpoint's four), on EC2's
  API; the operations EC2's own run already replays keep one row each in `docs/events.md`, which names both
  runs. The harness's VPC, instance and their teardown are left out (`setup`): the key is pushed to an
  instance id the run draws, which no record of the run launches, stops or terminates, and the refusals for
  a stopped and a terminated instance follow the other calls as the capture has them. The harness's role
  whose policy allows a single OS user is the job's own session: its refusal of `root` is the CI role's.
  The capture's public keys are replaced by synthetic ones made for the spec, the same in every run, and
  the `requestId` the service repeats in `responseElements` is drawn on its own, as EC2's run draws it.
- Bedrock's run covers six SDK clients that all log under `bedrock.amazonaws.com` (bedrock,
  bedrock-runtime, bedrock-agent, bedrock-agent-runtime, bedrock-data-automation and its runtime): the builder
  reads one model merged from the six, a shape two clients define differently kept per client, and an
  operation several clients have (`TagResource`, the resource-policy calls) taking every client's members.
  Its data events (model invocations, guardrail checks, agent, flow and retrieval calls, the agent runtime's
  sessions) are replayed at the call's moment and the trail's data selectors are not modelled; a call
  CloudTrail logged twice (`Converse`, `InvokeModel` and their streaming forms) is its management record
  followed by its data record under the same requestID. A public foundation-model id (`amazon.nova-micro-v1:0`)
  is a reviewed literal that stays whole in an ARN. Left out: the four IAM calls that make a Bedrock API key
  (IAM is its own service), the six calls made with that key's bearer token (logged as an IAM user with no
  access key, which the callers of a spec do not model), and the 128 calls CloudTrail did not log. The user
  agent names the `bedrock` module for every client. The harness's made-up probe ids stay constants where no
  record names them whole (an agent id inside a collaborator's alias ARN), and a guardrail assessment's map
  key, which the model does not declare as a map, is a synthetic `guardrail01:1`. The sanity rules read
  Bedrock as it logs itself: a failure may keep `responseElements` (the agent APIs put their error body there)
  and carries the `errorCode` alone, and `CreateModelCopyJob` and `StartAsyncInvoke` are logged read-only.
- SNS's and SQS's runs come from one capture and are two specs, each replayed as its own run. A publish, a
  queue's messages and SQS's reads (`GetQueueAttributes`, `GetQueueUrl`, `ListQueues`, ...) are data events, as
  the capture logs them, replayed at the call's moment; a trail logs them only with a data event selector,
  which the timeline does not model. SQS logs each notification SNS delivered to a subscribed queue as
  `SendMessage` made by SNS itself; in the SQS run the four deliveries attach to the SQS call before them, as
  the SNS `Publish` that caused them is a call of the other run. The reads AWS Resource Explorer makes of the
  topics and queues through its service-linked role are replayed as the capture logged them. Calls CloudTrail
  did not log are not replayed: nine of SNS (four `PutDataProtectionPolicy` calls, the three SMS sandbox calls
  with an invalid number, a `Subscribe` with an invalid protocol and an `Unsubscribe` with an invalid ARN, all
  refused before CloudTrail logged them) and five of SQS (three invalid calls and two `ListQueues`).
- The sanity rule `cross.synthetic_values` accepts a private address in the default VPC's range
  (172.31.0.0/16) under a member named `privateIpAddress`: EC2's run draws its instances' addresses there, as
  the capture had them, and the rule rejected them whenever a test's window drew EC2's run.
- DynamoDB's capture is the first with data-plane events and a folded-in sub-API. A record CloudTrail logs
  as a data event keeps `eventCategory: Data` and `managementEvent: false` (an item read or write, a PartiQL
  statement, a stream read), and most records carry the service's `apiVersion`: `data` is the spec's field Lambda's, S3's and Bedrock's
  runs use, and the apiVersion is the model's date, as EventBridge's (the keyset says which records carry it). DynamoDB Streams'
  operations (`GetRecords`, `GetShardIterator`, `DescribeStream`, `ListStreams`) log under
  `dynamodb.amazonaws.com` too, so the builder keys an operation by its name without the `streams:` namespace
  the operations list prefixes. A stream's label is a zone-less ISO-8601 time used as an identifier
  (`2026-12-20T02:13:45.150`), which fits none of the time placeholders, so it is a new one, `{time-local}`,
  the record's own moment to the millisecond. DynamoDB composes a 52-character base32hex requestID rather
  than a UUID, and the engine draws one of that form. The global-table replication service-linked role polls
  each replica's stream continuously; those `GetRecords` data events (no call of the run lists them, each with
  a unique shard iterator) are the bulk of the capture and are left out of the spec, so a run stays the size
  of its own records while every stream operation is still covered by the run's own calls. The sanity rules
  read DynamoDB as it logs itself: `aws.read_only` logs `DescribeExport`, `ListExports`, `DescribeImport` and
  `ListImports` readOnly false (they report on an asynchronous job, not the table).
  DynamoDB's SDK calls the account's own endpoint (`<account>.ddb.<region>.amazonaws.com`, and
  `streams-ddb` for its streams), which `tlsDetails` names: a step's `host` may name `{account}`. A record after
  a call can be a data event too, so SSM's spec
  gains `data: true` on its `CreateControlChannel`, which its capture logs as a data event.
  Stated simplifications for DynamoDB: data events are replayed at the call's moment and no trail data event
  selector is modelled; the run's table schema (attribute names such as `pk` and `sk`, expression attribute
  name tokens) and its invented item key values are kept as reviewed literals, so the expressions and PartiQL
  statements stay consistent with them; a time a refusal message names is a fixed synthetic time.
- EKS logs a time as a JSON number of seconds with milliseconds (`{epoch-s-exp}`, written in the exponent
  form the capture shows; Logs' `{epoch-s}` is a whole number), a cluster's OIDC id in upper-case hex, and
  some ARNs URL-encoded (path parameters), which the review keeps as text with names and accounts placed. Simplifications: only the records with EKS's own
  eventSource are replayed (the capture's EC2 network interfaces and security groups, CloudWatch Logs groups,
  IAM service-linked roles, the SSM activation of a registered cluster and the STS calls EKS makes are not);
  the cluster's certificate authority data is random base64 of the captured length, not a certificate; the
  harness's made-up Kubernetes namespace, groups and OIDC issuers are constants (`demo`, `oidc.example.com`);
  `activationExpiry` is a day after registration and stays the same when the cluster deregisters.
  Resource creation timestamps are reused by ARN throughout the run.
  The specs' leak test refuses only an address that could be a capture's own: private, loopback, link-local,
  unspecified and documentation (RFC 5737) addresses are constants a spec may hold.
- Route 53's capture covers three APIs, each its own event source, so it gives three specs and three runs. Route
  53 logs in `us-east-1` with the global `route53.amazonaws.com` endpoint. Route 53 Domains logs in
  `us-east-1` with its regional endpoint, and Route 53 Resolver uses the run's Region. Route 53's `upper` IDs
  retain the `C`, `N`, and `Z` prefixes for changes, delegation sets, and hosted zones. Route 53 Domains logs
  some calls twice with one request ID, the second under another
  event name (a step's `name`). Simplifications: the hosted zones' DNS names are constants under the reserved
  `.test` domain (`smoke-zone.test`, `smoke-zone-private.test`), not names the seed draws, so a delegation and
  its records stay one hierarchy without a DNS-name generator; the TXT values the harness wrote are kept,
  and the two private addresses it used (an A record's value, and the health check Route 53 refused for naming
  one, message included) are documentation addresses (RFC 5737), as the sanity rule `cross.synthetic_values`
  asks of every address; a caller reference keeps its label without the capture's
  time; Route 53's opaque CIDR-collection token is random base64url of its length; a status message's trace id
  is made up.
  The builder classifies a run of capitals and digits as an `upper` id for Route 53 alone: read for every
  service, it renumbered ids in CloudFormation's messages and broke its review. A denial logged again under a
  lower-case event name (Route 53 Domains' `deleteDomain`) names the operation's own action
  (`route53domains:DeleteDomain`): the builder binds `{action}` to whichever of the two the message names.
- The VPC run's simplifications: the private addresses and CIDRs are the harness's (10.250.0.0/16 and its
  subnets), and the endpoint service names and zone ids are us-east-1's; the Elastic IP, its PTR name and the
  Amazon-provided IPv6 block become documentation addresses (203.0.113.10, 2001:db8::/32), and the public
  block the harness associated with the VPC a second private one (10.255.0.0/16). EC2 Instance Connect's service-linked role logs its calls from
  an AWS public address with the Java SDK's user agent: the run writes them under AWS Internal. The
  harness's own setup calls in IAM, S3 and CloudWatch Logs (the flow-log role, bucket and log group) replay as
  the caller's; its `AssumeRole` into the role without permissions is the engine's own; a waiter's 60 polls
  are 3; log delivery's `GetBucketAcl` under its own identity names S3's own endpoint in `tlsDetails` where the capture
  has the bucket's virtual host; the harness's all-zero ids of the gateway, pool and token types the builder has
  no id form for become constants without twelve digits in a row. Two calls CloudTrail does not log (`MoveAddressToVpc`, `RestoreAddressToClassic`, refused as
  unsupported) and one the harness never sent are not replayed.
  The VPC spec is built from EC2's model (`-models ec2`). Only a caller's own record may name the spec's own
  event source as `api`, for an EC2 operation VPC's list does not hold; every other spec builds as before.
  The specs' leak test also refuses an IPv6 address a network routes (`apispec.RoutableAddress`).
- A role's records carry the id its AssumeRole responses name, before the session's first AssumeRole too;
  the session of the role without permissions carries the id its `CreateRole` response named; and the records of a task's roles are attributed to the service whose AssumeRole gave the credentials
  (ECS Tasks).
- ECS's run keeps four simplifications. A task's roles carry the Go SDK's user agent (the capture's is
  the JS SDK's). The sessions no record uses (a service's standing session, an autoscaling one, the ids of
  assumes whose records the capture does not hold) stay in the `AssumeRole` responses alone. A record of
  the service-linked role logged in the same second as, and just before, its session's next `AssumeRole`
  carries the previous one's key, where the capture shows a key no logged `AssumeRole` returned. And a capture
  that shows no AssumeRole response for a role (SSM's instance profile, the service-linked roles of RDS,
  IAM, KMS and Secrets Manager) leaves the role's id and key drawn per role and session, so a response that
  names the role's id (the `CreateRole` of the instance profile) draws another: tying those is a follow-up
  for every service. Two literals of the ECS capture stay as they were: the Availability Zone id of the
  run's subnet (`use1-az1`, whatever the Region) and the `X-Amz-Date` of the data channel's stream URL. A
  service deployment's id (21 characters of the base64url alphabet at the end of its ARN) is drawn as a name
  of the run, not as a token of that alphabet.
- A run is a background sequence (`Spec.Background` in the cadence queue): its hundreds of records never
  delay a routine change, it takes only the slots the routine changes leave, and it is not counted against
  the planned share of AWS slots (`aws.schedule.max_share`). So what bounds its traffic is its rate: one
  run a week by default, each of one service drawn among those with a captured run (about 450 records,
  about 4% of the AWS events at the README's 20,000). Adding services does not multiply the traffic: it
  lengthens the time until each service's turn. The realism tests hold this bound, not the queue: they count
  the records of a run apart from the routine changes and fail when the routine AWS writes move with `-n`
  or leave their weekly bounds, and when a record of a run is not labelled `api_run`. A run that gets its
  slots hours apart continues in a new session when the first expires; a window too short for its records
  stops a run part way, and the telemetry counts it as started and not finished.
- IAM Identity Center's run replays the capture of a member account of an organization: the capture's harness
  could not change the organization's instance, so it made an account instance of its own, and the permission
  sets, account assignments and the other calls an account instance does not support are logged as their
  refusals (ValidationException) and denials, as the capture shows. The organization's instance and identity
  store are another account's (`{account2}`, an example account of the documentation), which the identity store
  names in `resources[]`, hiding the owner's account (HIDDEN_DUE_TO_SECURITY_REASONS) when it denies the call.
  Stated simplifications: the harness's own records (the AssumeRole into the role without permissions, IAM
  creating and deleting that role, a tagging sweep before cleanup) are left out, as the run makes its own; a
  made-up id the capture asked about (an all-zero permission set or instance) is drawn as a random id of its
  form; the identity store's user, group and membership ids are drawn as version 4 UUIDs; the three OIDC calls
  no account's trail logs (RegisterClient, StartDeviceAuthorization, CreateToken) are in the operations and
  never in a record. The sanity rules read the capture as it logs itself: the identity store's reads keep their
  responses (`aws.read_response_null`), the OIDC API logs every failure with the code alone, its AccessDenied
  too (`aws.error_fields`), a resource of another account is an example account of the documentation and its
  owner may be hidden, and a resource AWS owns (an application provider) is named under the caller's account (`aws.arn_account`), the identity store's CreateUser is not IAM's (`aws.create_user_response`), and the SDK names the admin API ssoadmin and the OIDC API ssooidc
  (`aws.user_agent_service`).
- Every record of a run carries `lookalike: api_run` in its label, as the other lookalikes do: the run is
  a named benign sequence whose writes resemble what anybody with the service's role can do, so `score`
  reports alerts on it as false positives on lookalikes. The realism tests count its traffic apart from
  the routine changes: it replays a capture, so the same write recurs as the capture had it, at the
  capture's volume.
- A new capture of a service replaces its spec through the builder and the review file; nothing is edited
  by hand.
- The console sign-in capture (`signin`) is mostly not API calls: its `ConsoleLogin`, `CheckMfa`, `SwitchRole`,
  `ExitRole` and `GetSigninToken` records (eventType AwsConsoleSignIn) are a person at a browser, and a CI job
  that signs in to the console with a wrong password every week is not a lookalike anyone runs. The `signin`
  spec holds the capture's Sign-In API calls alone (12 operations by their logged names, 21 records); the console records stay with the
  everyday traffic, which emits `ConsoleLogin` already, and the shapes the capture shows there (a Region chosen
  by the sign-in endpoint, us-east-2 for an IAM user's account sign-in URL; a failure with `errorMessage` and no
  `errorCode`; `HIDDEN_DUE_TO_SECURITY_REASONS` for an unknown user; `CheckMfa` before an MFA sign-in;
  `SwitchRole` and `ExitRole` as a pair of records) are work for that traffic, not for the run. Simplifications
  of the run: the capture's token calls carry no `accessKeyId` in `userIdentity` and some of its records carry
  `tlsDetails.keyExchange`; the run's records carry the session's key and the engine's `tlsDetails` (no
  `keyExchange`); the capture's API calls were made from a Python SDK, the run's carry the Go SDK's user agent;
  the capture's second Region (us-east-2) is the next Region of the world.
- AWS Config acts on other services' APIs as itself and through its roles. Its `AssumeRole` of the recorder
  role in STS has no principal but the service (`userIdentity` of the type `AWSService` and `invokedBy`
  alone: a step's `identity: service`, made under `via` on the API `api` names), and a service-linked role's
  record may name another service's API (`api` on a service's step: the conformance packs' role creating
  stacks in CloudFormation). The harness's own `AssumeRole` into the role without permissions, which no call
  lists, is left out by the builder: the run assumes its callers' roles itself. Simplifications: the
  evaluation id AWS made for a resource evaluation is a constant of the spec, and the recorder role's id in
  the `AssumeRole` response is an id the run draws, not the id of the role the run's other records name.
- Security Hub logs every failure of its own API with the code alone and its text, when there is one, in
  `responseElements`; a denial's text names the caller, which the builder places as `{caller}`, and
  `aws.error_fields` accepts the form for Security Hub. An ARN it logs in a path parameter has its colons
  URL-encoded: the builder places the ARN and keeps the encoding. `aws.read_only` follows the capture for
  `GetFindingHistory` and `BatchGetAutomationRules`, logged readOnly false. Simplification: the harness's
  made-up values for invalid input (a fake invitation id, a project key) and the run's label as a tag value
  are constants of the spec (`api-coverage`).
