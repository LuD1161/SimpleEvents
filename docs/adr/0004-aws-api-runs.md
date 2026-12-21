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
  channels open on SSM's message gateway, `host`), the service that assumes a role for a record of another
  service (an EC2 instance profile, `assumed_by`, with the instance's `inScopeOf` and `ec2RoleDelivery` in
  the identity, the source a record comes from, and the issuer the agent registers the instance under before
  the profile's credentials reach it), the records logged before the run's first call (`before`: the
  registration and the agent's first reports), a session's name per record (`session`: a constant, the
  caller's own, or an id the run draws), the identity that is the scope alone (`identity: scope`), a name
  that is a path (a hierarchical name behind a slash, `hierarchical`; its ARN drops the slash),
  the `read_only` of a record that is not one of the spec's own operations (another service's API, a service
  event's own action), the eventName a service logs a call under when it is not the operation's name
  (`event_name`: Lambda's API version suffixes, `CreateFunction20150331`, and a denied `Invoke` logged as
  `Invoke20150331`), a data event (`data`: `eventCategory` Data and `managementEvent` false, Lambda's
  `Invoke`), a record the service logs as made by itself (`identity: service`: userIdentity is the type
  AWSService and `invokedBy` alone, Lambda's `InvokeExecution` after an asynchronous invocation), and the
  template of its error message, when the service logs one. An id is hex,
  base32, a UUID, or what the service makes of a digest (the base64 of a key pair's fingerprint, the hex pairs
  of a MAC, a long base64url token such as EC2's encoded authorization failure message); a time the service
  logs as a JSON number of milliseconds is `{epoch-ms}`, one it logs as a JSON number of seconds
  with milliseconds `{epoch-s}` (a durable execution's timestamps), one with milliseconds and a `+0000` offset
  `{time-offset}` (Lambda's `lastModified`), and one written out in English `{time-text}` (an event source
  mapping's `lastModified`, `Nov 20, 2026, 10:00:00 AM`). Every string and number of the capture is placed before
  the file is written: names, ids,
  accounts, Regions and times become placeholders (`{r1}`, `{i2}`, `{account}`, `{region}`, `{time}`, ...),
  the free text of the capture becomes reviewed replacements, and only reviewed public constants stay
  (engine names, enum values, parameter names). The review file that names them, and the capture, stay
  outside the repository; a leak scan refuses to write a spec with an account id, UUID, address or capture
  name in it, and a test reads the embedded files the same way.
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
  SSM's message gateway, a data channel's identity the scope alone); SSM's service-linked role sending
  commands in two sessions; KMS generating a data key, encrypting and decrypting for the caller under AWS
  Internal; the caller reading a document and updating a setting through the service, and making its own
  KMS key; Lambda logging an asynchronous invocation as `InvokeExecution`, made by itself under the call's
  requestID, and invoking a durable function again on its own; a record logged in another Region than the
  run's own takes the next Region of the world).
  Names are drawn from the seed alone and are the same in every run of a seed (the job reuses its
  resources), a secret's name in its ARN being the name asked for with the suffix AWS adds, a private
  address one of the default VPC (`172.31.x.y`) and the DNS name EC2 gives an instance extending it, a
  hierarchical name (an SSM parameter's) behind a slash; ids are new in every run; times are moments of the
  run. A time placeholder under a member that says when something was created is between the start of the
  run and the record, and a time logged as a JSON number of milliseconds is the record's own moment. A
  denial keeps the service's form: IAM's `AccessDenied` with no request parameters, EC2's
  `Client.UnauthorizedOperation` with them.
- The spec lives in `sources/aws/apidata/` and not in `corpus/` because the source embeds it, and a source
  cannot import `internal/`. It is still derived data under the corpus rules, and `corpus/SOURCES.md`
  lists it with its capture date.
- The documentation sweep (`internal/gendocs`) drives the runs directly through the source's `Sweep`, outside
  the queue: the coverage check needs every operation of every service in a short run, and a generated run
  holds one service's run a week. Every operation has a row in `docs/events.md`; the UI column names the
  coverage run, because the services do not document the console page behind each call.
- One commit per service, in the order the captures were taken, RDS first.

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
- Lambda's run keeps the eventNames the capture logged (most classic operations carry an API version
  suffix; a denied `Invoke` is `Invoke20150331`, a successful `InvokeWithResponseStream` is `Invoke`), and
  `docs/events.md` has a row per logged name. Its data events (`Invoke`, the durable execution controls,
  `InvokeExecution`) are replayed at the call's moment, as the capture's records are timed; a trail logs them
  only with a data event selector, which the timeline does not model. The two `Invoke` records Lambda made
  itself to replay a durable function attach to the call whose record precedes them. Lambda's `lastModified`
  and `{time-text}` times are the record's own moment, not the resource's last change. The statement ids the
  harness gave its permissions are kept, and so is the made-up organization id in a statement's condition
  (`o-exampleorg1`); where a request names an organization id, it is drawn. Calls CloudTrail did
  not log are not replayed: the five durable-execution callback and checkpoint calls (made with made-up
  tokens), an `Invoke` with `DryRun` and a denied `InvokeAsync`. The sanity rules accept Lambda's other
  resource types in an ARN (layers, event source mappings, code signing configs, capacity providers, a
  durable execution of a function).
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
- Every record of a run carries `lookalike: api_run` in its label, as the other lookalikes do: the run is
  a named benign sequence whose writes resemble what anybody with the service's role can do, so `score`
  reports alerts on it as false positives on lookalikes. The realism tests count its traffic apart from
  the routine changes: it replays a capture, so the same write recurs as the capture had it, at the
  capture's volume.
- A new capture of a service replaces its spec through the builder and the review file; nothing is edited
  by hand.
