# Timeline truth

Ground truth for change-timeline tools: tools that read audit logs and build, for every entity (a bucket, a repository, a person), a timeline of the changes made to it. `generate --timeline-truth` writes the rows a perfect tool would write for the planted change stories, and `score-timeline` turns "the timeline is right" into numbers. Back to the [README](../README.md).

The design under test splits each timeline into rows keyed by `(source, source_event_id, entity)`, groups a reusable name into incarnations (create to delete), and links source identities (an ARN, an Okta user id, an email, a GitHub login) to one person through time-bounded aliases. Each change story below plants one known way to get that wrong.

## Quick start

```bash
simple-events generate -n 20000 --seed 3 --end 2026-11-01T00:00:00Z \
  --sources aws=0.5,gcp=0.2,okta=0.2,github=0.05,workspace=0.05 \
  --scenarios change.okta_group_rule,change.s3_bucket_recreated,change.iam_role_path_recreated,change.same_second_policy,change.failed_and_interleaved,change.self_asserted_session,change.recycled_email,change.recycled_unseen_offboarding,change.person_connected_later \
  -o events.jsonl --labels labels.jsonl --timeline-truth truth.jsonl
# run your timeline tool over events.jsonl, write its rows to pred.jsonl
simple-events score-timeline --truth truth.jsonl --predictions pred.jsonl --fail-over wrong_merges=0
```

The truth file is itself a valid predictions file, and scores perfect against itself.

## How the truth is made

- **Stories declare, the engine resolves.** A change story attaches to each event it plants one `Change` per entity the event changes (`core.Ev.Changes`): the subject as the record names it, the entity's canonical key, the action, the changed paths and whether the record carries their new value, the actor as the record states it, the person the actor links to at high confidence (or none), a person the actor must never be linked to, and a lifetime token. After the engine has generated every incident (placed first and never moved, except incidents of scenarios still on the older `GenAt` contract, which are retimed), `internal/timeline` turns those into rows. Nothing else in the output changes: events and labels are byte-identical with and without `--timeline-truth`, and the same seed writes the same truth file.
- **Opt-in.** The stories are scenarios named `change.*`. They are planted only when named in `--scenarios`; `--scenarios all` leaves them out. Their class is `attribution_case` and they expect no detection. Their timing is the `change_stories` section of the configuration ([config reference](config.md)).
- **Scenario files.** A file's events write rows too (`--scenario-file`). Which actions change what is data in the provider schema: an action's `change: {entity, action, path, op}` names the field or created key of the changed entity, the verb, and for an update the record's field and op (`op` defaults to `set`). AWS schema 1 declares it for CreateBucket, DeleteBucket, PutBucketPolicy, PutBucketAcl, PutBucketLifecycle, PutBucketTagging, AttachRolePolicy and DetachRolePolicy, with the verbs and paths the Go stories write; IAM key actions and CreateUser write their rows in the renderer (an access key is its own entity, below). A failed call writes no row. An entity the file creates starts a lifetime at its create; one the file binds began before the window. A person actor's link is kept only with the evidence described under Actor links, which the single sign-on sessions of a file do not carry yet.
- **Planted entities, and long-lived credentials.** Each story changes fresh resources (bucket names starting `example-change-`) or names the people it changes, so routine traffic never touches a story entity's timeline. Rows a tool writes for events the truth does not cover are counted as `unscored`, not as errors. Two kinds of routine traffic do write truth: the credential plan (below) and every GCP change (below).

## GCP changes

Every successful GCP write the `gcp` source emits, routine or planted, carries its timeline truth, so a run with `--sources gcp=...` and `--timeline-truth` covers every GCP change (denied calls and Data Access reads write no row). Routine writes join the truth as the stream is generated, so the truth file is written once the stream is out (an interrupted run keeps the planted rows only). Runs without the gcp source are unchanged.

- **Entities.** A resource is keyed by its `resourceName` (`gcp:projects/_/buckets/<bucket>`, `gcp:projects/<project>/global/firewalls/<rule>`, `gcp:projects/<project>/zones/<zone>/instances/<name>`, `gcp:projects/<project>/sinks/<sink>`, `gcp:projects/<project>` for the project's allow policy). A service account is named two ways in its own entries (`projects/<p>/serviceAccounts/<email>` and `projects/-/serviceAccounts/<unique id>`), so it is keyed by email: `gcp:projects/<project>/serviceAccounts/<email>`. A service account key is its own entity, keyed by the key's full name, with the account's email in `related`, as an AWS access key is.
- **Verbs and paths** come from the method (`sources/gcp/truth.go`): `storage.buckets.create`, `v1.compute.instances.insert`, `v1.compute.firewalls.insert`, `CreateServiceAccount`, `CreateServiceAccountKey` and `CreateSink` are `create`; the matching deletes are `delete`; everything else is `update`. An update lists the paths its request carries (`labels`, `sourceRanges`, `allowed`, `description`, `disabled`, `filter`); a policy change lists `bindings` and `auditConfigs` with `op` `add` or `remove` from `serviceData.policyDelta`; an update whose record carries no request is path `*`, not known.
- **Lifetimes.** Resources of the configured world existed before the window; a resource the run creates starts a lifetime at its create.
- **Actor links.** A Google user named in `principalEmail` links to that person. So does the user named in `serviceAccountDelegationInfo[].firstPartyPrincipal.principalEmail` when a person impersonates a service account: the record states it, not a name anyone could choose. A service account, a Google service agent and a GitHub Actions run through Workload Identity Federation (`principalSubject`) link to no person.
- **Precision.** `occurred_at` is in milliseconds, as for every source but CloudTrail; Cloud Audit Logs carry microseconds.

## Credential lifecycles

Long-lived IAM user keys follow a plan drawn from the seed before any event exists (`identities.lifecycle` in the [configuration](config.md); the design is [ADR-0002](adr/0002-credential-lifecycles-design.md)). Every AWS run writes its rows, with or without change stories:

- **Rotations and cleanups.** Each planned change inside the window is a pinned record (CreateAccessKey, UpdateAccessKey with status Inactive, DeleteAccessKey) at its exact time, and a row on the access key itself: an access key has its own ID and lifetime, so it is its own entity (hub ADR-0002, "Noun and verb"). `subject` is the key id, `entity_key` is `aws:<key id>`, and the IAM user that owns the key is in `related`. CreateAccessKey is `create` (it starts the key's lifetime), UpdateAccessKey is `update` of path `status` (with `after`: `Active` or `Inactive`), DeleteAccessKey is `delete`. `cause` says why: `rotation`, or `cleanup` for a key an earlier rotation left active. The offboarding DeleteUser is a `delete` row on the user.
- **State before the window.** Keys that already existed at the window start get rows on the key with `pre_window: true` and a fixed `source_event_id` (`pre-window:<key id>:<action>`): the key's `create`, and its `update` of `status` to `Inactive` if it was disabled before the window. No record carries them; they are the starting state a replay of the log builds on, and tools are not expected to output them.
- **Changes an incident owns.** `revoked_key_used` mints a backup key and has the stolen key disabled; those rows carry the incident id as `cause`. Its last call, the backup key making a bucket public (`PutBucketAcl`), is a row too: `update` of the bucket's `AccessControlPolicy`.
- **People who have left.** Each person's `left_at` (and an IdP deactivation no record shows) is a row with `fact` set; `score-timeline` ignores fact and pre-window rows. After `left_at` nobody acts as the person, routine or planted, with two exceptions where a label's `attribution.value` still names them: calls signed with an IAM user key they own (a script holds the key, not the person; its attribution is the owner tag, confidence low), and incidents that plant an offboarded account still in use (detection `offboarded_still_active`). The sanity rule `lifecycle.leaver_acts` checks this on the output files.
- **No record, no row.** A call signed with a dead key changes nothing and CloudTrail records nothing, so it has no row: it is a NoEvent label (`auth_rejected`, [scoring](scoring.md#changes-with-no-event)).

## Row format

One JSON object per line, schema [docs/timeline.schema.json](timeline.schema.json) (generated from `core.TimelineRow`). The same shape is the predictions format.

| Field | Meaning |
|---|---|
| `source`, `source_event_id`, `subject` | The row key. `source_event_id` is the `event_id` of the labels file. `subject` is the changed entity as the record names it: an ARN for AWS (the key id for an access key), the Okta user id, the Workspace email, the GitHub login. |
| `entity_key` | The canonical entity: `person:<uuid>` for people, `aws:<arn>` for AWS resources (`aws:<key id>` for an access key, which has no ARN). Predictions may use any key text; rows are compared by how they group. |
| `occurred_at` | Event time at the source's precision: seconds for CloudTrail, milliseconds otherwise. |
| `action`, `source_action` | The normalized verb and the source's own name. The verb is one of three (hub ADR-0002, "Noun and verb"): `create` (the entity began; it starts a lifetime), `delete` (it ended) and `update` (anything else that changes it, including suspending or reactivating a user, a role grant and adding or removing a member; the path says which part changed). The truth writer refuses any other verb. Truth files written before this change may carry `grant`, `revoke`, `add_member`, `remove_member`, `enable`, `disable` or `rename`. |
| `incarnation` | For reusable names: the `occurred_at` of the lifetime's create row, or `unknown-start:<occurred_at of its first row>` when its create is not in the stream, whether the lifetime began before the oldest log or inside a coverage gap (the log cannot tell those apart). Absent for people. Format 1 wrote `pre-window` for a lifetime that began before the log. |
| `changed[]` | `path` (the record's own field name, for example `bucketPolicy`, `LifecycleConfiguration`, `groups`, `members`, `status`), `op` (`set` replaces the value; `add` and `remove` change one member of a collection, as AttachRolePolicy adds one policy ARN; absent means `set`), `known` (the record carries the new value), `after` (the new value, written only for an access key's `status`), `before_known`, `before_from` and `before_candidates` (below). |
| `actor` | `raw_identity` as the record states it, `entity_key` of the person it links to at high confidence (absent when no automatic link is allowed; see Actor links), and in the truth `must_not_link`. |
| `related` | Other entities the change touches, as the record names them: the IAM user that owns an access key; for a group membership, the group on the user's row and the user on the group's row. Not scored. |
| `flags` | Facts the tool must state. `order_ambiguous`: rows of one entity and source share `occurred_at`, whoever made them, so the log cannot order them. `recycled_identity`: a create of a login or email an earlier, different person held, whose deletion is outside the source's retention; the create starts a new person. |
| `scenario`, `incident` | Truth only: which story planted the row. |
| `truth_format` | Truth only: the truth rules the row follows. Every row SimpleEvents writes now carries `timeline-truth/2`. Rows without it are format 1 (v0.2.0 and before). It is a field on each row, not a header line, so every line stays a row and JSONL readers that ignore unknown fields keep working. |

**Order.** Rows sort by `(occurred_at, source, source_event_id)`, so a tie has one fixed order. That order is arbitrary (event ids are random), so nothing that depends on order uses it. Every row of one entity and source that shares `occurred_at` with another is flagged `order_ambiguous`, whoever made the rows: a single actor's same-second writes are no more ordered than two actors'. The scorer grades the flag.

**Failed calls make no row.** A call with an `errorCode` changed nothing, so it is never a row and never the before value of the next change.

**Create rows.** A create row lists the paths whose starting value the record carries, as any change does (`CreateRole`: `assumeRolePolicyDocument`). A create whose record carries no value (`CreateBucket` without a canned ACL, `CreateUser` without tags, `CreateAccessKey`) has none.

**Before.** A path's before value is known (`before_known: true`, `before_from` naming the row it comes from) when an earlier row of the same entity, incarnation and source set that path with a known value, or that source created the entity. It is unknown on the first row of a lifetime whose create is not in the log and after a row whose value the log did not carry. Create rows carry no `before_known`. Paths are per source: a Workspace row never tells an Okta status.

**Coverage gaps (stopped trails).** These rules follow ADR-0002 of the Simplified Security design. A CloudTrail trail's `StopLogging` or `DeleteTrail` opens a window that its next `StartLogging` closes (with no restart it stays open). The window is a coverage gap for every AWS entity of the account unless the log shows the account was still recorded: another trail of the account was logging over the whole window (started at or before the stop, not stopped or deleted before the window ends); or the stream delivered an event of the account strictly inside the window, in whole seconds (an event in the stop's or the start's own second does not count); or the stopped trail's `CreateTrail` is in the log, the account has events before that creation, and no other trail of the account was stopped or deleted between the latest of those and the window's end. A before taken across a gap, or touching it, is `before_known: false` with no `before_from` and no `before_candidates`: a change inside the gap may have been missed. The gap takes precedence over a same-second tie, and it counts only from a row that set the value. Because the second kind of evidence depends on every delivered event, `generate` builds the truth of a run that stops a trail again once the stream is out.

**Ambiguous before (same-second ties).** These rules follow ADR-0002 of the Simplified Security design:
- When rows of one second write one path and tie, neither before names a single row. Each is `before_known: false` with `before_candidates`: the sorted ids of the row that set the value before that second (or `unknown` when that value is not known) and of the other writes in the tie. The next write's before is also one of the tied writes: `before_known: false`, candidates the tied rows.
- Adds to one collection in one second commute, and so do removes, because adding or removing a member gives the same collection in any order. Such rows keep the before of the row order, with no candidates, and are still flagged.
- An add with a remove ties, and so does an add or a remove with a `set`.
- A whole-entity change (path `*`) ties with every path written in its second. The `*` row is a candidate for each of those paths. The `*` row's own before is one of the entity's previous state and the other rows of that second. Afterwards those paths are unknown, with no candidates.

**Actor links.** An actor gets a person `entity_key` only when the record carries evidence ADR-0002 accepts for a high-confidence link. For CloudTrail that is IAM Identity Center user context: `userIdentity.onBehalfOf` with both `userId` and `identityStoreArn`. A role named `AWSReservedSSO_*` and a session named by an email are not evidence, because anyone allowed to create roles or sessions can choose those names (that is the point of `change.self_asserted_session`). The change stories' Identity Center sessions carry `onBehalfOf` (a stable user id per person and `arn:aws:identitystore::<account>:identitystore/d-<10 hex>`), so their links are evidenced. A story that set a link on a record without that context would get no link in the truth. The truth format has no low-confidence suggestion field, so a self-asserted name gives no link at all. Okta, Workspace and GitHub records name the person directly; a GitHub App or GitHub Actions actor is no person and gets no link.

**Truth formats.** `score-timeline` reads both formats and prints the truth format in its report (`truth_format` in `--json`). On format 1 truth, a `pre-window` incarnation accepts any `unknown-start:` prediction. On format 2 truth, when both sides give `before_candidates` for a tied path, they must be the same set (otherwise one `before_from_errors`), and a known before on a tied path is a `before_errors`.

## The change stories

| Scenario | Sources | The pitfall it plants |
|---|---|---|
| `change.okta_group_rule` | Okta | A group rule run adds up to `change_stories.group_rule.max_members` people (all active people when fewer; the default world has 16) to one group, as Okta logs it: one `group.user_membership.add` per person, actor Okta itself, all naming the rule in `debugContext.debugData.triggeredByGroupRuleId`. Each event writes two rows (hub ADR-0002: a membership changes both nouns): `update` of `groups` (op `add`) on the person and `update` of `members` (op `add`) on the group (`entity_key` `okta:<group id>`), each naming the other in `related`. Every person needs a row; collapsing the run by rule or by time loses people. |
| `change.s3_bucket_recreated` | AWS | Create, `PutBucketPolicy`, `PutBucketLifecycle` (an archive rule: "archiving" is this API call), `DeleteBucket`, `CreateBucket` of the same name, `PutBucketPolicy`. One entity, two incarnations; the second policy's before is the new bucket's empty policy, not the first lifetime's. |
| `change.iam_role_path_recreated` | AWS | `CreateRole` under path `/service/` (its row records `assumeRolePolicyDocument`, which the record carries), `AttachRolePolicy` (`op: add`), `DetachRolePolicy` (`op: remove`; a role must have no attached policy before `DeleteRole`), `DeleteRole`, then `CreateRole` of the same name under `/app/` (after `change_stories.bucket_recreate.recreate_after_minutes`) and `AttachRolePolicy`. IAM role names are unique per account whatever the path, so the entity key leaves the path out (`aws:arn:aws:iam::<account>:role/<name>`): one entity, two incarnations. Each row's `subject` is the ARN as its record names it, path included, so the first lifetime's rows keep `/service/` and the second's `/app/`; a tool that keys on the full ARN splits the role, and one that keeps only the latest path rewrites the first lifetime. The second create has a new role id. No captured record has the `DetachRolePolicy` or `DeleteRole` shape; both follow the IAM API reference (sources/aws/change.go). |
| `change.same_second_policy` | AWS | Two people write the policy of a new bucket in the same CloudTrail second. Both rows are flagged `order_ambiguous`, and each before is unknown with the create and the other write as `before_candidates`. |
| `change.failed_and_interleaved` | AWS | Policy, ACL, a public policy denied with `AccessDenied`, policy again; then one managed policy attached to a role (`op: add`). The second policy's before is the first policy: the ACL is another path, and the failed call is no row. |
| `change.self_asserted_session` | AWS | An owner-tagged IAM user key assumes the support role with `--role-session-name` set to another employee's email, then tags a bucket. The actor may not be linked to that employee (`must_not_link`), and no automatic link is expected at all. |
| `change.recycled_email` | Okta + Workspace | A leaver is suspended and deleted in Workspace and deactivated and deleted in Okta; days later a new hire gets the same address (a new Okta id). Two people, two timelines, never merged. A second instance on the same address hands it on again: the previous hire leaves. |
| `change.recycled_unseen_offboarding` | Workspace | A person is suspended and unsuspended (still one person); days later the same address is created again with no deletion in the log, as if it fell outside retention. The create closes the old alias and starts a new person, flagged `recycled_identity`. |
| `change.person_connected_later` | Workspace + Okta + GitHub + AWS | One person is created in Workspace and Okta, added to an Okta group and a GitHub team; days later (`change_stories.connected_later.aws_after_days`) their first AWS row appears, made through an IAM Identity Center (`AWSReservedSSO_*`) session whose record carries `userIdentity.onBehalfOf`. One person across four sources, the AWS identity linked even though AWS history starts later. |

## Scoring

`simple-events score-timeline --truth truth.jsonl --predictions pred.jsonl [--json] [--fail-under M=V] [--fail-over M=V]`

| Metric | Meaning |
|---|---|
| `row_precision`, `row_recall`, `row_f1` | Rows matched on the row key. Predicted rows on truth events with a subject the event does not change, and repeated rows for one key (a re-delivery written twice), count against precision. |
| `action_accuracy`, `action_errors` | Matched rows with the right verb. |
| `wrong_merges` | Per predicted entity, the truth entities it holds beyond the first (two people merged, two buckets merged). The report names them. |
| `wrong_splits` | Per truth entity, the predicted entities it is spread over beyond the first (a person's AWS identity left as a person of its own). |
| `incarnation_accuracy`, `incarnation_errors` | Matched rows whose truth has an incarnation; times compare as instants at millisecond precision. |
| `before_accuracy`, `before_errors`, `before_from_errors` | `before_known` right per path; `before_from`, when given, naming the right row (any row of an `order_ambiguous` tie is accepted); `before_candidates`, when both sides give them, the same set. |
| `op_errors` | Matched paths whose `op` differs (absent counts as `set`). |
| `flag_errors` | Per matched row, each flag (`order_ambiguous`, `recycled_identity`) one side states and the other does not. |
| `actor_link_accuracy`, `actor_links_missing`, `actor_links_wrong`, `self_asserted_links` | The actor linked to the right person, not linked, linked to the wrong person or where no link is allowed, and linked to the person a self-asserted session name claims. A predicted person key stands for the truth person most of its subject rows belong to. |

Ratios with nothing to count print `n/a` and are listed in `metrics_na`; a gate on one fails, and so does a gate on an unknown metric name. The end-to-end test (`internal/cli/timeline_test.go`) scores the truth against itself (all 1.0) and against a copy with one planted error per story, and checks each count exactly.

## Not covered yet

- **Coverage gaps other than a stopped trail** (a bucket recreated while a region's logs were missing): the row format and the `unknown-start:` incarnation are in place, but no story drops events for an interval without stopping a trail. Stopped trails are covered (above); the truth has no field for the reason a before is unknown (`coverage_gap` or `lifetime_start`).
- **Recycled identity in other sources.** `change.recycled_unseen_offboarding` plants the unseen offboarding in Workspace only; Okta and GitHub logins are not planted yet.
- **Resource renames** (a GitHub repository renamed or transferred, one entity under two names): no story yet.
- **One event, many subjects.** Okta writes one event per person for a group rule run, so `change.okta_group_rule` plants many events; each writes two rows (the person and the group). A record that changes more than two entities at once (for example EC2 `CreateTags` on several resources) is not planted yet. GitHub team membership and Okta app membership still write one row, on the person.
- The recycled address and the late AWS history happen days apart, not months: incidents are squeezed to half the window. Widen the window (`--days`) for longer gaps.
