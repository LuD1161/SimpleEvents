# Scenario language reference

> **Experimental.** The scenario language is new and can change before it ships. Language version: `language: 1`.

A scenario file describes one incident as data: who does what, to which entity, and when. SimpleEvents checks
the file, then renders its events as log records with ground-truth labels. The engine does not know what an
attack is: `labels.class: attack` is copied into the truth, and nothing else reads it.

This page is the full reference. For checking files and editor hints, see [scenario-files.md](scenario-files.md).
For ready-made files, see [`examples/aws/`](../examples/aws/).

Contents:

1. [A first file](#1-a-first-file)
2. [The file header](#2-the-file-header)
3. [Names and references](#3-names-and-references)
4. [Entities and types](#4-entities-and-types)
5. [Bind and preconditions](#5-bind-and-preconditions)
6. [Times](#6-times)
7. [Events](#7-events)
8. [Variables and inline picks](#8-variables-and-inline-picks)
9. [Repeat](#9-repeat)
10. [Conditions: when](#10-conditions-when)
11. [Fragments](#11-fragments)
12. [A person and their identity](#12-a-person-and-their-identity)
13. [Labels and detections](#13-labels-and-detections)
14. [Assertions](#14-assertions)
15. [Limits](#15-limits)
16. [Running a file](#16-running-a-file)
17. [Check ids](#17-check-ids)
18. [Worked example](#18-worked-example)

## 1. A first file

```yaml
language: 1
scenario: key_creates_bucket
summary: A person mints a key for an IAM user. The key creates a bucket. The person deletes it.
schema: {aws: 1}
labels: {class: benign_control}
entities:
  person:
    a: {bind: {active: true}}                    # claim a person from the simulated world
  aws.iam.user:
    u: {bind: {owner: person.a}}                 # a bind may name another entity, in full
  aws.iam.access_key:
    a1: {}                                       # no bind: an event below creates it
  aws.s3.bucket:
    b1: {name: "scratch-{hex:6}", account: prod}
times:
  t0: start
  t1: t0 + 1m..10m
  t2: t1 + 5m..2h
events:
  - {id: mint, do: aws.iam.CreateAccessKey, at: t0, actor: person.a, user: aws.iam.user.u,
     key: aws.iam.access_key.a1}
  - {id: make, do: aws.s3.CreateBucket, at: t1, actor: aws.iam.user.u, credential: aws.iam.access_key.a1,
     bucket: aws.s3.bucket.b1, region: us-east-1}
  - {id: remove, do: aws.s3.DeleteBucket, at: t2, actor: person.a, bucket: aws.s3.bucket.b1}
```

A file is YAML, named `<name>.scenario.yaml`. Inside it there are only two small syntaxes: one for times
(section 6) and one for references (section 3). Repetition, conditions and fragments are YAML keys with fixed
shapes, not expressions.

The checker proves the file valid for every seed, every variable value and every branch before anything is
written. A file holds constraints (`t1: t0 + 1m..10m`), not fixed values.

## 2. The file header

| Key | Required | Meaning |
|---|---|---|
| `language` | Yes | Language version. Write `language: 1`. Missing or unknown is `S-PARSE-002`. |
| `scenario` | Yes | The scenario's name. A NAME (section 3). |
| `summary` | Yes | One or two sentences. Missing is `S-META-001`. |
| `schema` | Yes | The provider schemas the file uses, with their versions: `schema: {aws: 1}`, `schema: {aws: 1, okta: 1}`. The core schema (`person`, `caller`, `core.*` actions) is always loaded. Providers today: `aws`, `gcp`, `github`, `okta`, `workspace`. |
| `labels` | Yes | Metadata copied into the truth (section 13). At least `class`. |
| `opt_in` | No | `true` or `false` (default `false`). An opt-in scenario is skipped by `--scenarios all`. |
| `vars` | No | Variables (section 8). |
| `entities` | No | Entities, grouped by type (section 4). |
| `times` | No | Named times (section 6). |
| `events` | Yes | Events, repeats and fragment uses, in any order (sections 7, 9, 11). |
| `assert` | No | Timing assertions (section 14). |

Any other top-level key is `S-PARSE-001`, with a suggestion when the key is close to a known one.

YAML anchors, aliases and merge keys (`&a`, `*a`, `<<`) are refused with `S-PARSE-001`: write values out. A file
holds one YAML document.

## 3. Names and references

**NAME** is a lowercase letter, then lowercase letters, digits or `_`: `t1`, `dead_use`, `svc`.

There are two kinds of names, and they never collide:

- **Plain names**: variables, times, event ids, repeats, fragment uses. They share one namespace per file and are
  written bare: `t1`, `probes`.
- **Entity names**: one namespace per type. The short name appears once, where it is declared under its type.
  **Every use is the full reference** `<type>.<name>`: `aws.s3.bucket.b1`, `person.alice`, `caller.c1`.

So `person.admin` and `aws.iam.user.admin` are two different entities, and an entity may share its short name
with a time.

A bare short name where an entity is expected is `S-RESOLVE-001`, and the message gives the fix ("write
`aws.s3.bucket.b1`"). A full reference whose type does not fit the field is `S-TYPE-003`.

**Reserved names.** These may not name anything (`S-PARSE-001`):

- `start`, `each`, `index`, `prev`: they have a meaning in the language;
- `on`, `off`, `yes`, `no`, `y`, `n`: YAML 1.1 tools read them as booleans. They are also refused as unquoted
  values (`S-TYPE-003`): write `managed: true`, never `managed: yes`;
- `null`, `true`, `false`;
- the type roots `person`, `caller`, `core` and every provider id.

**Forms of an entity reference:**

| Where | Form | Example |
|---|---|---|
| An event field, `actor`, `credential`, `caller` | `<type>.<name>` | `bucket: aws.s3.bucket.b1` |
| A bind that names another entity | `<type>.<name>` | `bind: {owner: person.alice}` |
| One member of a set | `<type>.<name>[i]`, `.first`, `.last` (counted from 1) | `"aws.iam.user.leavers[2]"` |
| A repeat item (`as: b`) | `<set's type>.<item>` | `aws.s3.bucket.b` |
| A set formed by a repeat | `<repeat>.<type>.<name>` | `opened.aws.sts.session.s.last` |
| An entity a fragment exports | `<use>.<type>.<name>` | `hop.aws.sts.session.s` |
| The same entity in an earlier iteration | `{prev: <type>.<name>, back: N}` | `{prev: aws.iam.policy_version.v, back: 4}` |
| A session's expiry, as a time | `<type>.<name>.expires` | `aws.sts.session.sess.expires` |

**Two YAML pitfalls** inside a `{flow: mapping}`: quote a value that holds a comma or a square bracket.

```yaml
- {id: ok, do: aws.s3.ListBuckets, at: "after_all(probes.end, wipe.end) + 1m", actor: aws.iam.user.svc}
- {id: put, do: aws.s3.PutBucketAcl, at: t2, actor: person.a, bucket: "aws.s3.bucket.targets[2]", acl: private}
```

In block style (one key per line) neither needs quotes.

## 4. Entities and types

Entities are declared under their type:

```yaml
entities:
  person:
    admin: {bind: {team: security, active: true}}
  aws.iam.user:
    svc: {bind: {account: prod}}
  aws.iam.access_key:
    old: {bind: {user: aws.iam.user.svc, state: active}}
    new: {}                                           # created by an event in the file
  aws.s3.bucket:
    b1: {name: "scratch-{hex:6}", account: prod}      # created, with a drawn name
  caller:
    thief: {network: attackers.sign_in_networks}
```

Type names are namespaced like the actions: provider, service, thing (`aws.s3.bucket` beside
`aws.s3.CreateBucket`). `person` and `caller` are core types with no prefix. `simple-events scenarios check --list`
prints every type, its states and its bind keys.

Every entity is one of three kinds:

- **Bound**: it has a `bind` and must exist when the incident starts. The planner claims a matching subject from
  the simulated world.
- **Created**: no `bind`. Exactly one event in the file creates it (for example `key: aws.iam.access_key.new` on
  `aws.iam.CreateAccessKey`). Using it before that event is `S-STATE-001`.
- **Declared**: only `caller`. A caller is a host, a CI job or an attacker's machine. It exists for the incident
  and keeps one address throughout. Two callers can share one key.

Keys of an entity declaration:

| Key | Meaning |
|---|---|
| `bind` | Bind keys and their values (section 5). |
| `set` | `set: N` binds N different subjects (a whole number or an `int` variable). The entity is then a set: walk it with `for_each`, or name one member with `[i]`, `.first`, `.last`. |
| `pick`, `from` | `{pick: 2, from: person.leavers}` is a keyed draw of 2 different members of a set. It is a set itself. `pick: 1` is used like a single entity. |
| `shared` | `true` lets the planner bind this and other `shared` entities of the same type to one subject. Without it, two names are always two different subjects. |
| `name` | A name template for a created entity of a type the author names. It must contain `{hex:N}`, N from 4 to 16; `{index}` is also allowed inside a repeat. Missing is `S-TYPE-004`. |
| `account` | `prod` or `staging`. |
| `region` | A region from the schema's `region` list. |
| `network`, `kind` | For a `caller`: one of the world's networks, and one of `cli`, `sdk`, `console`, `terraform`, `cron`, `service`. |

**Named types need a drawn name.** Types the schema marks `named` (the `--list` output says "a created one needs
name with {hex:N}"), such as `aws.s3.bucket`, `aws.iam.user`, `aws.iam.role`, `aws.s3.object` and
`aws.lambda.function`, need `name:` with `{hex:N}` when created. A fixed name would collide in the second incident
of a run. Access keys and sessions get ids from the provider and take no name.

A set of callers gives each service its own stable address:

```yaml
entities:
  caller:
    hosts: {network: servers, kind: service, set: 3}
    winner: {pick: 1, from: caller.hosts}
```

## 5. Bind and preconditions

A bind says which existing subject the entity must be. Each bind key takes one value or one matcher:

```yaml
bind: {team: security, active: true}                       # exact values
bind: {team: {not_in: [platform, security]}}               # a matcher: {in: [...]}, {not: v} or {not_in: [...]}
bind: {region: {one_of: [us-east-1, eu-west-1]}}           # draw the value first, then bind to it
bind: {left_ago: 7d..10d}                                  # a duration range: left 7 to 10 days before start
bind: {owner: person.leaver}                               # a key that names another entity, in full
```

A matcher narrows the candidates; a keyed draw then picks one. `one_of` is different: it draws a value, then
binds to it. A bind key the type does not have is `S-TYPE-002`. A bad matcher is `S-TYPE-003`.

Some useful bind keys (all of them are in `--list`):

| Type | Bind keys |
|---|---|
| `person` | `active`, `left`, `left_ago`, `team`, `handle` |
| `aws.iam.user` | `account`, `name`, `owner`, `owner_tag`, `owner_left`, `cleanup_missed` |
| `aws.iam.access_key` | `user`, `state` |
| `aws.iam.role` | `account`, `name`, `managed`, `break_glass`, `permission_set`, `sso_of` |
| `aws.s3.bucket` | `account`, `name`, `managed`, `public_access_block`, `versioning` |
| `aws.lambda.function`, `aws.ec2.instance`, `aws.ec2.security_group`, `aws.ssm.parameter`, `aws.kms.key`, `aws.secretsmanager.secret`, `aws.states.state_machine` | `account`, `name`, `managed`, `region` (the resource's records carry its own region in `awsRegion` and its ARN) |
| `okta.user`, `workspace.user`, `github.org.user` | `person` (and `state`) |

**Times cannot point at world facts.** "The day the person left" is known only at plan time, so it cannot be a
time anchor. Ask for the fact relative to `start` with a bind range instead (`left_ago: 7d..10d`), or branch on
it with `when` (section 10).

**Preconditions are derived, not written.** The static checker cannot see the state of a bound subject, so it
turns each need into a precondition and prints it:

```text
precondition: aws.iam.user.svc is in state active when the incident starts (its bind pins no state)
```

At plan time the planner meets each precondition by, in order: binding a subject that already meets it;
otherwise planning an earlier, ordinary event that makes it true (for example a `CreateAccessKey` before the
incident); otherwise leaving the incident out with a warning and a telemetry record (`placement.left_out_incidents`, reason
`no_subject`). The run goes on, even for a scenario named in `--scenarios`; it fails only if a named scenario
plants none of its incidents, or with `generate --strict-subjects`.

A bound entity is **held** from the start of the incident to the last event that touches it: no other incident
and no background transition may change it in that interval.

## 6. Times

Times are held in microseconds; each source writes at its own precision (CloudTrail: whole seconds).

```text
time   := anchor { "+" span }            at most 4 spans
anchor := ref | "after_all(" ref { "," ref } ")"
span   := dur | dur ".." dur              a range is one keyed draw
dur    := DECIMAL ("s" | "m" | "h" | "d") | a duration variable     fractions allowed: 0.5s
```

```yaml
times:
  t0:   start                              # the incident's start
  t1:   t0 + 10s..5m                       # some value in that range, drawn per incident
  late: t1 + 1h + 10s..2m                  # chained spans: each range is its own draw
  wait: t1 + grace                         # a duration variable
  ok:   after_all(bf1.end, bf2.end) + 5s..30s   # after the latest of several refs
```

**Anchors (refs):**

| Ref | Meaning |
|---|---|
| `start` | The incident's start. |
| a time name | A time from `times:`. |
| an event id | The time of that event. |
| `each` | Inside a repeat: this iteration's start. |
| `<repeat>.first`, `<repeat>.last` | The start of the first and the last iteration, by number. |
| `<repeat>.end` | The latest time of any event in the repeat, nested repeats included. |
| `<repeat>.each` | Inside a nested body: the start of the named outer iteration. |
| `<use>.<output>` | A time or event a fragment exports. |
| `<type>.<name>.expires` | A session's mint time plus its duration. The only time ref that names an entity. |
| `after_all(a, b, ...)` | The latest of two or more refs. |

Rules:

- Each time has one definition. Order in the file does not matter: a time may name an event or repeat declared
  further down. A cycle is `S-RESOLVE-002`.
- An event may write a time expression directly in `at`.
- Draws are keyed per incident and per name. Adding an event or a field shifts no other draw.
- Event ids in a repeat body are local to the body. From outside, use the repeat's `.first`, `.last` or `.end`.
- The checker proves that every ordering the state needs holds for every draw: `S-TIME-001` (never holds),
  `S-TIME-002` (fails for some draws, with the worst case), `S-TIME-003` (two events touch one entity, one changes
  it, and neither order is guaranteed). For `after_all`, `spread` and `.end` the bounds are safe but can be wider
  than the truth, so the checker may refuse a valid file; it never accepts an invalid one.

Schema floors the checker enforces include 60 s from a key disable or delete to its first rejected use, and 900 s
as the shortest session. A floor never shrinks when the incident is squeezed into a short window.

## 7. Events

```yaml
events:
  - {id: disable, do: aws.iam.UpdateAccessKey, at: revoke, actor: person.admin,
     key: aws.iam.access_key.old, status: Inactive}
```

`do` is an action: the provider, a dot, then the event's name in that provider's catalog
(`aws.iam.CreateAccessKey`, `okta.user.lifecycle.deactivate`, `github.org.invite_member`). Every key that is not
a common field below is a field of that action. `--list` prints each action's fields; `*` marks a required one,
and `(creates)` the field that names the entity the event creates.

**Captured AWS calls.** Besides the actions the AWS schema writes by hand, a file may make any read-only call
the API coverage runs captured, as `aws.<service>.<eventName>` (`aws.ecr.BatchGetImage`,
`aws.ssm.GetParametersByPath`). `sources/aws/schema/v1/captured.actions.yaml` lists them; `go generate` writes it
from `sources/aws/apidata`. Such an action takes no fields of its own: the record replays the call's captured
request and response, with the file's actor, account and time. Captured writes are not offered yet: naming one is
`S-TYPE-002`. `simple-events calls --where scenario` lists every AWS call a file can make and the action that makes it.

**Step Functions.** `aws.states.StartExecution` starts an execution of a bound `aws.states.state_machine`
(`machine:`, required). `name` and `input` set the request's execution name and input (both drawn when left out),
and `qualifier` starts it through a version or alias of the machine (`qualifier: live` appends `:live` to the
machine's ARN). A state machine can only be bound, never created by a file. The timeline truth adds the execution
to the machine's `executions`, with the response's `executionArn`.

**Common fields:**

| Field | Required | Meaning |
|---|---|---|
| `id` | Yes | A plain name, unique in its scope. |
| `do` | Yes | The action. |
| `at` | Yes | A time expression (section 6). |
| `actor` | Yes, except for facts | Who acts: `person.<name>`, a provider identity (`aws.iam.user.svc`, `okta.user.login`), a session (`aws.sts.session.sess`), or the root user (`aws.iam.root.<name>`). A service actor is a mapping: `actor: {service: lambda, resource: aws.lambda.function.fn}` (services: `cloudformation`, `config`, `lambda`). Core facts (`core.person.leave`, `core.cleanup.missed`) take no actor. |
| `as` | When needed | Which of a person's identities acts, when the person has two in one provider (section 12). |
| `credential` | See right | The credential the actor signs with, such as `aws.iam.access_key.old`. It must belong to the actor (`S-STATE-009`). Required when the file declares any credential of that actor; otherwise the planner uses the one the actor has at that time. A person, a session or a service actor has none. |
| `account` | No | `prod` or `staging`. Default: the account of the entity acted on, else `prod`. |
| `caller` | No | `caller.<name>`. Default: the actor's usual place. |
| `network` | No | A one-off caller from a world network: `people`, `vpn`, `carrier`, `hotels`, `servers`, `ci`, `platform`, `far_away`, `unfamiliar`, or `attackers.<table>` from config. |
| `region` | No | A region from the schema's list. |
| `expect` | No | A result other than success: `{result: auth_rejected}`. Optional assertions `error` and `logged`. `result: derived` lets the checker fill in the result that the state dictates. No `expect` means success. |
| `visible` | No | An assertion that the event does (or does not) reach the log. Visibility is derived; a wrong assertion is `S-STATE-014`. |
| `when` | No | A condition (section 10). |
| `detections` | No | Detection ids this event should trigger. Each must be listed in `labels.detections`. |

**Person fields.** A provider may add fields that only a person actor takes. These are provider fields, not
common fields:

| Provider | Field | Values |
|---|---|---|
| `aws` | `permission_set` | A permission set from config: `AdministratorAccess` (default), `PowerUserAccess`, `ReadOnlyAccess`. A write through a read-only set needs `expect: {result: access_denied}` (`S-STATE-013`). |
| `aws` | `via` | `cli` (default) or `console`. |
| `github` | `via` | `web` or `api`. |
| `github` | `token` | A `github.personal_access_token.token` entity. It is checked like any credential and must belong to the person's identity (`S-STATE-009`). |

**Results and visibility.** A failed call changes nothing and creates nothing. A call that is rejected for a dead
credential, made while the trail is stopped, or of an action the provider does not log by default, is real but
hidden: no record is written, and the truth gets a NoEvent label with a reason (`auth_rejected`, `delivery_gap`,
`not_logged_by_default`). A hidden event may not carry a detection (`S-META-003`).

```yaml
- {id: dead_use, do: aws.s3.ListBuckets, at: each, actor: aws.iam.user.svc,
   credential: aws.iam.access_key.old, expect: {result: auth_rejected, logged: false}}
```

## 8. Variables and inline picks

```yaml
vars:
  attempts: {type: int, range: 2..6}            # drawn once per incident
  pivot:    {type: bool, chance: 0.3}
  wait:     {type: duration, range: 5m..2h}
  region:   {type: string, one_of: [us-east-1, eu-west-1]}
```

- Types: `int`, `bool`, `duration`, `string`. A variable declares every value it may take, with `range`,
  `chance` or `one_of`, and the checker proves the file for all of them. `range: 3..3` is a constant.
- Use a variable as a `count`, a set size, a duration in a time, a `when` condition, or a field value of its type.
- Config may narrow a variable (`scenarios.<name>.vars`) but never widen it, so a config change cannot make a
  checked file invalid.
- A bad variable or a value outside its declared values is `S-TYPE-005`.

**Inline `one_of`** draws one value for a single field or bind key, keyed by the event id and field:

```yaml
- {id: make, do: aws.s3.CreateBucket, at: t1, actor: person.a, bucket: aws.s3.bucket.b1,
   region: {one_of: [us-east-1, eu-west-1]}}
```

Use a variable instead when several events must agree on the value. Inside a repeat body the inline form is drawn
again in each iteration.

**Pick** (`{pick: N, from: <set>}`, section 4) is the entity form of a draw: exactly N different members of a set.

## 9. Repeat

```yaml
- repeat: probes            # the repeat's name, a plain name
  count: attempts           # a whole number or an int variable
  first: revoke + 2m..20m   # when the first iteration starts
  gap: 5s..60s              # from one iteration's start to the next
  events:
    - {id: dead_use, do: aws.s3.ListBuckets, at: each, actor: aws.iam.user.svc,
       credential: aws.iam.access_key.old, expect: {result: auth_rejected}}
```

| Key | Meaning |
|---|---|
| `repeat` | The repeat's name. |
| `count` | How many times: a whole number of at least 1, or an `int` variable. |
| `for_each`, `as` | Instead of `count`: walk a bound set (`for_each: aws.s3.bucket.targets`, `as: b` makes `aws.s3.bucket.b` in the body) or a literal list (`for_each: [us-east-1, eu-west-1]`, `as: reg` makes the plain name `reg`). |
| `first` | When the first iteration starts. Required when the count can exceed 1. |
| `gap` | The time from one iteration's start to the next, in order. A fixed value gives a cadence. |
| `spread` | Instead of `gap`: each iteration starts at `first` plus its own draw from the range, in no fixed order (`spread: 0s..4h` is "all on one afternoon"). |
| `when` | A condition on variables or pick membership only. |
| `vars`, `entities` | Private to one iteration, drawn or bound fresh each time. |
| `events` | The body: events, nested repeats, fragment uses. |

Rules:

- `count` or `for_each`, never both; `gap` or `spread`, exactly one. Breaking a shape rule is `S-TYPE-005`.
- Repeats nest at most two deep. `each` is always the innermost iteration's start; `<outer>.each` reaches the
  outer one.
- A bound entity in a body is bound once per iteration, to a different subject each time unless it sets
  `shared: true`. A created one is created once per iteration, so each CI run gets its own session.
- A body entity may bind through the item: `svc: {bind: {owner: person.p}}`. The planner binds each set member
  together with its dependents.
- Body entities form a set over the iterations, named `<repeat>.<type>.<name>`, addressable from outside with
  `[i]`, `.first`, `.last` or `pick`.

**The iteration index.** Inside a body, `index` is the iteration number, from 1:

```yaml
policy: {by_index: [read_one_bucket, read_all_s3, read_write_s3]}   # a field value by position
when: {index: {min: 5}}                                              # also max, or a single number
name: "build-{index}-{hex:6}"                                        # in a name template
```

A `by_index` list must be at least as long as the largest count (`S-TYPE-003`).

**The previous iteration.** `{prev: aws.iam.policy_version.v, back: 4}` is the same body entity 4 iterations back
(`back` is a whole number of 1 or more, default 1). The event must be guarded by an `index` condition that proves the iteration exists, or it
is `S-RESOLVE-001`:

```yaml
- repeat: creep
  count: 8
  first: start
  gap: 2d..3d
  entities:
    aws.iam.policy_version:
      v: {}
  events:
    - {id: trim, when: {index: {min: 5}}, do: aws.iam.DeletePolicyVersion, at: each, actor: person.insider,
       version: {prev: aws.iam.policy_version.v, back: 4}}
    - {id: widen, do: aws.iam.CreatePolicyVersion, at: each + 1m..5m, actor: person.insider,
       iam_policy: aws.iam.policy.pol, version: aws.iam.policy_version.v, set_default: true,
       policy: {by_index: [read_one_bucket, read_all_s3, read_all_s3, read_write_s3, read_write_s3, read_all, pass_role, admin]}}
```

**The locality rule.** An event guarded by a per-iteration condition (a body variable, pick membership, or an
attribute of the item or a body entity) may change only entities that belong to that iteration. The checker then
checks each iteration on its own instead of every combination. Breaking the rule is `S-TYPE-005`.

## 10. Conditions: when

`when` sits on an event, a repeat or a fragment use. It has these shapes and no expression syntax:

```yaml
when: pivot                                                            # a bool variable
when: {var: region, is: eu-west-1}                                     # a variable's value
when: {entity: aws.s3.bucket.b, attr: public_access_block, is: true}   # an attribute, read at this event
when: {item: person.p, in: person.missed}                              # a repeat item in a pick
when: {index: {min: 5}}                                                # the iteration number
when: {not: pivot}                                                     # also {all: [...]} and {any: [...]}
```

- `not`, `all` and `any` nest at most 3 deep.
- There is no `else`: write the opposite condition.
- An attribute condition reads the value the planner found on the bound subject at the start, plus the file's own
  earlier changes. If the bind pins the attribute, or the file creates the entity, the condition is decided
  statically. Otherwise both values are checked. Reading an attribute counts as touching the entity for
  `S-TIME-003`.
- `when` on a repeat or a fragment use reads variables and pick membership only.
- Anything that refers to a guarded event, repeat or use must carry the same guard. Otherwise the name does not
  exist in some variant: `S-RESOLVE-001`.
- A bad condition is `S-TYPE-005`.

A **variant** is one combination of file-level condition outcomes. The checker checks every variant, up to 64.

## 11. Fragments

A fragment is a reusable piece with typed inputs, in `<name>.fragment.yaml` beside the scenario file.

```yaml
fragment: assume_role
inputs:
  who:  person                                  # used inside as person.who
  role: aws.iam.role                            # used inside as aws.iam.role.role
  at:   time
  life: {type: duration, range: 15m..12h}
entities:
  aws.sts.session:
    s: {}
events:
  - {id: assume, do: aws.sts.AssumeRole, at: at, actor: person.who, role: aws.iam.role.role,
     session: aws.sts.session.s, duration: life}
outputs:
  entities: [aws.sts.session.s]
  times: {done: assume}
```

Use it from a scenario:

```yaml
events:
  - {use: assume_role, as: hop, with: {who: person.eve, role: aws.iam.role.ops, at: t0, life: 1h}}
  - {id: look, do: aws.s3.ListBuckets, at: hop.done + 1m..5m, actor: hop.aws.sts.session.s}
```

- Top-level keys of a fragment: `language` (optional), `fragment`, `inputs`, `vars`, `entities`, `times`,
  `events`, `assert`, `outputs`.
- Input types: any entity type by its full name, `time`, `duration`, `int`, `string`, `bool`. An entity input is
  passed as a full reference and used inside as `<type>.<input>`. A `time` input takes any time expression.
- Names inside a fragment are private. Exported entities are `<use>.<type>.<name>`; exported times are
  `<use>.<output>`.
- A use takes `use`, `as`, `with` and `when`.
- Fragments may use fragments, with no cycle and at most 4 deep. A cycle, depth or missing input is
  `S-RESOLVE-003`.
- An `assert` inside a fragment is checked wherever the fragment is used.

## 12. A person and their identity

`person` is the link between providers. Each provider schema names the identity type a person has there and the
bind key that ties it to the person:

| Provider | Identity | Bind key | `person_acts_as` |
|---|---|---|---|
| `aws` | `aws.iam.user` | `owner` | `false` |
| `gcp` | `gcp.iam.service_account` | `owner` | `false` |
| `github` | `github.org.user` | `person` | `true` |
| `okta` | `okta.user` | `person` | `true` |
| `workspace` | `workspace.user` | `person` | `true` |

So `okta.user.login` bound with `{person: person.leaver}` and `aws.iam.user.svc` bound with
`{owner: person.leaver}` belong to the same human.

- **`person_acts_as: true`** (GitHub, Okta, Workspace): an event with `actor: person.eve` acts as Eve's identity in
  that provider, so the identity must be live at the event. If the file declares the identity and it is removed,
  deleted or suspended by then, the call cannot succeed (`S-STATE-003`) unless the event declares the failure. If
  the file does not declare it, a live identity becomes a derived precondition.
- **`person_acts_as: false`** (AWS, GCP): in AWS a person acts through a single sign-on session (see
  `permission_set` and `via`), not as their IAM user; in GCP through their own Google user. The identity's state
  does not decide a person's calls.
- **Two identities in one provider**: the event must say which one acts, with `as`. Without it the event is
  `S-TYPE-001`; the order of declarations never decides.

```yaml
entities:
  person:
    eve: {bind: {active: true}}
  github.org.user:
    acct:    {bind: {person: person.eve, state: member}}
    invited: {bind: {person: person.eve, state: invited}}
  github.repo.repository:
    app: {bind: {}}
events:
  - {id: push, do: github.git.push, at: start, actor: person.eve, as: github.org.user.acct,
     repo: github.repo.repository.app}
```

A file that spans providers is a story and must name the linking person in `labels.person` (`S-META-005`).

## 13. Labels and detections

```yaml
labels:
  class: attack
  technique: {attack: T1078.004}           # also stratus: <id>
  detections: [revoked_key_used]
  anchors: {revoked_key_used: [aws.s3.PutBucketAcl]}
  person: person.leaver                    # one person, a list, or a bound set
  visibility_gap: false
```

| Key | Meaning |
|---|---|
| `class` | `attack`, `misconfiguration`, `notable_change`, `attribution_case` or `benign_control`. |
| `technique` | `attack` (a MITRE ATT&CK id) and `stratus` (a Stratus Red Team id), each optional. |
| `detections` | Every detection id the file uses. Each must be used on at least one event in some variant (`S-META-002`). |
| `anchors` | Per detection, the actions that anchor it. Each must be an action some visible event uses (`S-META-004`). |
| `person` | The person the labels are about. Required when the file spans providers. |
| `visibility_gap` | `true` when no variant has a visible event that could carry a detection. |

The first three classes need at least one detection on a visible event, unless `visibility_gap: true`.
`attribution_case` and `benign_control` may not carry detections. Both rules are `S-META-005`. A variant of an
attack with no detectable step is reported as a note, not an error.

## 14. Assertions

```yaml
assert:
  - {from: root_login, to: review, max: 1h}
  - {from: disable, to: probes.first, min: 60s}
  - {from: start_trail, to: aws.sts.session.sess.expires, min: 0s}
```

`from` and `to` are time expressions; `min`, `max` or both are fixed durations. An assertion changes nothing that
is sampled. The checker proves it for every draw, or reports `S-TIME-004`.

## 15. Limits

The language is total: no unbounded loop, no recursion, no functions, no I/O. Limits apply to the expanded file:

| Limit | Value |
|---|---|
| File size | 256 KiB (each fragment too) |
| Events in the largest expansion | 1,024 |
| Entities in the largest expansion | 256 |
| Iterations of one repeat | 256 |
| Variants | 64 |
| Events checked over all variants and counts | 200,000 |
| Repeat nesting | 2 deep |
| Fragment nesting | 4 deep |
| Spans in one time | 4 |
| Condition nesting (`not`, `all`, `any`) | 3 deep |

Over a size limit the file is refused with `S-PARSE-002` and never checked in part.

## 16. Running a file

Check a file. This runs every static phase and prints derived numbers and preconditions:

```sh
simple-events scenarios check stale_key_exfil.scenario.yaml
simple-events scenarios check --list                    # every type, bind key, action, field and named value
simple-events scenarios check FILE --telemetry check.json
simple-events scenarios schema --out scenario.schema.json   # JSON Schema for editor hints
```

```text
stale_key_exfil.scenario.yaml:6:10: note[S-META-005]: visibility-gap variant, no detectable step: variant: pivot = false (attempts=2)
stale_key_exfil.scenario.yaml: ok (stale_key_exfil): MaxSpan 30m0s, MinScale 0.5, shortest window 15m0s, 4 variant(s), 2 expansion(s), 2.015037ms
  precondition: aws.iam.user.svc is in state active when the incident starts (its bind pins no state)
  precondition: aws.s3.bucket.target is in state exists when the incident starts (its bind pins no state)
```

- `MaxSpan`: the latest an event can fall after `start`.
- `MinScale`: how far the incident can be squeezed before a schema floor breaks.
- Shortest window: the shortest `--window` the file fits in.

Generate records from a file:

```sh
simple-events generate --scenario-file stale_key_exfil.scenario.yaml --labels labels.jsonl
```

`--scenario-file` is repeatable. Each file is checked first, and any error stops the run with the checker's
message. Each file is then planted `--per-scenario` times (default 3) next to whatever `--scenarios` selects
(`--scenarios all` plants every built-in scenario and the files):

- the incident's variables, picks, counts, conditions and times are drawn from its own stream, so one seed
  gives one output;
- people, IAM users, keys and resources bind to the configured world, and a bound key's disable or delete goes
  on the run's credential plan, so routine traffic sees it too;
- records come from the same builders as the built-in scenarios, and each one gets a label row with the
  file's scenario name and class;
- a call signed by a dead credential, or made while the file has stopped the account's trail, writes no record.
  It becomes a NoEvent label with the reason `auth_rejected` or `delivery_gap`.

When an incident of a file finds no free subject (every IAM user it could bind is busy with another incident at
that time), it is left out and a warning names it, as under `--scenarios all`; the run goes on with the rest.

A file whose `scenario` name is a built-in scenario's replaces it for that run, and an info line says so.
AWS, Okta, Google Workspace and GitHub actions render, each through its own source's record builders. A file
whose events span providers becomes one incident across those sources, like a built-in story: every record
names the file as its story and carries the email of the person `labels.person` names. A file that uses another
provider's actions (GCP today) is refused, and the message lists those actions. With `--telemetry FILE`, the run report has a `scenario_files` entry per file. It holds the
file's SHA-256, its compiled events, the check time, and the incidents, records, NoEvents and render time.

Each problem is printed with its file, line, column and check id, in the file the author wrote (never the
expansion), with the variant or iteration where that matters and a fix where one exists:

```text
revoked.scenario.yaml:39:9: error[S-STATE-003]: credential aws.iam.access_key.old is not live at this event
```

## 17. Check ids

There are 34 stable ids. `note` diagnostics inform; `error` diagnostics refuse the file.

| Id | Meaning |
|---|---|
| `S-PARSE-001` | YAML syntax, unknown key, bad or reserved name, anchor or alias. |
| `S-PARSE-002` | Language or schema version, or a size limit. |
| `S-RESOLVE-001` | Unknown name, a bare short name for an entity, or a name that does not exist in some variant. |
| `S-RESOLVE-002` | Duplicate name, or a cycle among times. |
| `S-RESOLVE-003` | Fragment cycle, depth over 4, or a missing input. |
| `S-TYPE-001` | A required field is missing (including `as` when a person has two identities in one provider). |
| `S-TYPE-002` | Unknown field, bind key, entity type, action or provider. |
| `S-TYPE-003` | Wrong type or value, such as a reference of the wrong type or an unquoted `yes`. |
| `S-TYPE-004` | A created named entity without `{hex:N}` in its name. |
| `S-TYPE-005` | Bad variable or condition, a repeat shape rule, or the locality rule. |
| `S-META-001` | `summary` missing, or `class` not in the vocabulary. |
| `S-META-002` | A per-event detection not declared, or a declared detection never used. |
| `S-META-003` | A detection on an event that is not visible. |
| `S-META-004` | An anchor names an action no visible event uses. |
| `S-META-005` | The class rule, a bad technique id, or a multi-provider file without `labels.person`. Also the note for a variant with no detectable step. |
| `S-TIME-001` | A required ordering fails for every draw. |
| `S-TIME-002` | A required ordering fails for some draws; the message shows the worst case. |
| `S-TIME-003` | Two events touch one entity, one changes it, and neither order is guaranteed. |
| `S-TIME-004` | An `assert` is not guaranteed for every draw. |
| `S-STATE-001` | An entity is used before it is created. |
| `S-STATE-002` | An entity is used after it is deleted. |
| `S-STATE-003` | A success needs a live credential or a live identity. |
| `S-STATE-004` | A declared result disagrees with the outcome table. |
| `S-STATE-005` | A dead-credential result on a live credential. |
| `S-STATE-006` | A counted limit (such as two keys per user) is exceeded without the result the schema names. |
| `S-STATE-007` | A session is used after it expires without `expect: {result: expired}`. |
| `S-STATE-008` | A session succeeds after its parent is gone, or where its kind cannot. |
| `S-STATE-009` | A credential or token does not belong to the actor, or a child to its parent. |
| `S-STATE-010` | A rejected use falls inside the propagation window after a disable or delete. |
| `S-STATE-011` | The event relies on an outcome no capture has confirmed (`Assumed`). A note statically; an error at plan time unless unverified outcomes are allowed. |
| `S-STATE-012` | The file deletes a bound entity of a type the plan does not track. |
| `S-STATE-013` | An attribute rule denies the call (for example a public ACL on a blocked bucket, or a write through a read-only permission set) and the event does not declare it. |
| `S-STATE-014` | `visible` or `logged` disagrees with the trail state or the action's logging rule. |
| `S-STATE-015` | `expect.result` is not a result the action offers. |

## 18. Worked example

A service key is disabled. Someone keeps trying it from an attacker network, and in some incidents switches to a
second key of the same user that still works, and makes a bucket public.

```yaml
language: 1
scenario: stale_key_exfil
summary: A service key is disabled. A caller keeps trying it, then sometimes switches to a second live key and exposes a bucket.
schema: {aws: 1}
labels:
  class: attack
  technique: {attack: T1078.004}
  detections: [revoked_key_used]
  anchors: {revoked_key_used: [aws.s3.PutBucketAcl]}
vars:
  attempts: {type: int, range: 2..6}
  pivot:    {type: bool, chance: 0.3}
entities:
  person:
    admin: {bind: {team: security, active: true}}
  aws.iam.user:
    svc: {bind: {account: prod}}
  aws.iam.access_key:
    old:   {bind: {user: aws.iam.user.svc, state: active}}
    other: {bind: {user: aws.iam.user.svc, state: active}}
  aws.s3.bucket:
    target: {bind: {managed: true, public_access_block: false}}
  caller:
    thief: {network: attackers.sign_in_networks}
times:
  revoke:   start
  pivot_at: probes.end + 30s..5m
events:
  - {id: disable, do: aws.iam.UpdateAccessKey, at: revoke, actor: person.admin,
     key: aws.iam.access_key.old, status: Inactive}
  - repeat: probes
    count: attempts
    first: revoke + 2m..20m
    gap: 5s..60s
    events:
      - {id: dead_use, do: aws.s3.ListBuckets, at: each, actor: aws.iam.user.svc,
         credential: aws.iam.access_key.old, caller: caller.thief,
         expect: {result: auth_rejected, logged: false}}
  - {id: pivot_write, when: pivot, do: aws.s3.PutBucketAcl, at: pivot_at, actor: aws.iam.user.svc,
     credential: aws.iam.access_key.other, caller: caller.thief, bucket: aws.s3.bucket.target,
     acl: public_read, detections: [revoked_key_used]}
assert:
  - {from: disable, to: probes.first, min: 60s}
```

Reading it top to bottom:

1. **Header.** One provider, AWS schema 1. The class is `attack`, so a detection is required; `revoked_key_used`
   sits on `pivot_write` and is anchored on its action.
2. **Variables.** `attempts` (2 to 6 rejected tries) and `pivot` (true in about 30% of incidents) are drawn once
   per incident. The checker proves the file for every value.
3. **Entities.** Every entity is bound: an admin from the security team, a production service user, two of its
   active keys, and a managed bucket whose public access block is off. `old` and `other` have different names,
   so they are always two different keys. `caller.thief` keeps one attacker address for the whole incident.
4. **Times.** `revoke` is the start. `pivot_at` hangs off `probes.end`, the last probe, even though the repeat is
   declared further down.
5. **Events.** `disable` turns the key off. The `probes` repeat starts 2 to 20 minutes later, at least the 60 s
   floor the schema requires; each probe is rejected and declares it, so it writes no record and becomes a
   NoEvent label with reason `auth_rejected`. Without `expect` the probe would be `S-STATE-003`.
6. **The branch.** `pivot_write` happens only when `pivot` is true. It signs with the other, still-active key.
   Because the bucket's bind pins `public_access_block: false`, the public ACL is allowed (`S-STATE-013` would
   fire on a blocked bucket).
7. **The assertion** restates the 60 s floor as a checked fact.

`scenarios check` accepts it with one note: in the variant where `pivot` is false, nothing detectable happens,
which is an honest visibility gap. It also prints the derived preconditions, such as the service user being
active when the incident starts, which the planner must meet before it plants the incident.
