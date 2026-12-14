# Scenario files: checking them, and editor hints

> **Experimental.** Scenario files are a new way to write an incident as data instead of Go. The language can
> change before it ships.

The full language (header, entities, times, events, repeat, conditions, fragments, identities and every check
id) is in the [scenario language reference](scenario-language.md). Ready-made files are in
[`examples/aws/`](../examples/aws/).

A scenario file is YAML that lists events: who does what, to which entity, and when. Entities are declared under
their type and named in full wherever they are used, so the type of every reference is visible:

```yaml
language: 1
scenario: key_rotation_clean
summary: An engineer rotates a service user's key. New key, switch, disable the old one, delete it.
schema: {aws: 1}
labels: {class: benign_control}
entities:
  person:
    eng: {bind: {team: platform, active: true}}
  aws.iam.user:
    svc: {bind: {account: prod}}
  aws.iam.access_key:
    old: {bind: {user: aws.iam.user.svc, state: active}}
    new: {}
times:
  create:  start
  switch:  create + 10m..3h
  disable: switch + 1h..72h
  delete:  disable + 1d..14d
events:
  - {id: create_new, do: aws.iam.CreateAccessKey, at: create, actor: person.eng, user: aws.iam.user.svc,
     key: aws.iam.access_key.new}
  - {id: first_use_new, do: aws.s3.ListBuckets, at: switch, actor: aws.iam.user.svc,
     credential: aws.iam.access_key.new}
  - {id: disable_old, do: aws.iam.UpdateAccessKey, at: disable, actor: person.eng,
     key: aws.iam.access_key.old, status: Inactive}
  - {id: delete_old, do: aws.iam.DeleteAccessKey, at: delete, actor: person.eng, key: aws.iam.access_key.old}
```

## Check a file

```sh
simple-events scenarios check rotation.scenario.yaml
simple-events scenarios check --list          # every type, bind key, action and named value a file may use
```

The checker proves the file valid for every seed, every variable value and every branch: times are ordered,
credentials are live where a call succeeds, and every entity follows its state machine. Each problem is printed
with its file, line and one of 34 stable check ids, for example:

```text
rotation.scenario.yaml:31:5: error[S-STATE-003]: credential aws.iam.access_key.old is not live at this event
```

A file that passes also gets its derived numbers: `MaxSpan` (the latest an event can fall), `MinScale` (how far
the incident can be squeezed before a schema floor breaks) and the shortest window it fits in.

Some outcomes rest on rows that no capture has confirmed yet (`Assumed`), such as an expired session on SSM. A file
that relies on one passes the static checker with an `S-STATE-011` note and fails the plan-time check unless
unverified outcomes are allowed. The configuration key `identities.lifecycle.allow_unverified_outcomes` decides
(`scenarios check --config FILE`, else the built-in default, which is false), and `--allow-unverified-outcomes`
allows them for one check whatever the configuration says.

`--telemetry FILE` writes what the checker recorded, once, at the end: counts, the time per phase, diagnostics by id
and the SHA-256 of every file it read.

## Editor hints from the JSON Schema

[scenario.schema.json](scenario.schema.json) is a JSON Schema (draft 2020-12) generated from the provider schemas.
It lists the entity types allowed under `entities`, each type's bind keys, the actions allowed in `do` with their
fields, the named values (policy templates, ACLs, networks, permission sets) as enums, and, for every field that
takes an entity, a pattern for a full reference of the right type. An editor that reads YAML with JSON Schema then
completes these and underlines `bucket: aws.iam.user.u` before you run anything.

With the YAML extension for VS Code (Red Hat), put this comment on the first line of a scenario file:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/LuD1161/SimpleEvents/main/docs/scenario.schema.json
```

or map every scenario file to it in your settings:

```json
{
  "yaml.schemas": {
    "https://raw.githubusercontent.com/LuD1161/SimpleEvents/main/docs/scenario.schema.json": "*.scenario.yaml"
  }
}
```

To use the copy that matches your binary, write it next to your files and point the comment at that path:

```sh
simple-events scenarios schema --out scenario.schema.json
```

**The JSON Schema is a hint; the checker is the authority.** It cannot see whether a name is declared, the order of
times, state, variants or limits, so a file your editor accepts can still fail `scenarios check`. Nothing in a run
reads the JSON Schema.

## Two YAML pitfalls

Inside a `{flow: mapping}`, YAML gives two characters a meaning of their own. Quote a value that holds them:

- a comma: `at: "after_all(probes.end, wipe.end) + 1m"`. Unquoted, the comma ends the value.
- a bracket: `bucket: "aws.s3.bucket.targets[2]"`. Unquoted, `[` starts a list.

In block style (one key per line) neither needs quotes.

## A person and their identity in each provider

Each provider schema names the identity a person has there, in its `identity` block:

```yaml
identity: {type: github.org.user, person_key: person, person_acts_as: true}
```

- `type` is the entity type of that identity, and `person_key` the bind key that ties it to a `person`
  (`github.org.user` binds with `person: person.eve`).
- `person_acts_as: true` (GitHub, Okta, Google Workspace): an event with `actor: person.eve` acts as Eve's
  identity in that provider, so the identity must be live at the event. If the file declares it and it is removed,
  deleted or suspended by then, the call cannot succeed: `S-STATE-003`, unless the event declares the failure.
  If the file does not declare it, a live identity becomes a derived precondition the planner must meet.
- `person_acts_as: false` (AWS, GCP): in AWS a person acts through a single sign-on session, not as their IAM user;
  in GCP as their own Google user, not as a service account. The identity's state does not decide a person's calls.
- A person with two identities in one provider (an invited and a member account, say) must say which one acts:
  `as: github.org.user.acct` on the event. Without it the event is `S-TYPE-001`; the order of declarations never
  decides.

A credential a person passes in a person field, such as GitHub's `token:`, is checked like any other credential,
and it must belong to that person's identity (`S-STATE-009`).
