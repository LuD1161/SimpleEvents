package scenario

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// head is the start of an inline test file; headAll loads every provider and names the linking person.
const head = `language: 1
scenario: inline
summary: An inline test file.
schema: {aws: 1}
labels: {class: benign_control}
`

const headAll = `language: 1
scenario: inline
summary: An inline test file.
schema: {aws: 1, okta: 1, gcp: 1, workspace: 1}
labels: {class: benign_control, person: person.eng}
`

// ents declares one person and an IAM user with an active key.
const ents = `entities:
  person:
    eng: {bind: {team: platform, active: true}}
  aws.iam.user:
    svc: {bind: {account: prod}}
  aws.iam.access_key:
    old: {bind: {user: aws.iam.user.svc, state: active}}
`

const fragAssume = `fragment: assume_role
inputs:
  who:  person
  role: aws.iam.role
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
`

type notFound struct{}

func (notFound) Error() string { return "no such file" }

func checkSrc(t *testing.T, src string) *Result {
	t.Helper()
	files := map[string]string{
		"assume_role": fragAssume,
		"loop_a":      "fragment: loop_a\nevents:\n  - {use: loop_b, as: b}\n",
		"loop_b":      "fragment: loop_b\nevents:\n  - {use: loop_a, as: a}\n",
		"notfrag":     head + ents + "events: []\n",
	}
	return Check(testRegistry(t), "inline.scenario.yaml", []byte(src), Options{ReadFragment: func(name string) (string, []byte, error) {
		if s, ok := files[name]; ok {
			return name + ".fragment.yaml", []byte(s), nil
		}
		return "", nil, notFound{}
	}})
}

func manyEvents(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString("      - {id: e")
		b.WriteString(string(rune('a' + i)))
		b.WriteString(", do: aws.iam.ListRoles, at: each, actor: person.eng}\n")
	}
	return b.String()
}

func TestInlineCases(t *testing.T) {
	cases := []struct {
		name, want string // want: "" for valid, else an error id that must be reported
		src        string
	}{
		{"var shapes", "", head + `vars:
  a: {type: int, one_of: [1, 2, 3]}
  b: {type: string, one_of: [us-east-1, eu-west-1]}
  c: {type: bool, chance: 0.5}
  d: {type: duration, range: 1m..5m}
` + ents + `times: {t0: start}
events:
  - {id: one, when: {all: [c, {var: b, is: eu-west-1}, {not: {var: a, is: 2}}]}, do: aws.s3.ListBuckets, at: t0 + d, actor: aws.iam.user.svc,
     credential: aws.iam.access_key.old, region: b}
  - {id: two, when: {any: [c, {var: a, is: 3}]}, do: aws.ec2.DescribeInstances, at: t0 + 1h, actor: aws.iam.user.svc,
     credential: aws.iam.access_key.old}
`},
		{"bad var type", TypeCond, head + "vars:\n  a: {type: float, range: 1..2}\n" + ents + "events: []\n"},
		{"int without range", TypeCond, head + "vars:\n  a: {type: int}\n" + ents + "events: []\n"},
		{"bool chance out of range", TypeCond, head + "vars:\n  a: {type: bool, chance: 2}\n" + ents + "events: []\n"},
		{"string without one_of", TypeCond, head + "vars:\n  a: {type: string}\n" + ents + "events: []\n"},
		{"duration bad range", TypeCond, head + "vars:\n  a: {type: duration, range: 5m..1m}\n" + ents + "events: []\n"},
		{"entity as var", TypeCond, head + "vars:\n  a: {type: person}\n" + ents + "events: []\n"},
		{"is value outside domain", TypeCond, head + "vars:\n  c: {type: bool, chance: 0.5}\n" + ents + `events:
  - {id: one, when: {var: c, is: maybe}, do: aws.iam.ListRoles, at: start, actor: person.eng}
`},
		{"unknown entity type", TypeUnknown, head + "entities:\n  aws.s3.buckit:\n    b: {}\nevents: []\n"},
		{"type of a provider not loaded", TypeUnknown, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: benign_control}\nentities:\n  okta.user:\n    u: {bind: {state: active}}\nevents: []\n"},
		{"unknown provider", TypeUnknown, "language: 1\nscenario: x\nsummary: x.\nschema: {azure: 1}\nlabels: {class: benign_control}\nevents: []\n"},
		{"unknown schema version", ParseLimit, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 9}\nlabels: {class: benign_control}\nevents: []\n"},
		{"no schema", TypeMissing, "language: 1\nscenario: x\nsummary: x.\nlabels: {class: benign_control}\nevents: []\n"},
		{"no language", ParseLimit, "scenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: benign_control}\nevents: []\n"},
		{"yaml syntax", ParseSyntax, "language: 1\nscenario: [x\n"},
		{"alias", ParseSyntax, "language: 1\nscenario: &a x\nsummary: *a\n"},
		{"empty", ParseSyntax, ""},
		{"not a mapping", ParseSyntax, "- a\n- b\n"},
		{"reserved plain name", ParseSyntax, head + ents + "times:\n  aws: start\nevents: []\n"},
		{"bad name", ParseSyntax, head + ents + "times:\n  Bad: start\nevents: []\n"},
		{"too many spans", ParseSyntax, head + ents + "times:\n  t: start + 1m + 1m + 1m + 1m + 1m\nevents: []\n"},
		{"duration without unit", ParseSyntax, head + ents + "times:\n  t: start + 10\nevents: []\n"},
		{"backwards range", TypeValue, head + ents + "times:\n  t: start + 5m..1m\nevents: []\n"},
		{"each outside repeat", ResolveUnknown, head + ents + "times:\n  t: each + 1m\nevents: []\n"},
		{"unknown dotted time", ResolveUnknown, head + ents + `events:
  - repeat: r
    count: 1
    events:
      - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}
  - {id: two, do: aws.iam.ListRoles, at: r.middle, actor: person.eng}
`},
		{"body event from outside", ResolveUnknown, head + ents + `events:
  - repeat: r
    count: 1
    events:
      - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}
  - {id: two, do: aws.iam.ListRoles, at: one + 1m, actor: person.eng}
`},
		{"conditional ref", ResolveUnknown, head + "vars:\n  c: {type: bool, chance: 0.5}\n" + ents + `events:
  - {id: one, when: c, do: aws.iam.ListRoles, at: start, actor: person.eng}
  - {id: two, do: aws.iam.ListRoles, at: one + 1m, actor: person.eng}
`},
		{"conditional ref guarded", "", head + "vars:\n  c: {type: bool, chance: 0.5}\n" + ents + `events:
  - {id: one, when: c, do: aws.iam.ListRoles, at: start, actor: person.eng}
  - {id: two, when: c, do: aws.iam.ListRoles, at: one + 1m, actor: person.eng}
`},
		{"bare entity name in a bind", ResolveUnknown, head + "entities:\n  person:\n    eng: {bind: {active: true}}\n  aws.iam.user:\n    svc: {bind: {owner: eng}}\nevents: []\n"},
		{"qualified with the wrong type", ResolveUnknown, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: aws.iam.user.eng}\n"},
		{"member of a non-set", ResolveUnknown, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: \"person.eng[2]\"}\n"},
		{"member above size", ResolveUnknown, head + ents + `  aws.s3.bucket:
    bs: {bind: {account: prod}, set: 2}
events:
  - {id: one, do: aws.s3.GetBucketAcl, at: start, actor: person.eng, bucket: "aws.s3.bucket.bs[3]"}
`},
		{"members first and last", "", head + ents + `  aws.s3.bucket:
    bs: {bind: {account: prod}, set: 2}
events:
  - {id: one, do: aws.s3.GetBucketAcl, at: start, actor: person.eng, bucket: aws.s3.bucket.bs.first}
  - {id: two, do: aws.s3.GetBucketAcl, at: start + 1m, actor: person.eng, bucket: aws.s3.bucket.bs.last}
`},
		{"set as field", TypeValue, head + ents + `  aws.s3.bucket:
    bs: {bind: {account: prod}, set: 2}
events:
  - {id: one, do: aws.s3.GetBucketAcl, at: start, actor: person.eng, bucket: aws.s3.bucket.bs}
`},
		{"okta, workspace and gcp", "", headAll + ents + `  okta.user:
    login: {bind: {person: person.eng, state: active}}
  okta.app:
    aws_app: {bind: {name: AWS IAM Identity Center}}
  okta.session:
    os: {}
  workspace.user:
    wu: {bind: {person: person.eng, state: active}}
  gcp.iam.service_account:
    sa: {bind: {project: example-prod}}
  gcp.iam.service_account_key:
    k: {}
  gcp.storage.bucket:
    gb: {bind: {project: example-prod}}
times: {t0: start}
events:
  - {id: sign_in, do: okta.user.session.start, at: t0, actor: okta.user.login, user: okta.user.login, session: okta.session.os}
  - {id: sso, do: okta.user.authentication.sso, at: t0 + 1m, actor: okta.user.login, user: okta.user.login, app: okta.app.aws_app}
  - {id: done, do: okta.user.session.end, at: t0 + 2m, actor: okta.user.login, session: okta.session.os}
  - {id: grant, do: okta.user.account.privilege.grant, at: t0 + 3m, actor: person.eng, user: okta.user.login, role: SUPER_ADMIN}
  - {id: ws, do: workspace.login.login_success, at: t0 + 4m, actor: person.eng, user: workspace.user.wu}
  - {id: setting, do: workspace.admin.CHANGE_APPLICATION_SETTING, at: t0 + 5m, actor: person.eng, application: Gmail, setting: Enable automatic forwarding}
  - {id: mint, do: gcp.iam.CreateServiceAccountKey, at: t0 + 6m, actor: person.eng, service_account: gcp.iam.service_account.sa, key: gcp.iam.service_account_key.k}
  - {id: public, do: gcp.storage.setIamPermissions, at: t0 + 8m, actor: gcp.iam.service_account.sa, credential: gcp.iam.service_account_key.k,
     bucket: gcp.storage.bucket.gb, policy: all_users_read}
  - {id: drop, do: gcp.iam.DeleteServiceAccountKey, at: t0 + 9m, actor: person.eng, key: gcp.iam.service_account_key.k}
`},
		{"identity of another provider acts", TypeValue, headAll + ents + `  okta.user:
    login: {bind: {person: person.eng, state: active}}
events:
  - {id: one, do: aws.iam.ListRoles, at: start, actor: okta.user.login}
`},
		{"entity that cannot act", TypeValue, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: aws.s3.bucket.b}\n"},
		{"service actor", "", head + ents + `  aws.lambda.function:
    fn: {bind: {account: prod}}
  aws.iam.role:
    exec: {bind: {account: prod}}
  aws.sts.session:
    s: {}
events:
  - {id: mint, do: aws.sts.AssumeRole, at: start, actor: {service: lambda, resource: aws.lambda.function.fn}, role: aws.iam.role.exec, session: aws.sts.session.s}
  - {id: use, do: aws.ssm.DescribeParameters, at: mint + 1m, actor: aws.sts.session.s}
`},
		{"unknown service", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: {service: batch}}\n"},
		{"fact with actor", TypeUnknown, head + ents + "events:\n  - {id: one, do: core.person.leave, at: start, actor: person.eng, person: person.eng}\n"},
		{"missing actor", TypeMissing, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start}\n"},
		{"missing credential", TypeMissing, head + ents + "events:\n  - {id: one, do: aws.s3.ListBuckets, at: start, actor: aws.iam.user.svc}\n"},
		{"credential not a credential", TypeValue, head + ents + "events:\n  - {id: one, do: aws.s3.ListBuckets, at: start, actor: aws.iam.user.svc, credential: aws.iam.user.svc}\n"},
		{"caller and network", TypeValue, head + ents + "  caller:\n    c: {network: servers}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, caller: caller.c, network: vpn}\n"},
		{"bad network", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, network: darknet}\n"},
		{"bad account", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, account: dev}\n"},
		{"permission set on a non-person", TypeValue, head + ents + "events:\n  - {id: one, do: aws.s3.ListBuckets, at: start, actor: aws.iam.user.svc, credential: aws.iam.access_key.old, permission_set: ReadOnlyAccess}\n"},
		{"read-only write", StateAttr, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.s3.PutBucketTagging, at: start, actor: person.eng, bucket: aws.s3.bucket.b, permission_set: ReadOnlyAccess}\n"},
		{"read-only write declared", "", head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.s3.PutBucketTagging, at: start, actor: person.eng, bucket: aws.s3.bucket.b, permission_set: ReadOnlyAccess,\n     expect: {result: access_denied}}\n"},
		{"unknown action", TypeUnknown, head + ents + "events:\n  - {id: one, do: aws.s3.ListBucket, at: start, actor: person.eng}\n"},
		{"provider not in schema", TypeUnknown, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: benign_control}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: okta.user.session.end, at: start, actor: person.eng}\n"},
		{"bad port", TypeValue, head + ents + "  aws.ec2.security_group:\n    sg: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.ec2.AuthorizeSecurityGroupIngress, at: start, actor: person.eng, group: aws.ec2.security_group.sg, port: 70000, cidr: 10.0.0.0/8}\n"},
		{"bad cidr", TypeValue, head + ents + "  aws.ec2.security_group:\n    sg: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.ec2.AuthorizeSecurityGroupIngress, at: start, actor: person.eng, group: aws.ec2.security_group.sg, port: 22, cidr: nowhere}\n"},
		{"bad bool", TypeValue, head + ents + "events:\n  - {id: one, do: aws.signin.ConsoleLogin, at: start, actor: person.eng, mfa: maybe}\n"},
		{"bad int", TypeValue, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.s3.PutBucketLifecycle, at: start, actor: person.eng, bucket: aws.s3.bucket.b, expire_days: 0}\n"},
		{"bad enum", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: Paused}\n"},
		{"short session", TypeValue, head + ents + "  aws.iam.role:\n    r: {bind: {account: prod}}\n  aws.sts.session:\n    s: {}\nevents:\n  - {id: one, do: aws.sts.AssumeRole, at: start, actor: person.eng, role: aws.iam.role.r, session: aws.sts.session.s, duration: 5m}\n"},
		{"long chained session", TypeValue, head + ents + `  aws.iam.role:
    r: {bind: {account: prod}}
  aws.sts.session:
    s1: {}
    s2: {}
events:
  - {id: one, do: aws.sts.AssumeRole, at: start, actor: person.eng, role: aws.iam.role.r, session: aws.sts.session.s1}
  - {id: two, do: aws.sts.AssumeRole, at: one + 1m, actor: aws.sts.session.s1, role: aws.iam.role.r, session: aws.sts.session.s2, duration: 2h}
`},
		{"bound session", TypeValue, head + ents + "  aws.sts.session:\n    s: {bind: {}}\nevents: []\n"},
		{"unbound api token", TypeValue, headAll + ents + "  okta.api_token:\n    tok: {}\nevents: []\n"},
		{"bad matcher", TypeValue, head + "entities:\n  person:\n    eng: {bind: {team: {near: platform}}}\nevents: []\n"},
		{"matchers", "", head + "entities:\n  person:\n    eng: {bind: {team: {not_in: [platform, security]}, active: true}}\n    two: {bind: {team: {in: [sales]}, handle: {not: x}}}\n    three: {bind: {team: {one_of: [sales, finance]}, left_ago: 1d..2d}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"bad left_ago", TypeValue, head + "entities:\n  person:\n    eng: {bind: {left_ago: soon}}\nevents: []\n"},
		{"bad versions", TypeValue, head + "entities:\n  aws.iam.policy:\n    p: {bind: {versions: many}}\nevents: []\n"},
		{"name on an unnamed type", TypeUnknown, head + "entities:\n  aws.iam.access_key:\n    k: {name: \"k-{hex:6}\"}\nevents: []\n"},
		{"name on a bound entity", TypeUnknown, head + "entities:\n  aws.s3.bucket:\n    b: {bind: {account: prod}, name: \"b-{hex:6}\"}\nevents: []\n"},
		{"unknown placeholder", TypeTemplate, head + "entities:\n  person:\n    eng: {bind: {active: true}}\n  aws.s3.bucket:\n    b: {name: \"b-{hex:6}-{day}\"}\nevents:\n  - {id: one, do: aws.s3.CreateBucket, at: start, actor: person.eng, bucket: aws.s3.bucket.b}\n"},
		{"index placeholder outside a body", TypeTemplate, head + "entities:\n  person:\n    eng: {bind: {active: true}}\n  aws.s3.bucket:\n    b: {name: \"b-{hex:6}-{index}\"}\nevents:\n  - {id: one, do: aws.s3.CreateBucket, at: start, actor: person.eng, bucket: aws.s3.bucket.b}\n"},
		{"key on the wrong type", TypeUnknown, head + "entities:\n  person:\n    eng: {bind: {active: true}, network: vpn}\nevents: []\n"},
		{"set without bind", TypeValue, head + "entities:\n  aws.s3.bucket:\n    b: {set: 2, name: \"b-{hex:6}\"}\nevents: []\n"},
		{"set of zero", TypeValue, head + "entities:\n  person:\n    p: {bind: {active: true}, set: 0}\nevents: []\n"},
		{"set by a bool", TypeCond, head + "vars:\n  c: {type: bool, chance: 0.5}\nentities:\n  person:\n    p: {bind: {active: true}, set: c}\nevents: []\n"},
		{"set by a variable", "", head + "vars:\n  n_p: {type: int, range: 2..3}\nentities:\n  person:\n    eng: {bind: {active: true}}\n    p: {bind: {active: true}, set: n_p}\nevents:\n  - repeat: r\n    for_each: person.p\n    as: x\n    first: start\n    gap: 1m\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.x}\n"},
		{"pick of a non-set", TypeCond, head + ents + "  caller:\n    one: {network: vpn}\n    two: {pick: 1, from: caller.one}\nevents: []\n"},
		{"pick too many", TypeCond, head + "entities:\n  person:\n    ps: {bind: {active: true}, set: 2}\n    some: {pick: 3, from: person.ps}\nevents: []\n"},
		{"pick with bind", TypeCond, head + "entities:\n  person:\n    ps: {bind: {active: true}, set: 2}\n    some: {pick: 1, from: person.ps, bind: {active: true}}\nevents: []\n"},
		{"pick of one acts", "", head + `entities:
  person:
    eng: {bind: {active: true}}
    ps: {bind: {active: true}, set: 3}
    winner: {pick: 1, from: person.ps}
events:
  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.winner}
`},
		{"pick in a body", "", head + `entities:
  person:
    eng: {bind: {active: true}}
  caller:
    hosts: {network: servers, set: 3}
events:
  - repeat: r
    count: 2
    first: start
    gap: 1m
    entities:
      caller:
        who: {pick: 1, from: caller.hosts}
    events:
      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng, caller: caller.who}
`},
		{"item not in the pick's set", TypeCond, head + `entities:
  person:
    eng: {bind: {active: true}}
    ps: {bind: {active: true}, set: 3}
    qs: {bind: {active: true}, set: 3}
    some: {pick: 1, from: person.qs}
events:
  - repeat: r
    for_each: person.ps
    as: p
    first: start
    gap: 1m
    events:
      - {id: one, when: {item: person.p, in: person.some}, do: aws.iam.ListRoles, at: each, actor: person.eng}
`},
		{"index condition outside a body", TypeCond, head + ents + "events:\n  - {id: one, when: {index: 2}, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"attribute condition on a repeat", TypeCond, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - repeat: r\n    count: 1\n    when: {entity: aws.s3.bucket.b, attr: public_access_block, is: true}\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"unknown attribute", TypeCond, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, when: {entity: aws.s3.bucket.b, attr: colour, is: red}, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"bad condition shape", TypeCond, head + ents + "events:\n  - {id: one, when: {maybe: x}, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"condition too deep", TypeCond, head + "vars:\n  c: {type: bool, chance: 0.5}\n" + ents + "events:\n  - {id: one, when: {not: {not: {not: {not: c}}}}, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"repeat without first", TypeMissing, head + ents + "events:\n  - repeat: r\n    count: 3\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng}\n"},
		{"repeat with neither count nor for_each", TypeMissing, head + ents + "events:\n  - repeat: r\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"repeat with gap and spread", TypeCond, head + ents + "events:\n  - repeat: r\n    count: 3\n    first: start\n    gap: 1m\n    spread: 0s..1h\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng}\n"},
		{"count below one", TypeCond, head + "vars:\n  n_x: {type: int, range: 0..3}\n" + ents + "events:\n  - repeat: r\n    count: n_x\n    first: start\n    gap: 1m\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng}\n"},
		{"count with as", TypeCond, head + ents + "events:\n  - repeat: r\n    count: 2\n    as: x\n    first: start\n    gap: 1m\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng}\n"},
		{"for_each without as", TypeMissing, head + ents + "events:\n  - repeat: r\n    for_each: [a, b]\n    first: start\n    gap: 1m\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng}\n"},
		{"for_each over a literal list", "", head + ents + "events:\n  - repeat: r\n    for_each: [us-east-1, eu-west-1]\n    as: reg\n    first: start\n    spread: 0s..1h\n    events:\n      - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng, region: reg}\n"},
		{"three deep", TypeCond, head + ents + "events:\n  - repeat: a\n    count: 1\n    events:\n      - repeat: b\n        count: 1\n        events:\n          - repeat: c\n            count: 1\n            events:\n              - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"nested repeats", "", head + ents + `events:
  - repeat: outer
    count: 2
    first: start
    gap: 1h
    events:
      - repeat: inner
        count: 3
        first: each + 1m
        gap: 1m
        events:
          - {id: one, do: aws.iam.ListRoles, at: each, actor: person.eng}
          - {id: two, do: aws.iam.ListRoles, at: outer.each + 30m, actor: person.eng}
      - {id: after, do: aws.iam.ListRoles, at: inner.end + 1m, actor: person.eng}
  - {id: last, do: aws.iam.ListRoles, at: "after_all(outer.last, outer.end) + 1m", actor: person.eng}
`},
		{"formed set", "", head + ents + `events:
  - repeat: mk
    count: 2
    first: start
    gap: 10m
    entities:
      aws.s3.bucket:
        b: {name: "b-{hex:6}-{index}"}
    events:
      - {id: make, do: aws.s3.CreateBucket, at: each, actor: person.eng, bucket: aws.s3.bucket.b}
  - {id: look, do: aws.s3.GetBucketAcl, at: mk.end + 5m, actor: person.eng, bucket: "mk.aws.s3.bucket.b[2]"}
  - repeat: walk
    for_each: mk.aws.s3.bucket.b
    as: x
    first: look + 1m
    gap: 1m
    events:
      - {id: get, do: aws.s3.GetBucketPolicy, at: each, actor: person.eng, bucket: aws.s3.bucket.x}
`},
		{"locality broken", TypeCond, head + ents + `  aws.s3.bucket:
    shared_b: {bind: {account: prod}}
events:
  - repeat: r
    count: 2
    first: start
    gap: 1h
    vars:
      c: {type: bool, chance: 0.5}
    events:
      - {id: one, when: c, do: aws.s3.PutBucketVersioning, at: each, actor: person.eng, bucket: aws.s3.bucket.shared_b, status: Enabled}
`},
		{"locality kept", "", head + ents + `  aws.s3.bucket:
    bs: {bind: {account: prod}, set: 3}
events:
  - repeat: r
    for_each: aws.s3.bucket.bs
    as: b
    first: start
    gap: 1h
    vars:
      c: {type: bool, chance: 0.5}
    events:
      - {id: one, when: c, do: aws.s3.PutBucketTagging, at: each, actor: person.eng, bucket: aws.s3.bucket.b}
      - {id: two, when: {entity: aws.s3.bucket.b, attr: versioning, is: Enabled}, do: aws.s3.PutBucketVersioning, at: each + 1m,
         actor: person.eng, bucket: aws.s3.bucket.b, status: Suspended}
`},
		{"too many variants", ParseLimit, head + "vars:\n  a: {type: bool, chance: 0.5}\n  b: {type: bool, chance: 0.5}\n  c: {type: bool, chance: 0.5}\n  d: {type: bool, chance: 0.5}\n  e: {type: bool, chance: 0.5}\n  f: {type: bool, chance: 0.5}\n  g: {type: bool, chance: 0.5}\n" + ents + `events:
  - {id: one, when: {all: [a, b, c, d, e, f, g]}, do: aws.iam.ListRoles, at: start, actor: person.eng}
`},
		{"too many events", ParseLimit, head + ents + "events:\n  - repeat: r\n    count: 200\n    first: start\n    gap: 1s\n    events:\n" + manyEvents(6)},
		{"fragment cycle", ResolveFragment, head + ents + "events:\n  - {use: loop_a, as: a}\n"},
		{"not a fragment", ResolveFragment, head + ents + "events:\n  - {use: notfrag, as: a}\n"},
		{"fragment unknown input", TypeUnknown, head + ents + "  aws.iam.role:\n    ops: {bind: {account: prod}}\nevents:\n  - {use: assume_role, as: hop, with: {who: person.eng, role: aws.iam.role.ops, at: start, life: 1h, extra: 1}}\n"},
		{"fragment input out of range", TypeValue, head + ents + "  aws.iam.role:\n    ops: {bind: {account: prod}}\nevents:\n  - {use: assume_role, as: hop, with: {who: person.eng, role: aws.iam.role.ops, at: start, life: 1d}}\n"},
		{"fragment input of the wrong type", TypeValue, head + ents + "  aws.iam.role:\n    ops: {bind: {account: prod}}\nevents:\n  - {use: assume_role, as: hop, with: {who: aws.iam.role.ops, role: aws.iam.role.ops, at: start, life: 1h}}\n"},
		{"fragment output unknown", ResolveUnknown, head + ents + "  aws.iam.role:\n    ops: {bind: {account: prod}}\nevents:\n  - {use: assume_role, as: hop, with: {who: person.eng, role: aws.iam.role.ops, at: start, life: 1h}}\n  - {id: x, do: aws.iam.ListRoles, at: hop.nope, actor: person.eng}\n"},
		{"fragment use without as", TypeMissing, head + ents + "events:\n  - {use: assume_role}\n"},
		{"spans providers without labels.person", MetaClass, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1, okta: 1}\nlabels: {class: benign_control}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"attack without a detection", MetaClass, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"attack with nothing visible", MetaClass, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: core.person.leave, at: start, person: person.eng}\n"},
		{"attack with a visibility gap", "", "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack, visibility_gap: true}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: core.person.leave, at: start, person: person.eng}\n"},
		{"a false visibility gap", MetaClass, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack, visibility_gap: true}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"bad stratus id", MetaClass, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack, detections: [d], technique: {stratus: nope}}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, detections: [d]}\n"},
		{"anchor of an undeclared detection", MetaAnchor, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack, detections: [d], anchors: {e: [aws.iam.ListRoles]}}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, detections: [d]}\n"},
		{"labels.person not a person", TypeValue, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: benign_control, person: aws.iam.user.svc}\nentities:\n  aws.iam.user:\n    svc: {bind: {account: prod}}\nevents: []\n"},
		{"limit derived", "", head + ents + `events:
  - repeat: mint
    count: 3
    first: start
    gap: 5m
    entities:
      aws.iam.access_key:
        k: {}
    events:
      - {id: make, do: aws.iam.CreateAccessKey, at: each, actor: person.eng, user: aws.iam.user.svc, key: aws.iam.access_key.k, expect: {result: derived}}
`},
		{"limit not reached", StateLimit, head + ents + "  aws.iam.access_key:\n    k: {}\nevents:\n  - {id: make, do: aws.iam.CreateAccessKey, at: start, actor: person.eng, user: aws.iam.user.svc, key: aws.iam.access_key.k, expect: {result: limit_exceeded}}\n"},
		{"logged mismatch on a result", StateOutcome, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.s3.PutBucketTagging, at: start, actor: person.eng, bucket: aws.s3.bucket.b, expect: {result: access_denied, logged: false}}\n"},
		{"logged true on a data event", StateVisible, head + ents + "  aws.s3.bucket:\n    b: {bind: {account: prod}}\nevents:\n  - {id: one, do: aws.s3.ListObjects, at: start, actor: person.eng, bucket: aws.s3.bucket.b, expect: {result: access_denied, logged: true}}\n"},
		{"wrong error", StateOutcome, head + ents + `events:
  - {id: disable, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: Inactive}
  - {id: dead, do: aws.s3.ListBuckets, at: disable + 5m, actor: aws.iam.user.svc, credential: aws.iam.access_key.old, expect: {result: auth_rejected, error: AuthFailure}}
`},
		{"access denied on a dead key", StateOutcome, head + ents + `events:
  - {id: disable, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: Inactive}
  - {id: dead, do: aws.s3.ListBuckets, at: disable + 5m, actor: aws.iam.user.svc, credential: aws.iam.access_key.old, expect: {result: access_denied}}
`},
		{"re-enabled key", "", head + ents + `events:
  - {id: disable, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: Inactive}
  - {id: enable, do: aws.iam.UpdateAccessKey, at: disable + 1h, actor: person.eng, key: aws.iam.access_key.old, status: Active}
  - {id: use, do: aws.s3.ListBuckets, at: enable + 2m, actor: aws.iam.user.svc, credential: aws.iam.access_key.old}
`},
		{"re-enabled too soon", StatePropagate, head + ents + `events:
  - {id: disable, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: Inactive}
  - {id: enable, do: aws.iam.UpdateAccessKey, at: disable + 1h, actor: person.eng, key: aws.iam.access_key.old, status: Active}
  - {id: use, do: aws.s3.ListBuckets, at: enable + 10s, actor: aws.iam.user.svc, credential: aws.iam.access_key.old}
`},
		{"deleted user's key", StateCredential, head + ents + `events:
  - {id: gone, do: aws.iam.DeleteUser, at: start, actor: person.eng, user: aws.iam.user.svc}
  - {id: use, do: aws.s3.ListBuckets, at: gone + 5m, actor: aws.iam.user.svc, credential: aws.iam.access_key.old}
`},
		{"a deleted trail hides its account", "", "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack, detections: [d]}\nentities:\n  person:\n    eng: {bind: {active: true}}\n  aws.cloudtrail.trail:\n    t: {bind: {account: prod}}\nevents:\n  - {id: del, do: aws.cloudtrail.DeleteTrail, at: start, actor: person.eng, trail: aws.cloudtrail.trail.t, detections: [d]}\n  - {id: hidden, do: aws.iam.ListRoles, at: del + 2m, actor: person.eng, visible: false}\n  - {id: other_account, do: aws.iam.ListRoles, at: del + 3m, actor: person.eng, account: staging, visible: true}\n"},
		{"a created trail", "", head + ents + "  aws.cloudtrail.trail:\n    t: {name: \"t-{hex:6}\"}\nevents:\n  - {id: make, do: aws.cloudtrail.CreateTrail, at: start, actor: person.eng, trail: aws.cloudtrail.trail.t}\n  - {id: look, do: aws.iam.ListRoles, at: make + 2m, actor: person.eng}\n"},
		{"by_index too short", TypeValue, head + ents + "  aws.iam.policy:\n    p: {bind: {account: prod}}\nevents:\n  - repeat: r\n    count: 3\n    first: start\n    gap: 1d\n    entities:\n      aws.iam.policy_version:\n        v: {}\n    events:\n      - {id: w, do: aws.iam.CreatePolicyVersion, at: each, actor: person.eng, iam_policy: aws.iam.policy.p, version: aws.iam.policy_version.v, policy: {by_index: [admin]}}\n"},
		{"by_index outside a body", TypeValue, head + ents + "  aws.iam.policy:\n    p: {bind: {account: prod}}\n  aws.iam.policy_version:\n    v: {}\nevents:\n  - {id: w, do: aws.iam.CreatePolicyVersion, at: start, actor: person.eng, iam_policy: aws.iam.policy.p, version: aws.iam.policy_version.v, policy: {by_index: [admin]}}\n"},
		{"prev without a guard", ResolveUnknown, head + ents + "  aws.iam.policy:\n    p: {bind: {account: prod}}\nevents:\n  - repeat: r\n    count: 3\n    first: start\n    gap: 1d\n    entities:\n      aws.iam.policy_version:\n        v: {}\n    events:\n      - {id: w, do: aws.iam.CreatePolicyVersion, at: each, actor: person.eng, iam_policy: aws.iam.policy.p, version: aws.iam.policy_version.v, policy: admin}\n      - {id: d, do: aws.iam.DeletePolicyVersion, at: each + 1h, actor: person.eng, version: {prev: aws.iam.policy_version.v}}\n"},
		{"prev back zero", TypeValue, head + ents + "  aws.iam.policy:\n    p: {bind: {account: prod}}\nevents:\n  - repeat: r\n    count: 3\n    first: start\n    gap: 1d\n    entities:\n      aws.iam.policy_version:\n        v: {}\n    events:\n      - {id: d, when: {index: {min: 2}}, do: aws.iam.DeletePolicyVersion, at: each + 1h, actor: person.eng, version: {prev: aws.iam.policy_version.v, back: 0}}\n"},
		{"one_of entities and values", "", head + ents + "  aws.s3.bucket:\n    a: {bind: {account: prod}}\n    b: {bind: {account: staging}}\nevents:\n  - {id: one, do: aws.s3.PutBucketTagging, at: start, actor: person.eng, bucket: {one_of: [aws.s3.bucket.a, aws.s3.bucket.b]}}\n  - {id: two, do: aws.iam.UpdateAccessKey, at: start + 1m, actor: person.eng, key: aws.iam.access_key.old, status: {one_of: [Active, Inactive]}}\n"},
		{"bad mapping value", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: {pick: Active}}\n"},
		{"variable of the wrong type as a value", TypeValue, head + "vars:\n  c: {type: bool, chance: 0.5}\n" + ents + "events:\n  - {id: one, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: c}\n"},
		{"string variable as an enum value", TypeValue, head + "vars:\n  st: {type: string, one_of: [Active, Paused]}\n" + ents + "events:\n  - {id: one, do: aws.iam.UpdateAccessKey, at: start, actor: person.eng, key: aws.iam.access_key.old, status: st}\n"},
		{"int variable as a span", TypeValue, head + "vars:\n  c: {type: int, range: 1..2}\n" + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start + c, actor: person.eng}\n"},
		{"assert min above max", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\nassert:\n  - {from: start, to: one, min: 2h, max: 1h}\n"},
		{"assert shape", ParseSyntax, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\nassert:\n  - {from: start, to: one}\n"},
		{"duplicate entity", ResolveDuplicate, head + "entities:\n  person:\n    eng: {bind: {active: true}}\n  aws.iam.user:\n    eng: {bind: {account: prod}}\n  person :\n    eng: {bind: {active: true}}\nevents: []\n"},
		{"the same short name in two types and a time", "", head + "entities:\n  person:\n    admin: {bind: {active: true}}\n  aws.iam.user:\n    admin: {bind: {account: prod}}\ntimes:\n  admin: start\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: admin, actor: person.admin}\n"},
		{"session expiry in a time", "", head + ents + "  aws.iam.role:\n    r: {bind: {account: prod}}\n  aws.sts.session:\n    s: {}\ntimes:\n  late: aws.sts.session.s.expires + 1m\nevents:\n  - {id: mint, do: aws.sts.AssumeRole, at: start, actor: person.eng, role: aws.iam.role.r, session: aws.sts.session.s}\n  - {id: after, do: aws.iam.ListRoles, at: late, actor: aws.sts.session.s, expect: {result: expired}}\n"},
		{"expires of a key", TypeValue, head + ents + "times:\n  late: aws.iam.access_key.old.expires + 1m\nevents:\n  - {id: x, do: aws.iam.ListRoles, at: late, actor: person.eng}\n"},
		{"expires written bare", ResolveUnknown, head + ents + "  aws.iam.role:\n    r: {bind: {account: prod}}\n  aws.sts.session:\n    s: {}\ntimes:\n  late: s.expires + 1m\nevents:\n  - {id: mint, do: aws.sts.AssumeRole, at: start, actor: person.eng, role: aws.iam.role.r, session: aws.sts.session.s}\n"},
		{"expires of a session never minted", StateCreate, head + ents + "  aws.sts.session:\n    s: {}\ntimes:\n  late: aws.sts.session.s.expires + 1m\nevents:\n  - {id: x, do: aws.iam.ListRoles, at: late, actor: person.eng}\n"},
		{"a bound entity created", TypeValue, head + ents + "events:\n  - {id: mint, do: aws.iam.CreateAccessKey, at: start, actor: person.eng, user: aws.iam.user.svc, key: aws.iam.access_key.old}\n"},
	}
	cases = append(cases, []struct{ name, want, src string }{
		{"unknown region", TypeValue, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, region: mars-1}\n"},
		{"unknown region on an entity", TypeValue, head + ents + "  aws.ec2.instance:\n    i: {bind: {account: prod}, region: mars-1}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n"},
		{"as where a person does not act as an identity", TypeUnknown, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, as: aws.iam.user.svc}\n"},
		{"no events", TypeMissing, head + ents + "events: []\n"},
		{"empty repeat", TypeMissing, head + ents + "events:\n  - repeat: r\n    count: 1\n    events: []\n"},
		{"technique as a list", MetaClass, "language: 1\nscenario: x\nsummary: x.\nschema: {aws: 1}\nlabels: {class: attack, detections: [d], technique: {attack: []}}\nentities:\n  person:\n    eng: {bind: {active: true}}\nevents:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng, detections: [d]}\n"},
		{"two documents", ParseSyntax, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n---\nlanguage: 1\n"},
		{"times cannot subtract", ParseSyntax, head + ents + "events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n  - {id: two, do: aws.iam.ListRoles, at: one - 1m, actor: person.eng}\n"},
		{"a person leaves twice", StateDeleted, head + ents + "events:\n  - {id: one, do: core.person.leave, at: start, person: person.eng}\n  - {id: two, do: core.person.leave, at: one + 1d, person: person.eng}\n"},
		{"a session ends twice", StateDeleted, headAll + ents + "  okta.user:\n    login: {bind: {person: person.eng, state: active}}\n  okta.session:\n    os: {}\nevents:\n  - {id: sign_in, do: okta.user.session.start, at: start, actor: okta.user.login, user: okta.user.login, session: okta.session.os}\n  - {id: end1, do: okta.user.session.end, at: sign_in + 1m, actor: okta.user.login, session: okta.session.os}\n  - {id: end2, do: okta.user.session.end, at: end1 + 1m, actor: okta.user.login, session: okta.session.os}\n"},
		{"fragment duration is the value passed", StateExpiry, head + ents + "  aws.iam.role:\n    ops: {bind: {account: prod}}\nevents:\n  - {use: assume_role, as: hop, with: {who: person.eng, role: aws.iam.role.ops, at: start, life: 30m}}\n  - {id: late, do: aws.iam.ListRoles, at: hop.done + 40m, actor: hop.aws.sts.session.s}\n"},
		{"fragment duration 1h, use at 50m", "", head + ents + "  aws.iam.role:\n    ops: {bind: {account: prod}}\nevents:\n  - {use: assume_role, as: hop, with: {who: person.eng, role: aws.iam.role.ops, at: start, life: 1h}}\n  - {id: late, do: aws.iam.ListRoles, at: hop.done + 50m, actor: hop.aws.sts.session.s}\n"},
	}...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := checkSrc(t, tc.src)
			ids := errorIDs(r)
			if tc.want == "" {
				if len(ids) > 0 {
					t.Fatalf("want valid, got:\n%s", render(r))
				}
				return
			}
			for _, id := range ids {
				for _, w := range strings.Split(tc.want, "|") {
					if id == w {
						return
					}
				}
			}
			t.Fatalf("want %s, got:\n%s", tc.want, render(r))
		})
	}
}

// fakeFrozen is a plan-time world for the tests: an hour of window, one network, one person.
type fakeFrozen struct{}

func (fakeFrozen) Window() time.Duration { return time.Hour }
func (fakeFrozen) Names(list string) []string {
	if list == "network" {
		return []string{"servers"}
	}
	return nil
}
func (fakeFrozen) Candidates(typ string, _ map[string]string) int {
	if typ == "person" {
		return 1
	}
	return -1
}

func TestPlanTimeChecks(t *testing.T) {
	r := checkSrc(t, head+`entities:
  person:
    eng: {bind: {active: true}}
    two: {bind: {active: true}, set: 2}
  caller:
    c: {network: vpn}
times: {t0: start}
events:
  - {id: one, do: aws.iam.ListRoles, at: t0, actor: person.eng, network: vpn}
  - {id: two, do: aws.iam.ListRoles, at: t0 + 2h..3h, actor: person.two.first, caller: caller.c}
`)
	if !r.OK() {
		t.Fatal(render(r))
	}
	r.MinWindow = 2 * time.Hour // as a file whose squeeze needs two hours would
	pr := r.Plan(fakeFrozen{}, PlanOptions{PerScenario: 1})
	var ids []string
	for _, d := range pr.Diagnostics {
		ids = append(ids, d.ID)
	}
	joined := strings.Join(ids, ",")
	if strings.Count(joined, TypeValue) < 3 || !strings.Contains(joined, TimeImpossible) {
		t.Fatalf("want world fit, two unknown networks and a window refusal, got %v", pr.Diagnostics)
	}
	if len(pr.Stubbed) == 0 || pr.OK() {
		t.Fatal("want the stubbed checks listed and the plan refused")
	}
	if !(&Result{}).Plan(nil, PlanOptions{}).OK() {
		t.Fatal("an empty result plans clean")
	}
}

func TestListTelemetryAndDiagnostics(t *testing.T) {
	var b bytes.Buffer
	testRegistry(t).WriteList(&b)
	for _, want := range []string{"core schema 1", "aws.iam.access_key", "user=aws.iam.user*", "key=aws.iam.access_key (creates)*", "github schema 1"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("list lacks %q", want)
		}
	}
	r := checkSrc(t, head+ents+"events:\n  - {id: one, do: aws.iam.ListRoles, at: start, actor: person.eng}\n")
	j, err := json.Marshal(r.Telemetry)
	if err != nil || !strings.Contains(string(j), `"phase_us"`) || !strings.Contains(string(j), `"sha256"`) {
		t.Fatalf("telemetry: %v %s", err, j)
	}
	d := Diagnostic{ID: StateEvidence, Severity: Note, File: "f", Line: 2, Msg: "m", Detail: []string{"x"}}
	if got := d.String(); got != "f:2:1: note[S-STATE-011]: m\n  x" {
		t.Fatalf("diagnostic: %q", got)
	}
	if len(CheckIDs) != 34 {
		t.Fatalf("%d check ids, want 34", len(CheckIDs))
	}
	if fmtDur(-90*usSecond) != "-90s" || fmtDur(1500000) != "1.5s" || fmtDur(2*usDay) != "2d" {
		t.Fatal("fmtDur")
	}
	if _, err := CheckFile(testRegistry(t), "testdata/nope.scenario.yaml", Options{}); err == nil {
		t.Fatal("want an error for a missing file")
	}
}

func TestRegistryRefusesBadSchemas(t *testing.T) {
	bad := []string{
		"provider: zz\nversion: 1\nentity_types:\n  zz.a:\n    states: [x]\n    live: [y]\n",
		"provider: zz\nversion: 1\nactions:\n  zz.a.B:\n    {results: [nope]}\n",
		"provider: zz\nversion: 1\nunknown_key: 1\n",
		"provider: zz\nversion: 1\nactions:\n  yy.a.B: {}\n",
		"provider: zz\nversion: 2\n",
		"provider: zz\nversion: 1\nentity_types:\n  zz.a:\n    states: [x]\n    live: [x]\n  zz.a.b:\n    states: [x]\n    live: [x]\n",
	}
	for _, s := range bad {
		if _, err := NewRegistry(map[string]fsys{"zz": mapFS{"v1/schema.yaml": s}}); err == nil {
			t.Errorf("want an error for:\n%s", s)
		}
	}
}

// A change effect must name an entity field or created key of its action, a known verb and a known op; a path
// for an op; create only on the key the action creates and delete only on a field it moves to a terminal state.
// Good ones load.
func TestRegistryChangeEffects(t *testing.T) {
	head := "provider: zz\nversion: 1\nentity_types:\n  zz.b:\n    states: [x, gone]\n    live: [x]\n    terminal: [gone]\n" +
		"  zz.k:\n    parent: zz.b\n    states: [x, gone]\n    live: [x]\n    terminal: [gone]\nactions:\n  zz.s.Put:\n"
	cases := map[string]string{
		"{fields: {b: {type: zz.b}}, change: {entity: c, action: update}}":                       `change names field "c", which it does not have`,
		"{fields: {b: {type: zz.b}, n: {type: string}}, change: {entity: n, action: update}}":    `change names field "n", which is not an entity`,
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: rename}}":                       `change action "rename" is not one of`,
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: disable}}":                      `change action "disable" is not one of`,
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: update, path: p, op: replace}}": `change op "replace" is not one of`,
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: update, op: add}}":              `change op "add" needs a path`,
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: update, paths: p}}":             `field paths not found`,
		// hub ADR-0002, "Noun and verb": create and delete only on the noun the call creates or deletes
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: create}}":                                                                   `change action create on "b", which the action does not create`,
		"{fields: {b: {type: zz.b}}, creates: {k: {type: zz.k, state: x}}, change: {entity: b, action: create}}":                             `change action create on "b", which the action does not create`,
		"{creates: {k: {type: zz.k, state: x}}, change: {entity: k, action: update, path: status}}":                                          `change action update on "k", which the action creates: its row is create`,
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: delete}}":                                                                   `change action delete on "b", which the action does not move to a terminal state`,
		"{fields: {b: {type: zz.b}, k: {type: zz.k}}, transitions: [{entity: k, from: [x], to: gone}], change: {entity: b, action: delete}}": `change action delete on "b", which the action does not move`,
		"{fields: {b: {type: zz.b}}, transitions: [{entity: b, from: [x], to: gone}], change: {entity: b, action: update, path: status}}":    `change action update on "b", which the action ends: its row is delete`,
	}
	for body, want := range cases {
		_, err := NewRegistry(map[string]fsys{"zz": mapFS{"v1/schema.yaml": head + "    " + body + "\n"}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", body, err, want)
		}
	}
	for _, body := range []string{
		"{fields: {b: {type: zz.b}}, change: {entity: b, action: update, path: p, op: add}}",
		"{creates: {b: {type: zz.b, state: x}}, change: {entity: b, action: create}}",
		"{fields: {b: {type: zz.b}}, transitions: [{entity: b, from: [x], to: gone}], change: {entity: b, action: delete}}",
		"{fields: {b: {type: zz.b}}, creates: {k: {type: zz.k, state: x}}, change: {entity: k, action: create}}",
	} {
		if _, err := NewRegistry(map[string]fsys{"zz": mapFS{"v1/schema.yaml": head + "    " + body + "\n"}}); err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
}
