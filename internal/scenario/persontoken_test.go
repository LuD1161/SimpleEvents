package scenario

import (
	"io/fs"
	"slices"
	"testing"
)

// zzSchema is a minimal provider whose person acts with a token given in a person field, as GitHub's does.
const zzSchema = `provider: zz
version: 1
event_kind: zz.audit
identity: {type: zz.org.user, person_key: person, person_acts_as: true}
person_fields:
  token: {type: zz.auth.token}
entity_types:
  zz.org.user:
    states: [absent, member, removed]
    live: [member]
    actor: true
    bind_keys: {person: person, state: [member, removed]}
    state_binds: {state: {"*": "*"}}
  zz.auth.token:
    parent: zz.org.user
    parent_key: user
    states: [absent, granted, revoked]
    live: [granted]
    terminal: [revoked]
    credential: true
    bind_keys: {user: zz.org.user, state: [granted, revoked]}
    state_binds: {state: {"*": "*"}}
default_results: [success, auth_rejected]
results:
  success: {logged: true}
  auth_rejected: {dead: true}
outcomes:
  - {credential: zz.auth.token, state: [revoked, orphaned], family: ["*"], result: auth_rejected, logged: false, evidence: observed, source: test}
  - {credential: zz.org.user, state: [removed], family: ["*"], result: auth_rejected, logged: false, evidence: observed, source: test}
actions:
  zz.repo.read: {catalog: repo.read}
`

const zzHead = `language: 1
scenario: person_token
summary: A person calls with a token.
schema: {zz: 1}
labels: {class: benign_control}
entities:
  person:
    eve: {bind: {active: true}}
    mallory: {bind: {active: true}}
    gone: {bind: {active: true}}
    fresh: {bind: {active: true}}
    twin: {bind: {active: true}}
  zz.org.user:
    acct: {bind: {person: person.eve, state: member}}
    m_acct: {bind: {person: person.mallory, state: member}}
    gone_acct: {bind: {person: person.gone, state: removed}}
    twin_live: {bind: {person: person.twin, state: member}}
    twin_gone: {bind: {person: person.twin, state: removed}}
  zz.auth.token:
    good: {bind: {user: zz.org.user.acct, state: granted}}
    dead: {bind: {user: zz.org.user.acct, state: revoked}}
    twin_tok: {bind: {user: zz.org.user.twin_live, state: granted}}
events:
`

// TestPersonFieldToken: a token a person signs with in a person field is state-checked like a credential, and it
// must belong to the person's identity (review hole 4).
func TestPersonFieldToken(t *testing.T) {
	core := map[string]fs.FS{"zz": mapFS{"v1/schema.yaml": zzSchema}}
	reg, err := NewRegistry(core)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, want, ev string }{
		{"own live token", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.eve, token: zz.auth.token.good}\n"},
		{"no token", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.eve}\n"},
		{"revoked token", StateCredential, "  - {id: use, do: zz.repo.read, at: start, actor: person.eve, token: zz.auth.token.dead}\n"},
		{"revoked token declared", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.eve, token: zz.auth.token.dead, expect: {result: auth_rejected}}\n"},
		{"a person whose identity is removed", StateCredential, "  - {id: use, do: zz.repo.read, at: start, actor: person.gone}\n"},
		{"a removed identity, declared", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.gone, expect: {result: auth_rejected}}\n"},
		{"no identity declared: a precondition", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.fresh}\n"},
		{"two identities, none named", TypeMissing, "  - {id: use, do: zz.repo.read, at: start, actor: person.twin}\n"},
		{"two identities, the live one named", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.twin, as: zz.org.user.twin_live}\n"},
		{"two identities, the removed one named", StateCredential, "  - {id: use, do: zz.repo.read, at: start, actor: person.twin, as: zz.org.user.twin_gone}\n"},
		{"as names someone else's identity", StateOwner, "  - {id: use, do: zz.repo.read, at: start, actor: person.eve, as: zz.org.user.m_acct}\n"},
		{"as with a non-person actor", TypeValue, "  - {id: use, do: zz.repo.read, at: start, actor: zz.org.user.acct, as: zz.org.user.acct}\n"},
		{"as and token agree", "", "  - {id: use, do: zz.repo.read, at: start, actor: person.twin, as: zz.org.user.twin_live, token: zz.auth.token.twin_tok}\n"},
		{"as and token disagree", StateOwner, "  - {id: use, do: zz.repo.read, at: start, actor: person.twin, as: zz.org.user.twin_gone, token: zz.auth.token.twin_tok, expect: {result: auth_rejected}}\n"},
		{"someone else's token", StateOwner, "  - {id: use, do: zz.repo.read, at: start, actor: person.mallory, token: zz.auth.token.good}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Check(reg, "zz.scenario.yaml", []byte(zzHead+tc.ev), Options{})
			ids := errorIDs(r)
			switch {
			case tc.want == "" && len(ids) > 0:
				t.Fatalf("want valid, got:\n%s", render(r))
			case tc.want != "" && !slices.Contains(ids, tc.want):
				t.Fatalf("want %s, got:\n%s", tc.want, render(r))
			}
		})
	}
}
