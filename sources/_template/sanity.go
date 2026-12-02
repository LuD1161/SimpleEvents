package acme

// Value rules for acme.audit records. The conformance test proves a record has the vendor's shape (names and
// JSON types); these rules prove its values make sense: ids in the documented format, actions the source
// documents, fields that agree with each other and with the configured world. Each rule cites the page its
// pattern comes from. source_test.go proves each rule can fail.

import (
	"fmt"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// TODO(vendor): link the vendor pages the rules rest on.
const citeAuditLog = "https://example.com/docs/audit-log"

func init() { sanity.Register(Kind, Rules) }

// knownActions is built from the catalog, so the two lists cannot drift apart.
var knownActions = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range eventRows {
		m[r.ID] = true
	}
	return m
}()

// Rules are the acme.audit value rules.
// TODO(vendor): add rules for id formats, enums, cross-field consistency (an actor's e-mail is a configured
// person, a resource name exists in the world) and anything else the vendor documents.
func Rules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "acme.action_known", Source: Kind, Citation: citeAuditLog,
			Description: "action is one of the documented events the source emits (catalog.go).",
			Event: func(_ *sanity.Env, r *sanity.Rec) []string {
				if a := sanity.Str(r.M, "action"); !knownActions[a] {
					return []string{fmt.Sprintf("action %q is not an event this source documents", a)}
				}
				return nil
			},
		},
		{
			ID: "acme.id", Source: Kind, Citation: citeAuditLog,
			Description: "id is a lowercase hyphenated UUID, unique in the run (re-deliveries excepted).",
			Event: func(_ *sanity.Env, r *sanity.Rec) []string {
				if err := sanity.ValidUUID(sanity.Str(r.M, "id")); err != nil {
					return []string{err.Error()}
				}
				return nil
			},
			Run: func(_ *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				return sanity.UniqueBy("acme.id", rs, func(r *sanity.Rec) string { return sanity.Str(r.M, "id") })
			},
		},
	}
}
