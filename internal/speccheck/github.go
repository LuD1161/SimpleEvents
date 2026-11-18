package speccheck

import (
	"encoding/json"

	gogithub "github.com/google/go-github/v89/github"
)

// githubExtras are top-level fields GitHub documents on audit-log entries that go-github's AuditEntry does not
// model (AuditEntry keeps them only in AdditionalFields). All four are strings.
// Source: the audit-log event field list at
// https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise
// and the REST endpoint https://docs.github.com/en/rest/orgs/orgs#get-the-audit-log-for-an-organization.
var githubExtras = []string{"repo", "ip", "hashed_ip", "user_agent"}

// GitHub decodes one audit-log record into go-github's AuditEntry with unknown fields rejected. The extras
// above are removed first (type-checked as strings) and only at the top level; nothing else is allowed, so a
// misspelled or invented field anywhere in the record fails.
func GitHub(line []byte) []Violation {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return []Violation{{"json", err.Error()}}
	}
	var out []Violation
	for _, k := range githubExtras {
		if v, ok := m[k]; ok {
			if _, isStr := v.(string); !isStr {
				out = append(out, Violation{"extra_type", k + " is not a string"})
			}
			delete(m, k)
		}
	}
	b, _ := json.Marshal(m)
	var e gogithub.AuditEntry
	if err := strictDecode(b, &e); err != nil {
		return append(out, Violation{"strict_decode", err.Error()})
	}
	// AuditEntry has its own UnmarshalJSON that moves every field it does not model into AdditionalFields
	// instead of failing, so DisallowUnknownFields alone proves nothing for this type. Anything left in
	// AdditionalFields is an unknown field. The one exception is an empty "data" object: it is modelled, but
	// the type's defined-field bookkeeping omits empty maps and so reports it as additional.
	for k, v := range e.AdditionalFields {
		if mm, ok := v.(map[string]any); k == "data" && ok && len(mm) == 0 {
			continue
		}
		out = append(out, Violation{"unknown_field", k + " is not a field of AuditEntry"})
	}
	if e.CreatedAt == nil || e.Timestamp == nil || e.DocumentID == nil || e.Action == nil || e.Actor == nil ||
		e.ActorID == nil || e.Org == nil || e.OrgID == nil {
		out = append(out, Violation{"typed_fields", "a typed AuditEntry field did not decode"})
	}
	return out
}
