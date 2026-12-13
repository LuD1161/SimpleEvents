// Package conformance holds the strict, vendor-typed check for github records, registered with sdk/conformance
// under the source's event kind. Only tests and the evaluation harness import it, so the vendor types it uses
// stay out of the generator binary.
package conformance

import (
	"encoding/json"

	gogithub "github.com/google/go-github/v89/github"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

// githubExtras are top-level fields GitHub documents on audit-log entries that go-github's AuditEntry does not
// model (AuditEntry keeps them only in AdditionalFields), with the JSON type each must have. repo, actor_ip,
// user_agent, actor_is_bot and repo_id are common fields; the rest are the action fields the generator emits, each
// listed for its action in the events reference. Sources: the audit-log event field lists at
// https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization
// and
// https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise,
// the REST endpoint https://docs.github.com/en/rest/orgs/orgs#get-the-audit-log-for-an-organization (its examples
// carry visibility and team at the top level), and for actor_ip ("The IP address of the entity performing the
// action") Elastic's GitHub integration,
// https://github.com/elastic/integrations/blob/main/packages/github/data_stream/audit/fields/fields.yml.
var githubExtras = map[string]string{
	"repo": "string", "actor_ip": "string", "user_agent": "string", "actor_is_bot": "bool", "repo_id": "number",
	// protected_branch.*, workflows.completed_workflow_run
	"name": "string",
	// repo.create, repo.destroy
	"visibility": "string",
	// team.add_member, team.remove_member, repo.add_member, repo.add_topic/remove_topic
	"team": "string", "permission": "string", "topic": "string",
	// oauth_application.create
	"oauth_application": "string", "oauth_application_id": "number",
	// pull_request.*, pull_request_review.submit
	"pull_request_id": "number", "pull_request_title": "string", "pull_request_url": "string",
	// workflows.completed_workflow_run
	"workflow_id": "number", "workflow_run_id": "number", "run_number": "number", "run_attempt": "number",
	"head_branch": "string", "head_sha": "string", "event": "string", "conclusion": "string",
	"started_at": "string", "completed_at": "string",
	// protected_branch.update_<setting> and the rule snapshot of protected_branch.destroy; levels are 0, 1 or 2,
	// as numbers in a real capture (corpus/github_real_shapes.json)
	"required_approving_review_count": "number", "required_status_checks_enforcement_level": "number",
	"admin_enforced": "bool", "allow_deletions_enforcement_level": "number", "allow_force_pushes_enforcement_level": "number",
	"authorized_actor_names": "array", "create_protected": "bool", "dismiss_stale_reviews_on_push": "bool",
	"enforcement_level": "string", "ignore_approvals_from_contributors": "bool",
	"linear_history_requirement_enforcement_level": "number", "lock_allows_fetch_and_merge": "bool",
	"lock_branch_enforcement_level": "number", "merge_queue_enforcement_level": "number",
	"pull_request_reviews_enforcement_level": "number", "require_code_owner_review": "bool",
	"require_last_push_approval": "bool", "required_deployments_enforcement_level": "number",
	"required_review_thread_resolution_enforcement_level": "number", "signature_requirement_enforcement_level": "number",
	"strict_required_status_checks_policy": "bool", "context": "string",
	// Request metadata and credential fields of entries a person or a token makes (captured shapes).
	"operation_type": "string", "request_id": "string", "request_access_security_header": "null", "public_repo": "bool",
	"request_category": "string", "request_method": "string", "hashed_token": "string", "token_id": "number",
	"token_scopes": "string", "programmatic_access_type": "string", "user_programmatic_access_name": "string",
	// Action fields seen in the capture.
	"review_id": "number", "team_type": "string", "invitation_id": "number", "reason": "string", "trigger_id": "number",
	"permissions": "object", "permissions_added": "object", "permissions_unchanged": "object", "permissions_upgraded": "object",
	"repository_selection": "string", "user_programmatic_access_id": "number", "user_programmatic_access_request_id": "number",
}

func init() {
	conformance.Register(conformance.Check{Kind: "github.audit", Reference: "go-github AuditEntry, DisallowUnknownFields, plus the documented top-level fields go-github does not model (githubExtras)", Fn: GitHub})
}

// GitHub decodes one audit-log record into go-github's AuditEntry with unknown fields rejected. The extras
// above are removed first (type-checked as strings) and only at the top level; nothing else is allowed, so a
// misspelled or invented field anywhere in the record fails.
func GitHub(line []byte) []conformance.Violation {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return []conformance.Violation{{Check: "json", Detail: err.Error()}}
	}
	var out []conformance.Violation
	for k, want := range githubExtras {
		if v, ok := m[k]; ok {
			got := "other"
			switch v.(type) {
			case string:
				got = "string"
			case bool:
				got = "bool"
			case float64:
				got = "number"
			case nil:
				got = "null"
			case []any:
				got = "array"
			case map[string]any:
				got = "object"
			}
			if got != want {
				out = append(out, conformance.Violation{Check: "extra_type", Detail: k + " is not a " + want})
			}
			delete(m, k)
		}
	}
	b, _ := json.Marshal(m)
	var e gogithub.AuditEntry
	if err := conformance.StrictDecode(b, &e); err != nil {
		return append(out, conformance.Violation{Check: "strict_decode", Detail: err.Error()})
	}
	// AuditEntry has its own UnmarshalJSON that moves every field it does not model into AdditionalFields
	// instead of failing, so DisallowUnknownFields alone proves nothing for this type. Anything left in
	// AdditionalFields is an unknown field. The one exception is an empty "data" object: it is modelled, but
	// the type's defined-field bookkeeping omits empty maps and so reports it as additional.
	for k, v := range e.AdditionalFields {
		if mm, ok := v.(map[string]any); k == "data" && ok && len(mm) == 0 {
			continue
		}
		out = append(out, conformance.Violation{Check: "unknown_field", Detail: k + " is not a field of AuditEntry"})
	}
	// GitHub's own follow-up entries (repository_vulnerability_alerts.disable) carry no actor fields at all; an
	// entry with an actor must have both actor and actor_id.
	if e.CreatedAt == nil || e.Timestamp == nil || e.DocumentID == nil || e.Action == nil || (e.Actor == nil) != (e.ActorID == nil) ||
		e.Org == nil || e.OrgID == nil {
		out = append(out, conformance.Violation{Check: "typed_fields", Detail: "a typed AuditEntry field did not decode"})
	}
	return out
}
