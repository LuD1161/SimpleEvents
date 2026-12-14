package github

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	citeGHEvents = "https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization"
	citeGHAPI    = "https://docs.github.com/en/enterprise-cloud@latest/rest/orgs/orgs#get-the-audit-log-for-an-organization"
	// citeGHIP: "GitHub also does not display IP addresses when a bot or automated system performs the action."
	citeGHIP = "https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/displaying-ip-addresses-in-the-audit-log-for-your-enterprise"
	// citeGHActorIP: Elastic's GitHub integration declares github.actor_ip ("The IP address of the entity
	// performing the action") and its audit ingest pipeline reads actor_ip; it has no ip or hashed_ip field.
	citeGHActorIP = "https://github.com/elastic/integrations/blob/main/packages/github/data_stream/audit/fields/fields.yml"
)

// githubActions are the audit-log actions the generator emits (docs/events.md), each a documented organization
// audit-log event.
var githubActions = map[string]bool{
	"oauth_application.create": true, "org.invite_member": true,
	"personal_access_token.access_granted": true, "personal_access_token.request_created": true,
	"protected_branch.destroy": true, "protected_branch.dismiss_stale_reviews": true, "required_status_check.create": true,
	"protected_branch.update_required_approving_review_count": true, "protected_branch.update_admin_enforced": true,
	"protected_branch.update_pull_request_reviews_enforcement_level": true, "protected_branch.update_require_code_owner_review": true,
	"protected_branch.update_allow_force_pushes_enforcement_level":         true,
	"protected_branch.update_signature_requirement_enforcement_level":      true,
	"protected_branch.update_strict_required_status_checks_policy":         true,
	"protected_branch.update_required_status_checks_enforcement_level":     true,
	"protected_branch.update_linear_history_requirement_enforcement_level": true,
	"repo.change_merge_setting":                                            true, "repository_vulnerability_alerts.disable": true,
	"pull_request.close": true, "pull_request.create": true, "pull_request.merge": true, "pull_request_review.submit": true,
	"repo.add_member": true, "repo.add_topic": true, "repo.create": true, "repo.destroy": true, "repo.remove_topic": true,
	"team.add_member": true, "team.remove_member": true, "workflows.completed_workflow_run": true,
}

// githubRepoActions are action categories that always concern one repository.
var githubRepoActions = []string{"repo.", "pull_request.", "pull_request_review.", "protected_branch.", "workflows.",
	"required_status_check.", "repository_vulnerability_alerts."}

var (
	ghLoginRe = regexp.MustCompile(`^[A-Za-z0-9](-?[A-Za-z0-9]){0,38}(\[bot\])?$`)
	ghRepoRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	ghDocIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

// GitHubRules are the GitHub audit-log value rules.
func init() { sanity.Register(Kind, GitHubRules) }

func GitHubRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "github.action_known", Source: Kind, Citation: citeGHEvents,
			Description: "action is one of the documented organization audit-log events the source emits.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if a := sanity.Str(r.M, "action"); !githubActions[a] {
					return []string{fmt.Sprintf("action %q is not an event this source documents", a)}
				}
				return nil
			},
		},
		{
			ID: "github.org_repo", Source: Kind, Citation: citeGHAPI,
			Description: "org is the configured organization; repo, when present, is \"<org>/<name>\" in that organization, and repository actions (repo., pull_request., protected_branch., workflows.) always name one; actor is a valid GitHub login.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				org := sanity.Str(r.M, "org")
				if org != x.World.GithubOrg {
					out = append(out, fmt.Sprintf("org %q is not the configured organization %q", org, x.World.GithubOrg))
				}
				repo := sanity.Str(r.M, "repo")
				if repo == "" {
					for _, p := range githubRepoActions {
						if strings.HasPrefix(sanity.Str(r.M, "action"), p) {
							out = append(out, sanity.Str(r.M, "action")+" without repo")
						}
					}
				} else if o, name, ok := strings.Cut(repo, "/"); !ok || o != org || !ghRepoRe.MatchString(name) {
					out = append(out, fmt.Sprintf("repo %q is not %s/<name>", repo, org))
				}
				if a := sanity.Str(r.M, "actor"); sanity.Has(r.M, "actor") && !ghLoginRe.MatchString(a) {
					out = append(out, fmt.Sprintf("actor %q is not a GitHub login", a))
				}
				return out
			},
		},
		{
			ID: "github.actor_ip", Source: Kind, Citation: citeGHActorIP,
			Description: "The actor's address, when shown, is in actor_ip (the field Elastic's GitHub integration maps); there is no top-level ip or hashed_ip (neither GitHub's REST audit-log schema, go-github's AuditEntry nor Elastic's pipeline has them).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				for _, k := range []string{"ip", "hashed_ip"} {
					if sanity.Has(r.M, k) {
						out = append(out, fmt.Sprintf("undocumented field %q (the actor's address is actor_ip)", k))
					}
				}
				return out
			},
		},
		{
			ID: "github.bot_no_ip", Source: Kind, Citation: citeGHIP,
			Description: "An entry whose actor is a bot or app (login ending in [bot]) carries no actor_ip: GitHub does not display IP addresses when a bot or automated system performs the action.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if a := sanity.Str(r.M, "actor"); strings.HasSuffix(a, "[bot]") && sanity.Has(r.M, "actor_ip") {
					return []string{fmt.Sprintf("bot actor %s has actor_ip %v", a, sanity.Get(r.M, "actor_ip"))}
				}
				return nil
			},
		},
		{
			ID: "github.document_id", Source: Kind, Citation: citeGHAPI,
			Description: "_document_id is 22 characters of unpadded base64url (16 bytes; every example in the REST API reference has this form), unique in the run (re-deliveries excepted).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if id := sanity.Str(r.M, "_document_id"); !ghDocIDRe.MatchString(id) && (!streamGit(r) || !ghStreamDocIDRe.MatchString(id)) {
					return []string{fmt.Sprintf("_document_id %q is not a 22-character base64url token", id)}
				}
				return nil
			},
			Run: func(x *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				return sanity.UniqueBy("github.document_id", rs, func(r *sanity.Rec) string { return sanity.Str(r.M, "_document_id") })
			},
		},
		{
			ID: "github.action_fields", Source: Kind, Citation: citeGHEvents,
			Description: "Action fields use the names the events reference lists: protected_branch.* names the branch in name (there is no branch_name), and oauth_application.create carries oauth_application and an integer oauth_application_id and no scopes (an app asks for scopes when a user authorizes it, not at registration).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				a := sanity.Str(r.M, "action")
				switch {
				case strings.HasPrefix(a, "protected_branch."):
					if sanity.Has(r.M, "branch_name") {
						out = append(out, a+" carries branch_name; the documented field is name")
					}
					if sanity.Str(r.M, "name") == "" {
						out = append(out, a+" names no branch in name")
					}
				case a == "oauth_application.create":
					if sanity.Str(r.M, "oauth_application") == "" {
						out = append(out, a+" has no oauth_application")
					}
					if n, ok := sanity.Num(r.M, "oauth_application_id"); !ok {
						out = append(out, a+" has no integer oauth_application_id")
					} else if _, err := n.Int64(); err != nil {
						out = append(out, fmt.Sprintf("%s oauth_application_id %s is not an integer", a, n))
					}
					for _, k := range []string{"oauth_app_scope", "scopes", "oauth_application_name"} {
						if sanity.Has(r.M, k) {
							out = append(out, fmt.Sprintf("%s carries undocumented %s", a, k))
						}
					}
				}
				return out
			},
		},
		{
			ID: "github.common_fields", Source: Kind, Citation: citeGHEvents,
			Description: "The action's own fields are top-level, as the events reference lists them and the REST examples carry them (no data object); actor_is_bot is a boolean, true exactly for a [bot] login; an entry naming repo carries its integer repo_id; business and business_id come together and name the configured enterprise (github.business), or are both absent.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				if sanity.Has(r.M, "data") {
					out = append(out, "action fields are nested under data; they are top-level")
				}
				bot, ok := sanity.Get(r.M, "actor_is_bot").(bool)
				switch {
				case !sanity.Has(r.M, "actor") && !sanity.Has(r.M, "actor_is_bot"):
					// GitHub's own follow-up entries (repository_vulnerability_alerts.disable) carry no actor at all.
				case streamGit(r):
					// Streamed git.clone and git.push carry no actor_is_bot.
				case !ok:
					out = append(out, fmt.Sprintf("actor_is_bot %v is not a boolean", sanity.Get(r.M, "actor_is_bot")))
				case bot != strings.HasSuffix(sanity.Str(r.M, "actor"), "[bot]"):
					out = append(out, fmt.Sprintf("actor_is_bot %v for actor %s", bot, sanity.Str(r.M, "actor")))
				}
				if sanity.Str(r.M, "repo") != "" {
					idKey := "repo_id"
					if streamGit(r) {
						idKey = "repository_id" // streamed git entries name the id repository_id
					}
					if n, ok := sanity.Num(r.M, idKey); !ok {
						out = append(out, "repo without an integer repo_id")
					} else if _, err := n.Int64(); err != nil {
						out = append(out, fmt.Sprintf("repo_id %s is not an integer", n))
					}
				}
				b, hasB := sanity.Str(r.M, "business"), sanity.Has(r.M, "business")
				if hasB != sanity.Has(r.M, "business_id") {
					out = append(out, "business and business_id must come together")
				}
				if x.World != nil {
					switch want := x.World.GitHub; {
					case want == nil || want.Business == nil:
						if hasB {
							out = append(out, fmt.Sprintf("business %q but github.business is not configured", b))
						}
					case b != want.Business.Name:
						out = append(out, fmt.Sprintf("business %q, want the configured %q", b, want.Business.Name))
					}
				}
				return out
			},
		},
		{
			ID: "github.created_at", Source: Kind, Citation: citeGHAPI,
			Description: "created_at is an integer of epoch milliseconds and the event's own time.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ms, err := ghCreatedAt(r)
				if err != nil {
					return []string{err.Error()}
				}
				if !sanity.Near(float64(ms)/1000, r.Ev.TS, 0.001) {
					return []string{fmt.Sprintf("created_at %d is not the event time %.3f", ms, r.Ev.TS)}
				}
				return nil
			},
		},
		{
			ID: "github.timestamp_consistent", Source: Kind, Citation: citeGHAPI,
			Description: "@timestamp (integer milliseconds, or an RFC 3339 string) names the same millisecond as created_at: both stamp one entry.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ms, err := ghCreatedAt(r)
				if err != nil {
					return nil // github.created_at reports it
				}
				switch ts := sanity.Get(r.M, "@timestamp").(type) {
				case string:
					t, err := time.Parse(time.RFC3339Nano, ts)
					if err != nil || !strings.HasSuffix(ts, "Z") {
						return []string{fmt.Sprintf("@timestamp %q is not RFC 3339 UTC", ts)}
					}
					if t.UnixMilli() != ms {
						return []string{fmt.Sprintf("@timestamp %s differs from created_at %s", ts, time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z"))}
					}
				case json.Number:
					if v, err := ts.Int64(); err != nil || v != ms {
						return []string{fmt.Sprintf("@timestamp %s differs from created_at %d", ts, ms)}
					}
				default:
					return []string{"@timestamp is neither a number nor a string"}
				}
				return nil
			},
		},
		{
			ID: "github.timestamp_integer", Source: Kind, Citation: citeGHAPI,
			Description: "@timestamp is an integer, as the REST API response schema for the organization audit log declares.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if _, ok := sanity.Num(r.M, "@timestamp"); !ok {
					return []string{fmt.Sprintf("@timestamp %v is not an integer", sanity.Get(r.M, "@timestamp"))}
				}
				return nil
			},
		},
	}
}

// ghCreatedAt returns created_at as integer milliseconds.
func ghCreatedAt(r *sanity.Rec) (int64, error) {
	field := "created_at"
	if streamGit(r) && !sanity.Has(r.M, field) {
		field = "@timestamp" // streamed git entries carry no created_at
	}
	n, ok := sanity.Num(r.M, field)
	ms, err := n.Int64()
	if !ok || err != nil {
		return 0, fmt.Errorf("created_at %v is not integer milliseconds", sanity.Get(r.M, "created_at"))
	}
	return ms, nil
}
