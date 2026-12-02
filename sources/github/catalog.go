package github

// The github.audit section of docs/events.md. It registers through sdk.RegisterEventCatalog;
// nothing else in the documentation generator names the source.

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:       "github.audit",
		Title:      "GitHub organization audit log",
		VendorRefs: "[Organization audit log events](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)",
		Notes:      "Action descriptions follow GitHub's organization audit-log events reference. An acceptance of an invite is a separate action (`org.add_member`), not part of the invite itself.",
		EventName:  githubEventID,
		Rows:       githubEventRows,
	})
}

// githubEventID extracts the github.audit event discriminator from a record.
func githubEventID(rec map[string]any) (string, bool) {
	id, _ := rec["action"].(string)
	return id, id != ""
}

// githubEventRows documents every github.audit event. The id is action.
var githubEventRows = []sdk.EventRow{
	{ID: "repo.create", Doc: sdk.EventDoc{
		When:       "Someone creates a private repository (baseline, a couple of times a month).",
		UI:         "GitHub org page → New repository.",
		Transitive: "The repo starts receiving the member and permission events that follow.",
	}},
	{ID: "pull_request.create", Doc: sdk.EventDoc{
		When:       "A person opens a pull request (baseline, the bulk of a small organization's audit log with reviews and workflow runs).",
		UI:         "Repository → Pull requests → New pull request.",
		Transitive: "Reviews, a merge or a close follow; the workflow runs it triggers log as `workflows.completed_workflow_run`.",
	}},
	{ID: "pull_request.merge", Doc: sdk.EventDoc{
		When:       "A person merges an open pull request (baseline).",
		UI:         "Pull request → Merge pull request.",
		Transitive: "A push to the base branch, which triggers deploy workflows; pushes are not audit events in our model.",
	}},
	{ID: "pull_request.close", Doc: sdk.EventDoc{
		When:       "A person closes an open pull request without merging it (baseline).",
		UI:         "Pull request → Close pull request.",
		Transitive: "None.",
	}},
	{ID: "pull_request_review.submit", Doc: sdk.EventDoc{
		When:       "A person submits a review on an open pull request (baseline).",
		UI:         "Pull request → Files changed → Review changes → Submit review.",
		Transitive: "An approving review can satisfy branch protection and allow the merge.",
	}},
	{ID: "workflows.completed_workflow_run", Doc: sdk.EventDoc{
		When:       "A GitHub Actions workflow run finishes (baseline; actor `github-actions[bot]`). the entry carries the run at the top level: workflow and run ids, name, branch, commit, triggering event, conclusion, run number and attempt, start and end.",
		UI:         "None: triggered by a push or pull request; Repository → Actions shows the run.",
		Transitive: "A deploy workflow on the default branch is what applies Terraform, which shows in the cloud audit logs as a CI session.",
	}},
	{ID: "repo.add_topic", Doc: sdk.EventDoc{
		When:       "A person adds a topic to a repository (baseline).",
		UI:         "Repository → About (gear) → Topics.",
		Transitive: "None.",
	}},
	{ID: "repo.remove_topic", Doc: sdk.EventDoc{
		When:       "A person removes a topic from a repository (baseline).",
		UI:         "Repository → About (gear) → Topics.",
		Transitive: "None.",
	}},
	{ID: "protected_branch.update", Doc: sdk.EventDoc{
		When:       "The remediation tool under test, as a GitHub app, re-applies the required branch protection settings on `main` (baseline, rare; actor_is_platform).",
		UI:         "Repository → Settings → Branches → protection rule → Edit, or the REST API as an app.",
		Transitive: "None; contrast `protected_branch.destroy` in `github_protected_branch_destroyed`.",
	}},
	{ID: "team.remove_member", Doc: sdk.EventDoc{
		When:       "An owner removes a member from a team (baseline, a few times a month).",
		UI:         "Org → Teams → team → Members → Remove.",
		Transitive: "The member loses the team's repository access immediately.",
	}},
	{ID: "personal_access_token.access_granted", Doc: sdk.EventDoc{
		When:       "An owner approves a pending fine-grained personal access token request (baseline, after `personal_access_token.request_created`).",
		UI:         "Org → Settings → Personal access tokens → Pending requests → Approve.",
		Transitive: "The token can reach the organization's resources from now on.",
	}},
	{ID: "repo.add_member", Doc: sdk.EventDoc{
		When:       "An owner adds a collaborator to a repository (baseline, a few times a month).",
		UI:         "Repository → Settings → Collaborators and teams → Add people.",
		Transitive: "None modelled.",
	}},
	{ID: "team.add_member", Doc: sdk.EventDoc{
		When:       "An owner adds a member to a team (baseline, a few times a month, and after an invitation is accepted).",
		UI:         "Org → Teams → team → Members → Add a member.",
		Transitive: "Immediate for existing org members, so no acceptance step.",
	}},
	{ID: "org.invite_member", Doc: sdk.EventDoc{
		When:       "An owner invites a new hire to the organization (baseline, a few times a month).",
		UI:         "Org → People → Invite member.",
		Transitive: "Acceptance logs as `org.add_member` (\"a user joined the organization\"); not modelled. A `team.add_member` for the new login follows a day or two later.",
	}},
	{ID: "personal_access_token.request_created", Doc: sdk.EventDoc{
		When:       "A person (or, in our CI scenario, the bot identity) requests a fine-grained PAT that accesses org resources while the org requires approval.",
		UI:         "Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token (selecting org resources puts the token in the org's approval flow).",
		Transitive: "An owner grants it (`personal_access_token.access_granted`, modelled) or denies it (`personal_access_token.request_denied`, not modelled). The request itself grants nothing yet.",
	}},
	{ID: "oauth_application.create", Doc: sdk.EventDoc{
		When:       "The `github_oauth_app_created` scenario sets up an OAuth app for consent phishing. Also in the baseline: an owner registers an internal tool's sign-in app (`github.lookalikes.internal_oauth_app`). the entry carries `oauth_application` (the name) and `oauth_application_id`; a registration names no scopes, which an app asks for when a user authorizes it.",
		UI:         "Settings → Developer settings → OAuth Apps → Register a new application.",
		Transitive: "The app can now ask users to authorize it; the authorization grant is not modelled.",
	}},
	{ID: "protected_branch.destroy", Doc: sdk.EventDoc{
		When:       "The `github_protected_branch_destroyed` scenario removes branch protection on `main` (`name` is the branch). Also in the baseline: an owner removes protection from a retired `release/<version>` branch (`github.lookalikes.release_branch_unprotect`).",
		UI:         "Repository → Settings → Branches → protection rule → Delete.",
		Transitive: "Force pushes and branch deletions on that branch become possible; pushes themselves are not audit events in our model.",
	}},
	{ID: "repo.destroy", Doc: sdk.EventDoc{
		When:       "The `github_offboarded_repo_destroyed` scenario deletes a repository. Also in the baseline: an owner deletes an archived repository (`github.lookalikes.archived_repo_delete`).",
		UI:         "Repository → Settings → Danger Zone → Delete this repository.",
		Transitive: "The repo and its content are gone; restores are out of band and would carry the same actor.",
	}},
}
