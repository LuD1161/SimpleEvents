package github

// Request and token fields. Every entry a person or a token makes carries request metadata, and an entry made
// through the REST API also names the credential. Which fields appear for which kind of credential follows a
// captured GitHub Enterprise Cloud organization (corpus/github_real_shapes.json); the share of each kind is
// configuration (github.baseline.credentials).

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// How an entry reached GitHub.
const (
	credWeb         = "web_ui"           // the browser: no token fields
	credClassic     = "classic_pat"      // REST API, classic personal access token
	credFineGrained = "fine_grained_pat" // REST API, fine-grained personal access token
	credApp         = "app"              // REST API, GitHub App installation (server-to-server) token
	credSystem      = "system"           // GitHub itself (workflow runs, follow-up entries): no request at all
)

// programmatic_access_type values, as GitHub writes them.
var accessType = map[string]string{
	credClassic:     "Personal access token (classic)",
	credFineGrained: "Fine-grained personal access token",
	credApp:         "GitHub App server-to-server token",
}

// apiUserAgents are the clients a token's calls come from (the GitHub CLI, the official SDKs, curl).
var apiUserAgents = []string{"GitHub CLI 2.62.0", "octokit-rest.js/21.0.2 octokit-core.js/6.1.2 Node.js/22", "go-github/v66.0.0", "curl/8.7.1"}

// operationType is GitHub's operation_type for an action: create, modify or remove.
var operationType = map[string]string{
	"repo.create": "create", "repo.destroy": "remove", "repo.add_member": "create", "repo.add_topic": "create",
	"repo.remove_topic": "remove", "repo.change_merge_setting": "modify",
	"pull_request.create": "create", "pull_request.merge": "modify", "pull_request.close": "modify",
	"pull_request_review.submit": "modify", "team.add_member": "create", "team.remove_member": "remove",
	"org.invite_member": "create", "oauth_application.create": "create",
	"personal_access_token.request_created": "create", "personal_access_token.access_granted": "create",
	"protected_branch.destroy": "remove", "protected_branch.dismiss_stale_reviews": "remove",
	"required_status_check.create": "create", "workflows.completed_workflow_run": "modify",
	"repository_vulnerability_alerts.disable": "modify",
}

func opType(action string) string {
	if t, ok := operationType[action]; ok {
		return t
	}
	return "modify" // every protected_branch.update_<setting>
}

// pickCred draws how a person's API-capable action reaches GitHub (github.baseline.credentials).
func pickCred(c *sdk.Ctx) string {
	x := c.World.GitHubBaseline.Credentials
	return []string{credWeb, credClassic, credFineGrained}[sdk.Choose(c, x.WebUI, x.ClassicPAT, x.FineGrainedPAT)]
}

// requestID is GitHub's request id: five upper-case hex groups separated by colons.
func requestID(c *sdk.Ctx) string {
	return strings.ToUpper(c.Hex(4) + ":" + c.Hex(6) + ":" + c.Hex(7) + ":" + c.Hex(7) + ":" + c.Hex(8))
}

// addRequest writes the request and credential fields of an entry a person or an app made with cred. A
// credential is stable for its owner: the same login and kind always give the same token id and hash.
func addRequest(c *sdk.Ctx, rec map[string]any, a actor, cred, action string) {
	rec["operation_type"] = opType(action)
	if cred == credSystem {
		return
	}
	rec["request_id"] = requestID(c)
	rec["request_access_security_header"] = nil
	if cred == credWeb {
		if _, ok := requestMethod[action]; ok {
			rec["request_category"] = "other"
		}
		return
	}
	sum := sha256.Sum256([]byte("token:" + cred + ":" + a.login))
	rec["hashed_token"] = base64.StdEncoding.EncodeToString(sum[:])
	rec["token_id"] = stableID("token:" + cred + ":" + a.login)
	rec["programmatic_access_type"] = accessType[cred]
	switch cred {
	case credClassic:
		rec["token_scopes"] = "admin:org,delete_repo,repo,workflow"
	case credFineGrained:
		rec["user_programmatic_access_name"] = tokenNames[stableID("token-name:"+a.login)%int64(len(tokenNames))]
	}
	if a.kind == "user" {
		rec["user_agent"] = sdk.Pick(c, apiUserAgents)
	}
	// Creating and deleting a repository also record how the request came in.
	if m, ok := requestMethod[action]; ok {
		rec["request_category"], rec["request_method"] = "api", m
	}
}

// tokenNames are the names people give their fine-grained tokens (user_programmatic_access_name).
var tokenNames = []string{"automation", "cli", "scripts", "release-tooling"}

// requestMethod is the HTTP method of the actions whose API entries carry request_category and request_method.
var requestMethod = map[string]string{"repo.create": "post", "repo.destroy": "delete"}
