package github

// Entries that only enterprise audit-log streaming delivers (github.stream, off by default): api.request, one per
// security-relevant REST call when API request events are enabled, and the token-authenticated git.clone and
// git.push. The REST audit-log API returns none of them. Field names, types and which fields each token kind
// carries follow a private capture of a streamed audit log; every value here is synthetic.
//
// What the capture shows and this file reproduces:
//   - api.request always carries repo (null for an org-scoped route such as /organizations/:organization_id/repos)
//     and carries actor_ip, actor_location, repo_id and public_repo only for repository-scoped routes.
//   - A classic token carries token_scopes (a comma-separated string); a fine-grained token carries
//     user_programmatic_access_name (the token's name) instead.
//   - application_name, integration and request_access_security_header are null on api.request.
//   - git.clone and git.push carry no created_at and no actor_is_bot, a padded 24-character _document_id,
//     repository/repository_id/repository_public next to repo, an empty user and request_access_security_header,
//     and the stream-only actor_id, repository_id, request_id, token_scopes and request_access_security_header.
//   - A call that edits one pull request names it (pull_request_id, pull_request_url): the merge route here, and
//     PATCH .../pulls/:pull_number in the capture. A review does not.
//   - Dead credentials (a removed member's token, a revoked fine-grained token) show only as api.request refused
//     with 403 (creating a repository in the organization) or 404 (reading or deleting a repository). No /user call appears, and a made-up token (401) appears nowhere.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	tokenClassic     = "Personal access token (classic)"
	tokenFineGrained = "Fine-grained personal access token"
	classicScopes    = "admin:org,admin:repo_hook,delete_repo,read:audit_log,repo,workflow"
	scriptUA         = "python-requests/2.32.3"
	gitUA            = "git/2.47.1"
	// Mechanics, not rates: GitHub's hourly REST limit for a personal access token (rate_limit_remaining counts
	// down from it), and the range of pull request numbers a route names.
	patRateLimit = 5000
	firstPull    = 1
	pullSpan     = 500
)

// apiRoute is a REST route as api.request names it: the template in route and the concrete path in url_path.
type apiRoute struct {
	method, route, suffix string // suffix follows /repositories/<id> or /organizations/<id> in url_path
	status                int
	repo                  bool // repository-scoped (carries repo, repo_id, public_repo, actor_ip)
	pull                  bool // suffix takes a pull request number
}

var apiRoutes = []apiRoute{
	{method: "GET", route: "/repositories/:repository_id", status: 200, repo: true},
	{method: "GET", route: "/repositories/:repository_id/pulls", suffix: "/pulls", status: 200, repo: true},
	{method: "POST", route: "/repositories/:repository_id/pulls", suffix: "/pulls", status: 201, repo: true},
	{method: "PUT", route: "/repositories/:repository_id/pulls/:pull_number/merge", suffix: "/merge", status: 200, repo: true, pull: true},
	{method: "POST", route: "/repositories/:repository_id/pulls/:pull_number/reviews", suffix: "/reviews", status: 200, repo: true, pull: true},
	{method: "GET", route: "/repositories/:repository_id/branches", suffix: "/branches", status: 200, repo: true},
	{method: "PUT", route: "/repositories/:repository_id/topics", suffix: "/topics", status: 200, repo: true},
	{method: "POST", route: "/repositories/:repository_id/git/refs", suffix: "/git/refs", status: 201, repo: true},
	{method: "GET", route: "/organizations/:organization_id/members", suffix: "/members", status: 200},
	{method: "GET", route: "/organizations/:organization_id/repos", suffix: "/repos", status: 200},
}

// deadRoutes are the calls a dead credential was captured making, with the code GitHub refused each with. The
// code follows the route, not the token kind: creating a repository in the organization is refused 403; reading
// or deleting a repository is refused 404 (the repository is hidden), and that entry names the repository and
// carries the caller's address.
var deadRoutes = []apiRoute{
	{method: "POST", route: "/organizations/:organization_id/repos", suffix: "/repos", status: 403},
	{method: "GET", route: "/repositories/:repository_id", status: 404, repo: true},
	{method: "DELETE", route: "/repositories/:repository_id", status: 404, repo: true},
}

// token is a personal access token as the stream describes it. Values are derived from the login, so one person's
// token is the same across a run.
type token struct {
	kind, name, scopes, hashed string
	id                         int64
}

func tokenFor(login string, fine bool) token {
	sum := sha256.Sum256([]byte("token:" + login + strconv.FormatBool(fine)))
	t := token{kind: tokenClassic, scopes: classicScopes, hashed: base64.StdEncoding.EncodeToString(sum[:]),
		id: stableID("token-id:" + login + strconv.FormatBool(fine))}
	if fine {
		t.kind, t.scopes, t.name = tokenFineGrained, "", "automation token "+hex.EncodeToString(sum[:2])
	}
	return t
}

// fields are the token fields of an api.request; token_scopes only for a classic token, the name only for a
// fine-grained one.
func (t token) fields() tokenFields {
	f := tokenFields{ProgrammaticAccessType: ptr(t.kind), HashedToken: ptr(t.hashed), TokenID: ptr(t.id)}
	if t.scopes != "" {
		f.TokenScopes = ptr(t.scopes)
	}
	if t.name != "" {
		f.UserProgrammaticAccessName = ptr(t.name)
	}
	return f
}

// streamBaseline turns a share of routine entries into stream-only ones. With github.stream left out it returns
// at once and draws nothing, so the default output is unchanged.
func streamBaseline(c *sdk.Ctx, ts float64) (sdk.Ev, bool) {
	s := c.World.GitHub.Stream
	if s == nil {
		return sdk.Ev{}, false
	}
	r := c.Float()
	switch {
	case r < s.APIRequests:
		if len(c.World.Offboarded) > 0 && c.Float() < s.DeadCredentials {
			p := sdk.Pick(c, c.World.Offboarded)
			return DeadCredentialRequest(c, ts, p, c.Float() < s.FineGrained), true
		}
		return apiRequest(c, ts, personAt(c, ts), sdk.Pick(c, apiRoutes), c.Float() < s.FineGrained), true
	case r < s.APIRequests+s.GitClone:
		return gitEvent(c, ts, personAt(c, ts), "git.clone", c.Float() < s.FineGrained), true
	case r < s.APIRequests+s.GitClone+s.GitPush:
		return gitEvent(c, ts, personAt(c, ts), "git.push", c.Float() < s.FineGrained), true
	}
	return sdk.Ev{}, false
}

// apiRequest is one api.request entry: a person's REST call with a token.
func apiRequest(c *sdk.Ctx, ts float64, a actor, rt apiRoute, fine bool) sdk.Ev {
	return apiRequestIn(c, ts, a, rt, fine, "")
}

// apiRequestIn is apiRequest in repository repo; "" picks one when the route is repository-scoped.
func apiRequestIn(c *sdk.Ctx, ts float64, a actor, rt apiRoute, fine bool, repo string) sdk.Ev {
	a.ua = scriptUA
	if !rt.repo {
		repo = ""
	} else if repo == "" {
		repo = sdk.Pick(c, repos(c.World))
	}
	o := opts{repo: repo, userLogin: a.login}
	r := rest(c, ts, a, "api.request", o)
	e := apiEntry{head: r.head, tokenFields: tokenFor(a.login, fine).fields(), CreatedAt: r.CreatedAt,
		ActorIsBot: *r.ActorIsBot, OperationType: "access", RequestMethod: rt.method, Route: rt.route, StatusCode: rt.status}
	e.RequestID = ptr(requestID(c))
	e.RateLimitRemaining = patRateLimit - 1 - c.Intn(patRateLimit)
	if rt.repo {
		e.Repo, e.RepoID, e.PublicRepo = r.Repo, r.RepoID, r.PublicRepo
		e.URLPath = "/repositories/" + strconv.FormatInt(*r.RepoID, 10) + rt.suffix
		if rt.pull {
			n := firstPull + c.Intn(pullSpan)
			e.URLPath = "/repositories/" + strconv.FormatInt(*r.RepoID, 10) + "/pulls/" + strconv.Itoa(n) + rt.suffix
			if rt.method == "PUT" { // the merge route names the pull request; the reviews route does not
				pr := prData(repo, n)
				e.PullRequestID, e.PullRequestURL = ptr(pr["pull_request_id"].(int64)), ptr(pr["pull_request_url"].(string))
			}
		}
	} else {
		// Org-scoped calls carry repo as null and no address, location, repo_id or public_repo.
		e.ActorIP, e.ActorLocation = nil, nil
		e.URLPath = "/organizations/" + strconv.Itoa(orgID) + rt.suffix
	}
	return wrap(c, ts, a, o, r.DocumentID, e.record())
}

// DeadCredentialRequest is a dead credential at work: an offboarded person's token (classic, or fine-grained when
// fine) calling one of the captured routes, refused with that route's code (deadRoutes).
// Such calls appear only as api.request; they produce no other audit-log entry.
func DeadCredentialRequest(c *sdk.Ctx, ts float64, p sdk.Person, fine bool) sdk.Ev {
	return apiRequest(c, ts, userActor(p), sdk.Pick(c, deadRoutes), fine)
}

// gitEvent is a token-authenticated git.clone or git.push over HTTPS, in its stream form. Its label keeps the
// event id the entry was drawn with (rest's document id), as before the record's own padded _document_id.
func gitEvent(c *sdk.Ctx, ts float64, a actor, action string, fine bool) sdk.Ev {
	return gitEventIn(c, ts, a, action, fine, "")
}

// gitEventIn is gitEvent in repository repo; "" picks one.
func gitEventIn(c *sdk.Ctx, ts float64, a actor, action string, fine bool, repo string) sdk.Ev {
	a.ua = gitUA
	if repo == "" {
		repo = sdk.Pick(c, repos(c.World))
	}
	o := opts{repo: repo}
	r := rest(c, ts, a, action, o)
	t := tokenFor(a.login, fine) // a fine-grained token has no scopes; git entries still carry token_scopes, ""
	e := gitEntry{head: r.head, ProgrammaticAccessType: t.kind, HashedToken: t.hashed, TokenID: t.id, TokenScopes: t.scopes,
		Repo: repo, Repository: repo, RepositoryID: *r.RepoID, TransportProtocol: 1, TransportProtocolName: "http"}
	b, _ := hex.DecodeString(c.Hex(32))
	e.DocumentID = base64.StdEncoding.EncodeToString(b)
	e.RequestID = ptr(requestID(c))
	e.User, e.UserID = ptr(""), ptr(a.userID())
	return wrap(c, ts, a, o, r.DocumentID, e.record())
}

// streamRows document the stream-only actions in the github.audit section of docs/events.md. They are appended
// during package variable initialization, before catalog.go's init registers the rows.
var streamRows = []sdk.EventRow{
	{ID: "api.request", Doc: sdk.EventDoc{
		When:       "Stream only, with github.stream set: a person's REST API call with a personal access token. An offboarded person's dead token shows here only: refused 403 creating a repository in the organization, 404 reading or deleting a repository.",
		UI:         "None: an API client, not the web UI.",
		Transitive: "None; the call's own effect, if any, logs as its own action.",
	}},
	{ID: "git.clone", Doc: sdk.EventDoc{
		When:       "Stream only, with github.stream set: a person clones a repository over HTTPS with a token.",
		UI:         "None: `git clone`.",
		Transitive: "None.",
	}},
	{ID: "git.push", Doc: sdk.EventDoc{
		When:       "Stream only, with github.stream set: a person pushes to a repository over HTTPS with a token.",
		UI:         "None: `git push`.",
		Transitive: "Workflow runs the push triggers log as `workflows.completed_workflow_run`.",
	}},
}

var _ = func() bool { githubEventRows = append(githubEventRows, streamRows...); return true }()

// ghStreamDocIDRe is the _document_id of a streamed git entry: 16 bytes in padded standard base64.
var ghStreamDocIDRe = regexp.MustCompile(`^[A-Za-z0-9+/]{22}==$`)

// streamGit reports whether r is a streamed git.clone or git.push, whose common fields differ from REST entries.
func streamGit(r *sanity.Rec) bool {
	a := sanity.Str(r.M, "action")
	return a == "git.clone" || a == "git.push"
}

var _ = func() bool {
	for _, r := range streamRows {
		githubActions[r.ID] = true
	}
	return true
}()
