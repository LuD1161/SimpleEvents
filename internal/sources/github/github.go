// Package github is the GitHub organization audit-log source: actors, baseline traffic and scenarios.
//
// Record shape follows GitHub's audit-log entries (REST API "Get the audit log for an organization" and audit-log
// streaming share these fields, see
// https://docs.github.com/en/rest/orgs/orgs#get-the-audit-log-for-an-organization and
// https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise):
// `_document_id`, `created_at` (epoch milliseconds), `@timestamp` (ISO 8601 string, as verified against real
// captures), `action`, `actor`, `actor_id`, `org`, `org_id`, `repo`/`user` where they apply, `ip`, `hashed_ip`,
// `user_agent` and a per-action `data` object. Audit logs carry no read traffic: every entry is an action someone
// took.
//
// Why a map and not go-github's AuditEntry: AuditEntry has the right JSON names for most fields (the spec
// conformance test in this package checks every emitted name against it), but it cannot produce our wire form.
// Its Timestamp type marshals as an RFC 3339 string for both created_at and @timestamp, while GitHub sends
// created_at as a number of epoch milliseconds. It also has no fields for repo, ip, hashed_ip or user_agent (they
// would travel in AdditionalFields, which is just an untyped map again). So records are plain maps, and
// go-github is used in tests only, as the vendor reference for names and types.
package github

import (
	"crypto/md5" //nolint:gosec // not security relevant: derives a stable synthetic numeric id from a login.
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Kind is the event source id carried in records and labels.
const Kind = "github.audit"

const (
	orgID     = 403217 // synthetic org id
	browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	botUA     = "GitHubActions/runner/2.317.0"
)

var (
	// benign day-to-day actions (documented audit-log actions). Audit logs hold no reads, so the baseline is
	// lower-frequency than the cloud sources; mix weights account for that.
	benign = []string{"team.add_member", "repo.add_member", "org.invite_member", "repo.create", "team.create",
		"personal_access_token.request_created"}
)

type source struct{}

func init() { core.Default.Register(source{}) }

func (source) Name() string { return "github" }
func (source) Kind() string { return Kind }

// Available: the source needs the github section of the configuration.
func (source) Available(w *world.World) bool { return w.HasGitHub }

// repos are the CI repositories (one entry per CI ref, so busy repos come up more often) and then the others.
func repos(w *world.World) []string {
	var out []string
	for _, r := range w.CIRepos {
		out = append(out, r.Repo)
	}
	return append(out, w.GithubRepos...)
}

type actor struct {
	kind  string // user | ci | platform
	login string
	ua    string
	attr  core.Attribution
	repo  string
	ip    string // "" draws a fresh address in networks.people
}

func (a actor) userID() int64 { return stableID(a.login) }

func stableID(s string) int64 {
	sum := md5.Sum([]byte(s)) //nolint:gosec // see import
	n, _ := strconv.ParseUint(hex.EncodeToString(sum[:])[:12], 16, 64)
	return 1_000_000 + int64(n%8_000_000)
}

// login is the person's GitHub username: the handle with dots as dashes (GitHub logins allow only letters,
// digits and dashes).
func login(p world.Person) string { return strings.ReplaceAll(p.Handle, ".", "-") }

func userActor(p world.Person) actor {
	return actor{kind: "user", login: login(p), ua: browserUA,
		attr: core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}}
}

func ciActor(repo string) actor {
	return actor{kind: "ci", login: "github-actions[bot]", ua: botUA, repo: repo,
		attr: core.Attribution{Kind: "repo", Value: repo + "@refs/heads/main", Confidence: "high"}}
}

func platformActor(repo string) actor {
	return actor{kind: "platform", login: "simplified-remediation[bot]", ua: "simplified-respond/0.1", repo: repo,
		attr: core.Attribution{Kind: "platform", Value: "simplified-remediation", Confidence: "high"}}
}

type opts struct {
	repo, userLogin string
	data            map[string]any
	scenario        string
	incident        string
	detections      []string
}

func ev(c *core.Ctx, ts float64, a actor, action string, o opts) core.Ev {
	repo := o.repo
	if repo == "" {
		repo = a.repo
	}
	ip := a.ip
	if ip == "" {
		ip = c.IPIn(c.World.Net.People)
	}
	data := o.data
	if data == nil {
		data = map[string]any{}
	}
	rec := map[string]any{
		"_document_id": c.Hex(32), "created_at": int64(ts * 1000), "@timestamp": core.ISOMillis(ts),
		"action": action, "actor": a.login, "actor_id": a.userID(),
		"org": c.World.GithubOrg, "org_id": int64(orgID), "ip": ip,
		"hashed_ip": c.Hex(64), "user_agent": a.ua, "data": data,
	}
	if repo != "" {
		rec["repo"] = repo
	}
	if o.userLogin != "" {
		rec["user"], rec["user_id"] = o.userLogin, stableID(o.userLogin)
	}
	lo := core.LabelOpts{Scenario: o.scenario, Incident: o.incident, Write: true, Attribution: a.attr,
		Platform: a.kind == "platform", Detections: o.detections}
	return core.Ev{TS: ts, Source: Kind, Record: rec, Account: c.World.GithubOrg,
		Label: core.NewLabel(rec["_document_id"].(string), Kind, lo)}
}

// Baseline is one everyday audit log entry, shaped by github.baseline in the configuration. People act from
// their address of the day (core.HomeIP).
func (source) Baseline(c *core.Ctx, ts float64) core.Ev {
	var a actor
	who := c.World.GitHubBaseline.Actors
	switch core.Choose(c, who.People, who.CI, who.Platform) {
	case 0:
		p := core.PersonAt(c, ts)
		a = userActor(p)
		a.ip = core.HomeIP(c, p, ts)
	case 1:
		a = ciActor(core.Pick(c, repos(c.World)))
	default:
		a = platformActor(core.Pick(c, c.World.GithubRepos))
	}
	x := c.World.GitHubBaseline.Actions
	action := benign[core.Choose(c, x.TeamAddMember, x.RepoAddMember, x.OrgInviteMember, x.RepoCreate, x.TeamCreate, x.TokenRequests)]
	var o opts
	if strings.HasPrefix(action, "repo.") {
		o.repo = core.Pick(c, repos(c.World))
	}
	if action == "repo.create" {
		o.data = map[string]any{"visibility": "private"}
	}
	if strings.Contains(action, "member") {
		o.userLogin = login(core.Pick(c, c.World.ActivePeople))
	}
	return ev(c, ts, a, action, o)
}

// Retime keeps created_at and @timestamp consistent.
func (source) Retime(e *core.Ev, ts, _ float64) {
	r := e.Record.(map[string]any)
	r["created_at"] = int64(ts * 1000)
	r["@timestamp"] = core.ISOMillis(ts)
}

func (source) Scenarios() []core.Scenario {
	return []core.Scenario{
		{Name: "github_protected_branch_destroyed", Source: Kind,
			Summary:    "Branch protection on `main` of a core repo is removed by an engineer.",
			Detections: []string{"github_protected_branch_destroyed"}, Attack: "T1562.001", Gen: protectedBranchDestroyed},
		{Name: "github_oauth_app_created", Source: Kind,
			Summary:    "A developer registers an OAuth application with wide repo scopes.",
			Detections: []string{"github_oauth_app_created"}, Attack: "T1098", Gen: oauthAppCreated},
		{Name: "github_offboarded_repo_destroyed", Source: Kind,
			Summary:    "An offboarded person's account deletes a repository.",
			Detections: []string{"offboarded_still_active"}, Attack: "T1078.004", Gen: offboardedDestroy},
	}
}

func protectedBranchDestroyed(c *core.Ctx, ts float64, inc string) []core.Ev {
	a := userActor(core.Pick(c, c.World.ActivePeople))
	return []core.Ev{ev(c, ts, a, "protected_branch.destroy", opts{repo: c.World.GithubOrg + "/platform-api",
		data: map[string]any{"branch_name": "main"}, scenario: "github_protected_branch_destroyed", incident: inc,
		detections: []string{"github_protected_branch_destroyed"}})}
}

func oauthAppCreated(c *core.Ctx, ts float64, inc string) []core.Ev {
	a := userActor(core.Pick(c, c.World.ActivePeople))
	return []core.Ev{ev(c, ts, a, "oauth_application.create", opts{
		data: map[string]any{"oauth_application_name": "ci-metrics-" + c.Hex(4),
			"oauth_app_scope": []any{"repo", "read:org"}},
		scenario: "github_oauth_app_created", incident: inc, detections: []string{"github_oauth_app_created"}})}
}

func offboardedDestroy(c *core.Ctx, ts float64, inc string) []core.Ev {
	a := userActor(c.World.Offboarded[0])
	return []core.Ev{ev(c, ts, a, "repo.destroy", opts{
		repo: c.World.GithubOrg + "/" + core.Pick(c, []string{"scratch", "old-infra", "poc"}),
		data: map[string]any{"visibility": "private"}, scenario: "github_offboarded_repo_destroyed", incident: inc,
		detections: []string{"offboarded_still_active"}})}
}
