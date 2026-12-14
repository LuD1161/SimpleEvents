// Package github is the GitHub organization audit-log source: actors, baseline traffic and scenarios.
//
// Record shape follows GitHub's audit-log entries (REST API "Get the audit log for an organization" and audit-log
// streaming share these fields, see
// https://docs.github.com/en/rest/orgs/orgs#get-the-audit-log-for-an-organization and
// https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise):
// `_document_id`, `created_at` and `@timestamp` (both integer epoch milliseconds, the same instant; see stamp),
// `action`, `actor`, `actor_id`, `actor_is_bot`, `org`, `org_id`, `business`/`business_id` when the organization
// belongs to an enterprise (github.business), `repo`/`repo_id`/`user` where they apply, `actor_ip` and
// `actor_location` (people only: GitHub shows no address for bots), `user_agent`, and the action's own fields at the
// top level, as the events reference lists them next to the common fields and the REST examples carry them
// ("visibility", "team"). Audit logs carry no read traffic: every entry is an action someone took.
//
// Why not go-github's AuditEntry: AuditEntry has the right JSON names for most fields (the spec conformance test in
// this package checks every emitted name against it), but it cannot produce our wire form. Its Timestamp type
// marshals as an RFC 3339 string for both created_at and @timestamp, while GitHub sends both as numbers of epoch
// milliseconds (Timestamp decodes either form, so it still serves as the test reference). It also has no fields
// for repo, actor_ip or user_agent (they would travel in AdditionalFields, an untyped map). So entries are this
// package's own structs, one per record shape (record.go), lowered to plain maps for core.Ev.Record, and
// go-github is used in tests only, as the vendor reference for names and types.
package github

import (
	"crypto/md5" //nolint:gosec // not security relevant: derives a stable synthetic numeric id from a login.
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Kind is the event source id carried in records and labels.
const Kind = "github.audit"

const (
	orgID     = 403217 // synthetic org id
	browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	botUA     = "GitHubActions/runner/2.317.0"
)

type source struct{}

func init() { sdk.Register(source{}) }

func (source) Name() string { return "github" }
func (source) Kind() string { return Kind }

// Available: the source needs the github section of the configuration.
func (source) Available(w *sdk.World) bool { return w.HasGitHub }

// repos are the CI repositories (one entry per CI ref, so busy repos come up more often) and then the others.
func repos(w *sdk.World) []string {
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
	attr  sdk.Attribution
	repo  string
	ip    string // "" draws a fresh address in networks.people
	cc    string // the person's country code (actor_location.country_code); "" for bots and when unconfigured
}

func (a actor) userID() int64 { return stableID(a.login) }

// bot reports whether the actor is a GitHub App or bot account (logins ending in [bot]).
func (a actor) bot() bool { return strings.HasSuffix(a.login, "[bot]") }

func stableID(s string) int64 {
	sum := md5.Sum([]byte(s)) //nolint:gosec // see import
	n, _ := strconv.ParseUint(hex.EncodeToString(sum[:])[:12], 16, 64)
	return 1_000_000 + int64(n%8_000_000)
}

// login is the person's GitHub username: the handle with dots as dashes (GitHub logins allow only letters,
// digits and dashes).
func login(p sdk.Person) string { return strings.ReplaceAll(p.Handle, ".", "-") }

func userActor(p sdk.Person) actor {
	return actor{kind: "user", login: login(p), ua: browserUA, cc: p.Home.CountryCode,
		attr: sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}}
}

func ciActor(repo string) actor {
	return actor{kind: "ci", login: "github-actions[bot]", ua: botUA, repo: repo,
		attr: sdk.Attribution{Kind: "repo", Value: repo + "@refs/heads/main", Confidence: "high"}}
}

func platformActor(repo string) actor {
	return actor{kind: "platform", login: "remediation-bot[bot]", ua: "remediation-bot/0.1", repo: repo,
		attr: sdk.Attribution{Kind: "platform", Value: "remediation-bot", Confidence: "high"}}
}

type opts struct {
	repo, userLogin string
	cred            string // how the entry reached GitHub (request.go); "" is the actor's usual way
	data            map[string]any
	scenario        string
	incident        string
	detections      []string
}

func ev(c *sdk.Ctx, ts float64, a actor, action string, o opts) sdk.Ev {
	r := rest(c, ts, a, action, o)
	return wrap(c, ts, a, o, r.DocumentID, r.record())
}

// rest builds the REST audit-log entry a took with action. Random draws happen in a fixed order (the document id,
// then the request, then the actor's address), so a seed gives the same entry every time.
func rest(c *sdk.Ctx, ts float64, a actor, action string, o opts) restEntry {
	repo := o.repo
	if repo == "" {
		repo = a.repo
	}
	r := restEntry{head: head{DocumentID: documentID(c), Action: action, Org: c.World.GithubOrg, OrgID: orgID},
		OperationType: opType(action), Data: o.data}
	if b := c.World.GitHub.Business; b != nil {
		r.Business, r.BusinessID = ptr(b.Name), ptr(b.ID)
	}
	cred := o.cred
	if cred == "" {
		cred = map[string]string{"user": credWeb, "ci": credSystem, "platform": credApp, "system": credSystem}[a.kind]
	}
	// GitHub's own entries carry no request: no user_agent, and with no actor (a follow-up entry), no actor fields.
	if cred != credSystem || a.login != "" {
		r.Actor, r.ActorID, r.ActorIsBot = ptr(a.login), ptr(a.userID()), ptr(a.bot())
	}
	if cred != credSystem {
		r.UserAgent = ptr(a.ua)
	}
	r.addRequest(c, a, cred)
	// The actor's address is actor_ip, the field Elastic's GitHub integration declares and its audit pipeline
	// reads. GitHub shows no address when a bot or automated system acts ("Displaying IP addresses in the audit
	// log for your enterprise"), so bot and app actors carry none.
	if !a.bot() && a.login != "" {
		ip := a.ip
		if ip == "" {
			ip = c.IPIn(c.World.Net.People)
		}
		r.ActorIP = &ip
		if a.cc != "" {
			r.ActorLocation = &location{CountryCode: a.cc}
		}
	}
	r.CreatedAt = millis(ts)
	r.Timestamp = r.CreatedAt
	if repo != "" {
		// The organization's repositories are private or internal.
		r.Repo, r.RepoID, r.PublicRepo = &repo, ptr(stableID("repo:"+repo)), ptr(false)
	}
	if o.userLogin != "" {
		r.User, r.UserID = ptr(o.userLogin), ptr(stableID(o.userLogin))
	}
	return r
}

// wrap is the event of record rec, labelled with id.
func wrap(c *sdk.Ctx, ts float64, a actor, o opts, id string, rec map[string]any) sdk.Ev {
	lo := sdk.LabelOpts{Scenario: o.scenario, Incident: o.incident, Write: true, Attribution: a.attr,
		Platform: a.kind == "platform", Detections: o.detections}
	return sdk.Ev{TS: ts, Source: Kind, Record: rec, Account: c.World.GithubOrg, Label: sdk.NewLabel(id, Kind, lo)}
}

// documentID is an audit-log _document_id: 16 random bytes in unpadded base64url, 22 characters, the form of every
// example in the REST API reference ("Get the audit log for an organization", e.g. "xJJFlFOhQ6b-5vaAFy9Rjw").
func documentID(c *sdk.Ctx) string {
	b, _ := hex.DecodeString(c.Hex(32))
	return base64.RawURLEncoding.EncodeToString(b)
}

// Baseline is one everyday audit log entry: a planned organization change when one is due (github.events, see
// org.go), otherwise pull request work by people or a finished workflow run by CI (github.baseline). People act
// from their address of the day (sdk.HomeIP).
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	if e, ok := queue(c).Next(c, ts); ok {
		return e
	}
	if e, ok := streamBaseline(c, ts); ok {
		return e
	}
	b := c.World.GitHubBaseline
	if sdk.Choose(c, b.Actors.People, b.Actors.CI) == 0 {
		return personAction(c, ts)
	}
	return workflowRun(c, ts)
}

// Retime moves e to ts and keeps created_at and @timestamp consistent with it.
func (source) Retime(e *sdk.Ev, ts, _ float64) {
	rec := e.Record.(map[string]any)
	_, had := rec["created_at"]
	stamp(rec, ts)
	if !had { // streamed git entries carry @timestamp only
		delete(rec, "created_at")
	}
	e.TS = ts
}

// stamp writes created_at and @timestamp as integer epoch milliseconds, both from one computed millisecond so they
// can never disagree. The millisecond comes from sdk.FromEpoch (microsecond rounding, then truncation), the same
// instant every other source prints for ts.
//
// Wire form: the REST API's audit-log-event schema declares both fields integers and its example gives both the
// same value (github/rest-api-description, components.schemas.audit-log-event and examples.audit-log). Elastic's
// github integration (2.14.0, audit data stream) parses both with a UNIX_MS date processor in one ingest pipeline
// shared by its API, Amazon S3 and Azure Event Hubs (audit-log streaming) inputs, and its sample event carries
// both as integers. No delivery path with a string form is documented, so this is not a configuration choice.
func stamp(rec map[string]any, ts float64) {
	ms := millis(ts)
	rec["created_at"], rec["@timestamp"] = ms, ms
}

// millis is ts in integer epoch milliseconds, as created_at and @timestamp carry it (see stamp).
func millis(ts float64) int64 { return sdk.FromEpoch(ts).UnixMilli() }

func (source) Scenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: "github_protected_branch_destroyed", Source: Kind,
			Summary:    "Branch protection on `main` of a core repo is removed by an engineer.",
			Detections: []string{"github_protected_branch_destroyed"}, Attack: "T1562.001", GenAt: protectedBranchDestroyed, Class: sdk.ClassAttack},
		{Name: "github_oauth_app_created", Source: Kind,
			Summary:    "An organization owner's session from an unfamiliar network registers an OAuth application in the organization, the setup step of consent phishing (only owners can register an organization's OAuth apps). The record names the app only: scopes are asked for later, when a user authorizes it.",
			Detections: []string{"github_oauth_app_created"}, Attack: "T1098", GenAt: oauthAppCreated, Class: sdk.ClassAttack},
		{Name: "github_offboarded_repo_destroyed", Source: Kind,
			Summary:    "An offboarded person's account deletes a repository.",
			Detections: []string{"offboarded_still_active"}, Attack: "T1078.004", GenAt: offboardedDestroy, Class: sdk.ClassAttack},
	}
}

func protectedBranchDestroyed(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	a := userActor(sdk.PickPresent(c, c.World.ActivePeople, ts))
	return []sdk.Ev{ev(c, ts, a, "protected_branch.destroy", opts{repo: c.World.GithubOrg + "/platform-api",
		data: branchRule("main"), scenario: "github_protected_branch_destroyed", incident: inc,
		detections: []string{"github_protected_branch_destroyed"}})}
}

// oauthAppCreated: only organization owners can register an organization's OAuth apps (a member's own app is
// registered under their account and never reaches the organization's audit log), so the actor is an owner. What
// sets the attack apart from an owner's routine registration (github.lookalikes.internal_oauth_app) is the session:
// it comes from an address in networks.unfamiliar, not the owner's usual one.
func oauthAppCreated(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	a := userActor(sdk.Pick(c, owners(c.World)))
	a.ip = c.IPIn(c.World.Net.Unfamiliar)
	return []sdk.Ev{ev(c, ts, a, "oauth_application.create", opts{data: oauthApp(c, "ci-metrics-"+c.Hex(4)),
		scenario: "github_oauth_app_created", incident: inc, detections: []string{"github_oauth_app_created"}})}
}

// oauthApp is the data of an oauth_application.create entry: the fields the organization audit-log events
// reference lists for it, oauth_application (the app's name) and oauth_application_id (numeric). Registration
// asks for no scopes; an app requests them when a user authorizes it, so the entry carries none.
func oauthApp(c *sdk.Ctx, name string) map[string]any {
	return map[string]any{"oauth_application": name, "oauth_application_id": stableID("oauth-app:" + name + c.Hex(4))}
}

// owners are the active people on github.owner_teams; everyone when the teams name nobody.
func owners(w *sdk.World) []sdk.Person {
	if pool := w.TeamMembers(w.GitHub.OwnerTeams); len(pool) > 0 {
		return pool
	}
	return w.ActivePeople
}

func offboardedDestroy(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	a := userActor(c.World.Offboarded[0])
	repo := c.World.GithubOrg + "/" + sdk.Pick(c, []string{"scratch", "old-infra", "poc"})
	out := []sdk.Ev{ev(c, ts, a, "repo.destroy", opts{repo: repo,
		data: map[string]any{"visibility": "private"}, scenario: "github_offboarded_repo_destroyed", incident: inc,
		detections: []string{"offboarded_still_active"}})}
	// GitHub's own follow-up entry, as after every repo.destroy (github.fan_out): part of the incident, but the
	// detection fires on the deletion, so it carries none.
	if f := c.World.GitHub.FanOut; f.RepoDestroyVulnerabilityAlerts {
		out = append(out, repoDestroyed(c, ts+c.Uniform(f.GapSeconds.Min, f.GapSeconds.Max), a, repo,
			opts{scenario: "github_offboarded_repo_destroyed", incident: inc}))
	}
	return out
}
