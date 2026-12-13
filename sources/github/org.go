package github

import (
	"math/rand/v2"
	"slices"
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Everyday traffic in a small organization's audit log is pull request work and CI runs. Changes to the
// organization itself (invitations, team and repository membership, new repositories, topics, token requests,
// branch protection) are rare, so they follow the clock (github.events), not -n. Action names are from GitHub's organization
// audit log events reference; the action fields of workflow runs follow the fields GitHub documents for
// workflows.completed_workflow_run, and the other action fields are plausible, not checked against a capture.

// Everyday actions a person takes, in github.baseline.actions order.
const (
	actPRCreate = "pull_request.create"
	actPRMerge  = "pull_request.merge"
	actPRClose  = "pull_request.close"
	actReview   = "pull_request_review.submit"
)

// ghState is the open pull requests per repository, so a merge, close or review always names an open one.
type ghState struct {
	next   map[string]int
	open   map[string][]int
	author map[string]string // repo#number -> login of whoever opened it
}

func state(c *sdk.Ctx) *ghState {
	if s, ok := c.Sessions["github.state"].(*ghState); ok {
		return s
	}
	s := &ghState{next: map[string]int{}, open: map[string][]int{}, author: map[string]string{}}
	c.Sessions["github.state"] = s
	return s
}

var prTitles = []string{"Fix flaky integration test", "Bump dependencies", "Add retry to the export job", "Refactor config loading",
	"Update runbook links", "Add metrics for queue depth", "Tighten input validation", "Remove unused feature flag"}

var topics = []string{"terraform", "go", "internal", "data", "frontend", "security"}

func prData(repo string, n int) map[string]any {
	return map[string]any{"pull_request_id": stableID(repo + "#" + strconv.Itoa(n)), "pull_request_title": prTitles[n%len(prTitles)],
		"pull_request_url": "https://github.com/" + repo + "/pull/" + strconv.Itoa(n)}
}

// personAction is one everyday action by a person, from their address of the day.
func personAction(c *sdk.Ctx, ts float64) sdk.Ev {
	p := sdk.PersonAt(c, ts)
	a := userActor(p)
	a.ip = sdk.HomeIP(c, p, ts)
	cred := pickCred(c)
	x := c.World.GitHubBaseline.Actions
	repo := sdk.Pick(c, repos(c.World))
	st := state(c)
	k := sdk.Choose(c, x.PullRequestCreate, x.PullRequestMerge, x.PullRequestClose, x.Reviews)
	open := st.open[repo]
	if k == 0 || len(open) == 0 {
		if _, ok := st.next[repo]; !ok {
			st.next[repo] = 100 + int(c.Stable("pr-start", repo)%400)
		}
		n := st.next[repo]
		st.next[repo]++
		st.open[repo] = append(open, n)
		st.author[repo+"#"+strconv.Itoa(n)] = a.login
		return ev(c, ts, a, actPRCreate, opts{repo: repo, cred: cred, userLogin: a.login, data: prData(repo, n)})
	}
	i := c.Intn(len(open))
	n := open[i]
	author := st.author[repo+"#"+strconv.Itoa(n)]
	switch k {
	case 1, 2:
		st.open[repo] = slices.Delete(open, i, i+1)
		delete(st.author, repo+"#"+strconv.Itoa(n))
		return ev(c, ts, a, []string{"", actPRMerge, actPRClose}[k], opts{repo: repo, cred: cred, userLogin: author, data: prData(repo, n)})
	}
	d := prData(repo, n)
	d["review_id"] = stableID("review:" + repo + "#" + strconv.Itoa(n) + c.Hex(4))
	return ev(c, ts, a, actReview, opts{repo: repo, cred: cred, data: d})
}

var workflows = []string{"CI", "Lint", "Deploy", "CodeQL"}

// workflowTopic is the topic GitHub writes on workflows.completed_workflow_run (a fixed GitHub-internal name).
const workflowTopic = "cp1-iad.ingest.github.actions.v0.WorkflowUpdate"

// workflowRun is GitHub Actions finishing a workflow run in a repository.
func workflowRun(c *sdk.Ctx, ts float64) sdk.Ev {
	repo := sdk.Pick(c, repos(c.World))
	name := sdk.Pick(c, workflows)
	started := ts - c.Uniform(40, 900)
	b := c.World.GitHubBaseline
	conclusion := "success"
	if c.Float() < b.WorkflowFailures {
		conclusion = "failure"
	}
	event, branch := "push", "main"
	if c.Float() < b.WorkflowPRs {
		event, branch = "pull_request", "feature/"+c.Hex(6)
	}
	return ev(c, ts, ciActor(repo), "workflows.completed_workflow_run", opts{repo: repo, data: map[string]any{
		"workflow_id": stableID(repo + "/" + name), "workflow_run_id": int64(c.Range(1_000_000, 9_999_999)) * 1000,
		"name": name, "head_branch": branch, "head_sha": c.Hex(40), "event": event, "conclusion": conclusion,
		"run_number": c.Range(1, 4000), "run_attempt": 1, "started_at": sdk.ISO(started, false), "completed_at": sdk.ISO(ts, false),
		// The run's trigger (the push or pull request event) and GitHub's internal topic for run updates, as captured.
		"trigger_id": int64(c.Range(1_000_000, 9_999_999)) * 1000, "topic": workflowTopic}})
}

// ---------------------------------------------------------------- planned organization changes

func queue(c *sdk.Ctx) *cadence.Queue {
	return cadence.For(c, "github.cadence", func() *cadence.Queue {
		return cadence.NewQueue("github", c.World.GitHub.Schedule, c.World, plan)
	})
}

func plan(w *sdk.World) []cadence.Spec {
	e := w.GitHub.Events
	l := w.GitHub.Lookalikes
	one := func(next func() cadence.Next) func(*rand.Rand, float64, int) *cadence.Seq {
		return func(*rand.Rand, float64, int) *cadence.Seq { return &cadence.Seq{Next: next()} }
	}
	member := func(action string) func() cadence.Next { return func() cadence.Next { return memberChange(action) } }
	topic := func(action string) func() cadence.Next { return func() cadence.Next { return topicChange(action) } }
	return []cadence.Spec{
		{Kind: "events.org_invite_member", Rate: e.OrgInviteMember.Rate, Make: one(invite)},
		{Kind: "events.team_add_member", Rate: e.TeamAddMember.Rate, Make: one(member("team.add_member"))},
		{Kind: "events.team_remove_member", Rate: e.TeamRemoveMember.Rate, Make: one(member("team.remove_member"))},
		{Kind: "events.repo_add_member", Rate: e.RepoAddMember.Rate, Make: one(member("repo.add_member"))},
		{Kind: "events.repo_create", Rate: e.RepoCreate.Rate, Make: one(repoCreate)},
		{Kind: "events.repo_add_topic", Rate: e.RepoAddTopic.Rate, Make: one(topic("repo.add_topic"))},
		{Kind: "events.repo_remove_topic", Rate: e.RepoRemoveTopic.Rate, Make: one(topic("repo.remove_topic"))},
		{Kind: "events.token_request", Rate: e.TokenRequest.Rate, Make: one(tokenRequest)},
		{Kind: "events.branch_protection_update", Rate: e.BranchProtectionUpdate.Rate, Make: one(func() cadence.Next { return cadence.Lookalike("branch_protection_update", branchProtection()) })},
		{Kind: "lookalikes.internal_oauth_app", Rate: l.InternalOAuthApp.Rate, Make: one(func() cadence.Next { return cadence.Lookalike("internal_oauth_app", internalOAuthApp()) })},
		{Kind: "lookalikes.release_branch_unprotect", Rate: l.ReleaseBranchUnprotect.Rate, Make: one(func() cadence.Next { return cadence.Lookalike("release_branch_unprotect", releaseBranchUnprotect()) })},
		{Kind: "lookalikes.archived_repo_delete", Rate: l.ArchivedRepoDelete.Rate, Make: one(func() cadence.Next { return cadence.Lookalike("archived_repo_delete", archivedRepoDelete()) })},
	}
}

// orgAdmin is an organization owner: someone on github.owner_teams.
func orgAdmin(c *sdk.Ctx, ts float64) actor {
	pool := c.World.TeamMembers(c.World.GitHub.OwnerTeams)
	if len(pool) == 0 {
		pool = c.World.ActivePeople
	}
	p := sdk.PickFree(c, pool, ts, 0)
	a := userActor(p)
	a.ip = sdk.HomeIP(c, p, ts)
	return a
}

// personAt is the person acting at ts, from their address of the day.
func personAt(c *sdk.Ctx, ts float64) actor {
	p := sdk.PersonAt(c, ts)
	a := userActor(p)
	a.ip = sdk.HomeIP(c, p, ts)
	return a
}

var teams = []string{"backend", "frontend", "data", "platform", "security"}

// invite is an owner inviting a new hire, and adding them to a team once they accept.
func invite() cadence.Next {
	var admin actor
	var invitee string
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		step++
		if step == 1 {
			admin, invitee = orgAdmin(c, ts), "new-hire-"+c.Hex(4)
			h := c.World.GitHub.Events.OrgInviteMember.AcceptHours
			return ev(c, ts, admin, "org.invite_member", opts{userLogin: invitee,
				data: map[string]any{"invitation_id": stableID("invitation:" + invitee)}}), 3600 * c.Uniform(h.Min, h.Max), false
		}
		admin = orgAdmin(c, ts) // a day or two later: whichever owner is around
		return ev(c, ts, admin, "team.add_member", opts{userLogin: invitee, cred: pickCred(c),
			data: map[string]any{"team": c.World.GithubOrg + "/" + sdk.Pick(c, teams), "team_type": "organization"}}), 0, true
	}
}

// memberChange is an owner adding someone to a team or a repository, or removing them from a team.
func memberChange(action string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		admin := orgAdmin(c, ts)
		who := login(sdk.PickPresent(c, c.World.ActivePeople, ts))
		cred := pickCred(c)
		if action == "repo.add_member" {
			return ev(c, ts, admin, action, opts{repo: sdk.Pick(c, repos(c.World)), userLogin: who, cred: cred,
				data: map[string]any{"permission": sdk.Pick(c, []string{"read", "write"}), "visibility": "private"}}), 0, true
		}
		return ev(c, ts, admin, action, opts{userLogin: who, cred: cred,
			data: map[string]any{"team": c.World.GithubOrg + "/" + sdk.Pick(c, teams), "team_type": "organization"}}), 0, true
	}
}

// topicChange is a person adding or removing a repository topic.
func topicChange(action string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		a := personAt(c, ts)
		return ev(c, ts, a, action, opts{repo: sdk.Pick(c, repos(c.World)), userLogin: a.login, cred: pickCred(c),
			data: map[string]any{"topic": sdk.Pick(c, topics)}}), 0, true
	}
}

// branchProtection is the remediation tool under test, as a GitHub app, re-applying branch protection on main
// with one API call. GitHub logs no protected_branch.update: it logs one entry per changed setting, all at the same
// moment. Which settings change and how many is configuration (github.events.branch_protection_update).
func branchProtection() cadence.Next {
	var repo string
	var settings []int
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		cfg := c.World.GitHub.Events.BranchProtectionUpdate
		if settings == nil {
			repo = sdk.Pick(c, repos(c.World))
			settings = drawSettings(c, cfg.Weights.List(), cadence.IntIn(c.RNG, cfg.Settings))
		}
		k := settings[0]
		settings = settings[1:]
		action, data := branchSetting(c, k)
		data["name"] = "main"
		if action == "required_status_check.create" {
			delete(data, "name") // a status check entry names its context, not the branch
		}
		e := ev(c, ts, platformActor(repo), action, opts{data: data})
		if len(settings) == 0 {
			return e, 0, true
		}
		return e, 0, false
	}
}

// drawSettings draws n distinct setting indexes by weight.
func drawSettings(c *sdk.Ctx, weights []float64, n int) []int {
	w := slices.Clone(weights)
	var out []int
	for len(out) < n {
		k := sdk.ChooseWeighted(c.Float(), w...)
		if w[k] == 0 {
			break // every weighted setting is drawn
		}
		out = append(out, k)
		w[k] = 0
	}
	return out
}

// branchSetting is the action and the changed field of branch protection setting k (cfg.BranchSettingNames).
// Booleans and enforcement levels (0 off, 1 non-admins, 2 everyone) are the types GitHub logs.
func branchSetting(c *sdk.Ctx, k int) (string, map[string]any) {
	name := cfg.BranchSettingNames[k]
	switch name {
	case "dismiss_stale_reviews":
		return "protected_branch.dismiss_stale_reviews", map[string]any{"dismiss_stale_reviews_on_push": true}
	case "required_status_check_create":
		return "required_status_check.create", map[string]any{"context": sdk.Pick(c, workflows)}
	case "required_approving_review_count":
		return "protected_branch.update_" + name, map[string]any{name: requiredReviews}
	case "admin_enforced", "require_code_owner_review", "strict_required_status_checks_policy":
		return "protected_branch.update_" + name, map[string]any{name: true}
	}
	return "protected_branch.update_" + name, map[string]any{name: levelEveryone}
}

// The values the remediation tool re-applies: one required review, and enforcement for everyone (GitHub's levels
// are 0 off, 1 non-admins, 2 everyone).
const (
	requiredReviews = 1
	levelEveryone   = 2
)

// branchRule is the snapshot of a protection rule that protected_branch.destroy carries: the rule as it was
// before deletion, with the field types GitHub logs.
func branchRule(name string) map[string]any {
	return map[string]any{"name": name, "admin_enforced": true, "allow_deletions_enforcement_level": 0,
		"allow_force_pushes_enforcement_level": 0, "authorized_actor_names": []string{}, "create_protected": false,
		"dismiss_stale_reviews_on_push": true, "enforcement_level": "off", "ignore_approvals_from_contributors": false,
		"linear_history_requirement_enforcement_level": 0, "lock_allows_fetch_and_merge": false,
		"lock_branch_enforcement_level": 0, "merge_queue_enforcement_level": 0, "pull_request_reviews_enforcement_level": 2,
		"require_code_owner_review": false, "require_last_push_approval": false, "required_approving_review_count": 1,
		"required_deployments_enforcement_level": 0, "required_review_thread_resolution_enforcement_level": 0,
		"required_status_checks_enforcement_level": 2, "signature_requirement_enforcement_level": 0,
		"strict_required_status_checks_policy": true}
}

// repoCreate is someone creating a private repository. GitHub logs the new repository's merge settings
// (github.fan_out.repo_create_merge_settings entries of repo.change_merge_setting) just before the repo.create,
// all with the same credential.
func repoCreate() cadence.Next {
	var a actor
	var repo, cred string
	left := -1
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		f := c.World.GitHub.FanOut
		if left < 0 {
			a, cred, left = personAt(c, ts), pickCred(c), f.RepoCreateMergeSettings
			repo = c.World.GithubOrg + "/" + sdk.Pick(c, []string{"svc", "tool", "lib", "exp"}) + "-" + c.Hex(4)
		}
		data := map[string]any{"visibility": "private"}
		if left > 0 {
			left--
			var gap float64
			if left == 0 {
				gap = c.Uniform(f.GapSeconds.Min, f.GapSeconds.Max)
			}
			return ev(c, ts, a, "repo.change_merge_setting", opts{repo: repo, cred: cred, data: data}), gap, false
		}
		return ev(c, ts, a, "repo.create", opts{repo: repo, cred: cred, data: data}), 0, true
	}
}

// repoDestroyed is what GitHub logs on its own after a repository is deleted (github.fan_out): a
// repository_vulnerability_alerts.disable with no actor, naming the repository and the person who deleted it.
func repoDestroyed(c *sdk.Ctx, ts float64, deleter actor, repo string, o opts) sdk.Ev {
	sys := actor{kind: "system", attr: deleter.attr}
	o.repo, o.userLogin, o.cred = repo, deleter.login, credSystem
	o.data = map[string]any{"reason": "repo_deleted", "topic": "github.repositories.v1.Deleted"}
	return ev(c, ts, sys, "repository_vulnerability_alerts.disable", o)
}

// tokenRequest is a person requesting a fine-grained personal access token for the organization, and an owner
// approving it.
func tokenRequest() cadence.Next {
	var p sdk.Person
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		step++
		if step == 1 {
			p = sdk.PersonFor(c, ts, 0)
			a := userActor(p)
			a.ip = sdk.HomeIP(c, p, ts)
			m := c.World.GitHub.Events.TokenRequest.ApproveMinutes
			return ev(c, ts, a, "personal_access_token.request_created", opts{userLogin: a.login, data: map[string]any{
				"permissions_added": map[string]any{"administration": "write", "contents": "write", "metadata": "read", "pull_requests": "write"}, "permissions_unchanged": map[string]any{}, "permissions_upgraded": map[string]any{},
				"repository_selection": "all", "token_id": stableID("fg-token:" + a.login), "user_programmatic_access_id": stableID("fg-token:" + a.login),
				"user_programmatic_access_name":       tokenNames[stableID("token-name:"+a.login)%int64(len(tokenNames))],
				"user_programmatic_access_request_id": stableID("fg-request:" + a.login + c.Hex(4))}}), 60 * c.Uniform(m.Min, m.Max), false
		}
		l := login(p)
		return ev(c, ts, orgAdmin(c, ts), "personal_access_token.access_granted", opts{userLogin: l, data: map[string]any{
			"permissions": grantedPermissions, "repository_selection": "all", "token_id": stableID("fg-token:" + l),
			"user_programmatic_access_id":   stableID("fg-token:" + l),
			"user_programmatic_access_name": tokenNames[stableID("token-name:"+l)%int64(len(tokenNames))]}}), 0, true
	}
}

// grantedPermissions are the permissions of an approved fine-grained token, as GitHub logs them.
var grantedPermissions = map[string]any{"actions": "write", "administration": "write", "contents": "write", "members": "write",
	"metadata": "read", "organization_administration": "write", "pull_requests": "write", "repository_creation": "write"}
