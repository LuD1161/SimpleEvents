package github

import (
	"math/rand/v2"
	"slices"
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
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
	next map[string]int
	open map[string][]int
}

func state(c *sdk.Ctx) *ghState {
	if s, ok := c.Sessions["github.state"].(*ghState); ok {
		return s
	}
	s := &ghState{next: map[string]int{}, open: map[string][]int{}}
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
		return ev(c, ts, a, actPRCreate, opts{repo: repo, data: prData(repo, n)})
	}
	i := c.Intn(len(open))
	n := open[i]
	switch k {
	case 1, 2:
		st.open[repo] = slices.Delete(open, i, i+1)
		return ev(c, ts, a, []string{"", actPRMerge, actPRClose}[k], opts{repo: repo, data: prData(repo, n)})
	}
	return ev(c, ts, a, actReview, opts{repo: repo, data: prData(repo, n)})
}

var workflows = []string{"CI", "Lint", "Deploy", "CodeQL"}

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
		"run_number": c.Range(1, 4000), "run_attempt": 1, "started_at": sdk.ISO(started, false), "completed_at": sdk.ISO(ts, false)}})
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
			return ev(c, ts, admin, "org.invite_member", opts{userLogin: invitee}), 3600 * c.Uniform(h.Min, h.Max), false
		}
		admin = orgAdmin(c, ts) // a day or two later: whichever owner is around
		return ev(c, ts, admin, "team.add_member", opts{userLogin: invitee,
			data: map[string]any{"team": c.World.GithubOrg + "/" + sdk.Pick(c, teams)}}), 0, true
	}
}

// memberChange is an owner adding someone to a team or a repository, or removing them from a team.
func memberChange(action string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		admin := orgAdmin(c, ts)
		who := login(sdk.Pick(c, c.World.ActivePeople))
		if action == "repo.add_member" {
			return ev(c, ts, admin, action, opts{repo: sdk.Pick(c, repos(c.World)), userLogin: who,
				data: map[string]any{"permission": sdk.Pick(c, []string{"read", "write"})}}), 0, true
		}
		return ev(c, ts, admin, action, opts{userLogin: who, data: map[string]any{"team": c.World.GithubOrg + "/" + sdk.Pick(c, teams)}}), 0, true
	}
}

// topicChange is a person adding or removing a repository topic.
func topicChange(action string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		return ev(c, ts, personAt(c, ts), action, opts{repo: sdk.Pick(c, repos(c.World)), data: map[string]any{"topic": sdk.Pick(c, topics)}}), 0, true
	}
}

// branchProtection is the remediation tool under test, as a GitHub app, re-applying branch protection on main.
func branchProtection() cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		repo := sdk.Pick(c, repos(c.World))
		return ev(c, ts, platformActor(repo), "protected_branch.update", opts{data: map[string]any{"name": "main",
			"required_approving_review_count": 1, "required_status_checks_enforcement_level": 2}}), 0, true
	}
}

// repoCreate is someone creating a private repository.
func repoCreate() cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		a := personAt(c, ts)
		name := sdk.Pick(c, []string{"svc", "tool", "lib", "exp"}) + "-" + c.Hex(4)
		return ev(c, ts, a, "repo.create", opts{repo: c.World.GithubOrg + "/" + name, data: map[string]any{"visibility": "private"}}), 0, true
	}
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
			return ev(c, ts, a, "personal_access_token.request_created", opts{}), 60 * c.Uniform(m.Min, m.Max), false
		}
		return ev(c, ts, orgAdmin(c, ts), "personal_access_token.access_granted", opts{userLogin: login(p)}), 0, true
	}
}
