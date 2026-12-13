package github

import (
	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// Lookalikes that give an attack's action a benign twin in the baseline (github.lookalikes), so a rule on the
// action alone pays for it. Each differs from the planted attack in one field docs/scoring.md "Lookalikes" names. Rates
// are configuration; the entries are built here.

// internalOAuthApp is the lookalike of github_oauth_app_created: an owner registers the sign-in app of an internal
// tool from their usual address. The record has the attack's shape; the attack is an owner session from an
// unfamiliar network.
func internalOAuthApp() cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		name := sdk.Pick(c, []string{"internal-dashboard", "oncall-portal", "docs-preview", "cost-explorer"}) + "-sso-" + c.Hex(4)
		return ev(c, ts, orgAdmin(c, ts), "oauth_application.create", opts{data: oauthApp(c, name)}), 0, true
	}
}

// releaseBranchUnprotect is the lookalike of github_protected_branch_destroyed: an owner removes the protection
// rule of a retired release branch before deleting it. The attack removes the protection of main.
func releaseBranchUnprotect() cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		branch := "release/" + sdk.Pick(c, []string{"2024.10", "2025.01", "2025.04", "2025.07", "v1", "v2"})
		return ev(c, ts, orgAdmin(c, ts), "protected_branch.destroy", opts{repo: sdk.Pick(c, repos(c.World)),
			cred: pickCred(c), data: branchRule(branch)}), 0, true
	}
}

// archivedRepoDelete is the lookalike of github_offboarded_repo_destroyed: an owner deletes an archived
// repository. The attack's actor is an offboarded person's account.
func archivedRepoDelete() cadence.Next {
	var admin actor
	var repo string
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		f := c.World.GitHub.FanOut
		if repo != "" { // GitHub's own follow-up entry (github.fan_out.repo_destroy_vulnerability_alerts)
			return repoDestroyed(c, ts, admin, repo, opts{}), 0, true
		}
		admin = orgAdmin(c, ts)
		name := sdk.Pick(c, []string{"scratch", "old-infra", "poc", "hackweek", "fork-terraform-modules"}) + "-" + c.Hex(4)
		repo = c.World.GithubOrg + "/" + name
		e := ev(c, ts, admin, "repo.destroy", opts{repo: repo, cred: pickCred(c), data: map[string]any{"visibility": "private"}})
		if !f.RepoDestroyVulnerabilityAlerts {
			return e, 0, true
		}
		return e, c.Uniform(f.GapSeconds.Min, f.GapSeconds.Max), false
	}
}
