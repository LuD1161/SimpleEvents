package core

import (
	"crypto/md5" //nolint:gosec // not security relevant: derives a stable synthetic numeric id from a name.
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/world"
)

// GitHubOrgID is the synthetic numeric id of the configured GitHub organization (github.org): the audit log's
// org_id, and the owner id in the immutable OIDC subject of a repository the organization owns.
const GitHubOrgID = 403217

// GitHubID is a synthetic numeric GitHub id for name (a login, or "repo:" and owner/name for a repository). It
// depends on the name alone, not on the seed, so every run and every source give one name the same id, as
// GitHub's own ids never change.
func GitHubID(name string) int64 {
	sum := md5.Sum([]byte(name)) //nolint:gosec // see import
	n, _ := strconv.ParseUint(hex.EncodeToString(sum[:])[:12], 16, 64)
	return 1_000_000 + int64(n%8_000_000)
}

// GitHubRepoID is the numeric id of repository owner/name: the github source's repo_id.
func GitHubRepoID(repo string) int64 { return GitHubID("repo:" + repo) }

// GitHubOwnerID is the numeric id of the account owner names: the organization's id for the configured
// organization, a stable synthetic id for any other owner.
func GitHubOwnerID(w *world.World, owner string) int64 {
	if owner != "" && owner == w.GithubOrg {
		return GitHubOrgID
	}
	return GitHubID("owner:" + owner)
}

// GitHubImmutable reports whether repository owner/name has GitHub's immutable OIDC subject
// (github_oidc.immutable_subject_share). The draw is a stable hash of the run seed and the repository, not the
// RNG, so it is one choice per repository for the whole run and turning it on moves no other draw.
func GitHubImmutable(c *Ctx, repo string) bool {
	return float64(c.Stable("github-oidc-immutable", repo)>>11)/(1<<53) < c.World.GitHubOIDC.ImmutableSubjectShare
}

// GitHubSubject is the sub claim of a GitHub Actions OIDC token for a workflow of r on its ref: the plain
// repo:<owner>/<repo>:ref:<ref>, or the immutable repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref> (GitHub
// "OpenID Connect reference", subject claims) when the repository has it.
func GitHubSubject(c *Ctx, r world.CIRepo) string {
	path := r.Repo
	if GitHubImmutable(c, r.Repo) {
		owner, name, _ := strings.Cut(r.Repo, "/")
		path = owner + "@" + strconv.FormatInt(GitHubOwnerID(c.World, owner), 10) + "/" + name + "@" + strconv.FormatInt(GitHubRepoID(r.Repo), 10)
	}
	return "repo:" + path + ":ref:" + r.Ref
}
