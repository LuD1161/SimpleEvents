package core

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// oidcCtx is a context over a copy of the default world with the given github_oidc.immutable_subject_share.
func oidcCtx(seed int64, immutable float64) *Ctx {
	w := *world.Default()
	w.GitHubOIDC = config.GitHubOIDC{ImmutableSubjectShare: immutable}
	return NewCtxWorld(seed, &w)
}

// The immutable subject puts GitHub's numeric owner and repository ids after the names, as GitHub documents:
// repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref>. The ids are the organization's org_id and the github
// source's repo_id, and the names stay readable.
func TestGitHubSubjectForms(t *testing.T) {
	r := world.CIRepo{Repo: "example-org/infra", Ref: "refs/heads/main"}
	if got := GitHubSubject(oidcCtx(1, 0), r); got != "repo:example-org/infra:ref:refs/heads/main" {
		t.Fatalf("plain subject %q", got)
	}
	c := oidcCtx(1, 1)
	want := "repo:example-org@" + strconv.Itoa(GitHubOrgID) + "/infra@" + strconv.FormatInt(GitHubRepoID("example-org/infra"), 10) + ":ref:refs/heads/main"
	if got := GitHubSubject(c, r); got != want {
		t.Fatalf("immutable subject %q, want %q", got, want)
	}
	if !regexp.MustCompile(`^repo:example-org@\d+/infra@\d+:ref:refs/heads/main$`).MatchString(want) {
		t.Fatalf("immutable subject %q does not have the documented shape", want)
	}
	// An owner other than the configured organization gets its own stable id.
	other := GitHubSubject(c, world.CIRepo{Repo: "example-user/tools", Ref: "refs/heads/main"})
	if strings.Contains(other, "@"+strconv.Itoa(GitHubOrgID)+"/") || !strings.HasPrefix(other, "repo:example-user@") {
		t.Fatalf("other owner's subject %q", other)
	}
	if id := GitHubRepoID("example-org/infra"); id < 1_000_000 || id >= 9_000_000 {
		t.Fatalf("repo id %d outside the synthetic range", id)
	}
}

// The subject form belongs to the repository: every ref of one repository has the same form within a run, it
// does not move the RNG, and the share sets how many repositories have it.
func TestGitHubSubjectIsPerRepository(t *testing.T) {
	immutable := 0
	const n = 400
	for i := range n {
		repo := "example-org/repo-" + strconv.Itoa(i)
		c := oidcCtx(3, 0.3)
		before := c.RNG.Uint64()
		c = oidcCtx(3, 0.3)
		a := GitHubSubject(c, world.CIRepo{Repo: repo, Ref: "refs/heads/main"})
		b := GitHubSubject(c, world.CIRepo{Repo: repo, Ref: "refs/heads/release"})
		if (strings.Contains(a, "@") != strings.Contains(b, "@")) || c.RNG.Uint64() != before {
			t.Fatalf("%s: %q and %q disagree, or the draw moved the RNG", repo, a, b)
		}
		if strings.Contains(a, "@") {
			immutable++
		}
	}
	if share := float64(immutable) / n; share < 0.22 || share > 0.38 {
		t.Fatalf("immutable share %.2f, configured 0.3", share)
	}
}
