package config

import (
	"strings"
	"testing"
)

// aws.scenarios.ci_gitlab_oidc_deploy: the built-in values load and pass, a configuration without the block falls
// back to them, and each rule rejects a broken value with its key path.
func TestGitLabOIDCDeployConfig(t *testing.T) {
	t.Parallel()
	def := Default()
	g := def.AWS.GitLabDeploySettings()
	if g.Instance != "gitlab.com" || g.ProjectPath == "" || g.Ref == "" || g.Role == "" || g.MaxSpan() > g.SessionSeconds() {
		t.Fatalf("built-in settings %+v", g)
	}
	if msg := validateStruct(def, Options{}); strings.Contains(msg, "ci_gitlab_oidc_deploy") {
		t.Fatalf("built-in settings rejected:\n%s", msg)
	}
	older := Default()
	older.AWS.Scenarios.GitLabOIDCDeploy = nil
	if got := older.AWS.GitLabDeploySettings(); got.ProjectPath != g.ProjectPath {
		t.Fatalf("a configuration without the block gives %+v", got)
	}
	c := Default()
	b := c.AWS.Scenarios.GitLabOIDCDeploy
	b.Instance, b.ProjectPath, b.Ref, b.Role = "https://gitlab.com", "nogroup", "", "a/b"
	b.ResourceKinds = []string{"aws_rds_cluster"}
	b.Writes, b.GapSeconds = IntRange{Min: 1, Max: 20}, Range{Min: 0, Max: 600}
	msg := validateStruct(c, Options{})
	const p = "aws.scenarios.ci_gitlab_oidc_deploy"
	for _, w := range []string{p + ".instance: must be a host name", p + ".project_path: must be <group>/<project>", p + ".ref: must be a branch name",
		p + ".role: must be an IAM role name", p + `.resource_kinds: "aws_rds_cluster" is not one of`, p + ": writes.max times gap_seconds.max is 12000 s"} {
		if !strings.Contains(msg, w) {
			t.Errorf("want %q in:\n%s", w, msg)
		}
	}
}
