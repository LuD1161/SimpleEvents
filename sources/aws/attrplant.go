package aws

import (
	"slices"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Planted attribution cases for CI identities whose AssumeRoleWithWebIdentity record does not settle who acted:
//   - a GitHub Actions deploy already running when the window opens (aws.events.deploy.in_flight_at_start): its
//     record lies before the window, so its writes carry a session no record in the output explains;
//   - the gha@<owner>@<repo>@<commit> role session name some companies set in their workflows
//     (github_oidc.session_name_convention_share), which still names the repository when that record is missing;
//   - a CI pipeline on an OIDC provider that is not GitHub's (scenario ci_gitlab_oidc_deploy).

// inFlightLead is how long before the window a deploy in flight at its start (in_flight_at_start) may have
// assumed its role: at most the longest wait before a deploy's first call, so that call falls just inside.
func inFlightLead(d cfg.Deploy) float64 {
	if d.FirstCallSeconds == nil {
		return 0
	}
	return d.FirstCallSeconds.Max
}

// inFlightAttribution is what the records of a session whose AssumeRoleWithWebIdentity record is missing still
// prove. The token subject (repository and ref) was only in that record. A session named by the gha@ convention
// names the repository and commit, chosen by the workflow, so the repository at medium; otherwise the CI role is
// the strongest fact the records still hold: kind ci_role, the role ARN, at medium, as design-v1 §5 sets it for a
// GitHub Actions session whose OIDC subject and session-name convention are both missing ("(3) only the CI role
// is known -> medium, actor = CI role").
func inFlightAttribution(a *Actor, repo sdk.CIRepo) sdk.Attribution {
	if a.named {
		return sdk.Attribution{Kind: "repo", Value: repo.Repo, Confidence: "medium"}
	}
	ctx, _ := a.Identity["sessionContext"].(map[string]any)
	iss, _ := ctx["sessionIssuer"].(map[string]any)
	arn, _ := iss["arn"].(string)
	return sdk.Attribution{Kind: "ci_role", Value: arn, Confidence: "medium"}
}

// maxSessionName is the longest role session name STS accepts (RoleSessionName, 2 to 64 characters).
const maxSessionName = 64

// minCommit is the shortest commit abbreviation the gha@ convention carries (git's default abbreviation).
const minCommit = 7

// githubSessionName is the AWS role session name a workflow of repository owner/name sets, and ok false when the
// repository keeps the default (github_oidc.session_name_convention_share, one stable draw per repository, so every
// session of a repository agrees for the run). The convention is gha@<owner>@<repo>@<commit>: the full commit when
// the name fits 64 characters, else the longest prefix that fits, and the default when not even a 7-digit commit
// fits. The commit is drawn from the RNG only for a repository that follows the convention, so a share of 0 leaves
// every other draw of the run as it was.
func githubSessionName(c *sdk.Ctx, repo string) (string, bool) {
	if float64(c.Stable("github-oidc-session-name", repo)>>11)/(1<<53) >= c.World.GitHubOIDC.SessionNameShare {
		return "", false
	}
	owner, name, _ := strings.Cut(repo, "/")
	prefix := "gha@" + owner + "@" + name + "@"
	n := min(40, maxSessionName-len(prefix))
	if n < minCommit {
		return "", false
	}
	return prefix + c.Hex(40)[:n], true
}

// gitlabDeployName is the scenario a GitLab CI pipeline plants.
const gitlabDeployName = "ci_gitlab_oidc_deploy"

// attrplantScenarios are the attribution cases this file plants. They are opt-in, as the change stories are: they test
// change-attribution tools, not detections, and adding an incident to --scenarios all moves every other incident's
// draws (the pinned golden runs and fixtures, and baseline counts that detection tests rely on).
func attrplantScenarios() []sdk.Scenario {
	return []sdk.Scenario{{
		Name: gitlabDeployName, Source: Kind, Class: sdk.ClassAttributionCase,
		Summary: "A GitLab CI pipeline assumes a prod role through GitLab's OIDC provider (AssumeRoleWithWebIdentity) and changes resources outside Terraform: repo <project_path>@refs/heads/<ref>, high, from the token subject GitLab signed.",
		MaxSpan: func(w *sdk.World) float64 { return w.AWS.GitLabDeploySettings().MaxSpan() },
		Gen:     scGitLabDeploy,
		OptIn:   true,
	}}
}

// scGitLabDeploy: the pipeline's credentials step, then aws.scenarios.ci_gitlab_oidc_deploy.writes changes to
// unmanaged prod resources with the session's key.
func scGitLabDeploy(c *sdk.Ctx, sl sdk.Slot, _ sdk.Handles) []sdk.Ev {
	g := c.World.AWS.GitLabDeploySettings()
	ts := sl.At
	s := scn{gitlabDeployName, sl.Incident}
	rec, actor := gitlabSession(c, ts, prod(c))
	out := []sdk.Ev{wrapAssume(rec, actor, ts, prod(c), s)}
	// Resources in Terraform state belong to the GitHub repositories' Terraform; a pipeline changing them would
	// be drift, not a planned change, so the pipeline keeps to what no state file holds.
	var pool []sdk.Resource
	for _, r := range c.World.Resources {
		if r.Account == prod(c) && !r.Managed && slices.Contains(g.ResourceKinds, r.Kind) {
			pool = append(pool, r)
		}
	}
	if len(pool) == 0 {
		return out
	}
	n := cadence.IntIn(c.RNG, g.Writes)
	for range n {
		ts += sgap(c, sl, g.GapSeconds.Min, g.GapSeconds.Max)
		out = append(out, change(c, ts, actor, sdk.Pick(c, pool), s))
	}
	return out
}

// gitlabSession is the AssumeRoleWithWebIdentity record of a GitLab CI job and the actor that holds the session it
// minted. The shapes follow GitLab's "Configure OpenID Connect in AWS" guide
// (https://docs.gitlab.com/ci/cloud_services/aws/): the provider URL is the instance, the audience the instance
// URL, the job calls `aws sts assume-role-with-web-identity --role-session-name
// "GitLabRunner-${CI_PROJECT_ID}-${CI_PIPELINE_ID}" --duration-seconds 3600`, and the subject is GitLab's default
// sub claim project_path:{group}/{project}:ref_type:{type}:ref:{branch_name}
// (https://docs.gitlab.com/ci/secrets/id_token_authentication/). The record keys are those of the GitHub session
// (ciSession), which the capture fixed; only the values differ.
func gitlabSession(c *sdk.Ctx, ts float64, account string) (map[string]any, *Actor) {
	g := c.World.AWS.GitLabDeploySettings()
	seconds := g.SessionSeconds()
	provider := "arn:aws:iam::" + account + ":oidc-provider/" + g.Instance
	aud := "https://" + g.Instance
	sub := "project_path:" + g.ProjectPath + ":ref_type:branch:ref:" + g.Ref
	// A project keeps its numeric id for the run; every pipeline gets a new one.
	project := 1_000_000 + c.Stable("gitlab-project-id", g.Instance, g.ProjectPath)%9_000_000
	pipeline := 100_000_000 + c.Intn(900_000_000)
	session := "GitLabRunner-" + strconv.FormatUint(project, 10) + "-" + strconv.Itoa(pipeline)
	rid, k := roleID(c), key(c, true)
	roleARN := "arn:aws:iam::" + account + ":role/" + g.Role
	sessionARN := "arn:aws:sts::" + account + ":assumed-role/" + g.Role + "/" + session
	// GitLab signed the subject that names the project and branch, so a perfect system names the pipeline as surely
	// as it names a GitHub workflow from its subject.
	attr := sdk.Attribution{Kind: "repo", Value: g.ProjectPath + "@refs/heads/" + g.Ref, Confidence: "high"}
	ip := c.IPIn(c.World.Net.CI)
	assume := &Actor{Kind: "ci", IP: ip, UA: cliUA, Attribution: attr, Identity: map[string]any{
		"type": "WebIdentityUser", "principalId": provider + ":" + aud + ":" + sub, "userName": sub, "identityProvider": provider}}
	rec := record(c, ts, assume, &Call{Source: "sts.amazonaws.com", Name: "AssumeRoleWithWebIdentity", Region: "us-east-1", Account: account,
		Params: map[string]any{"webIdentityTokenId": c.UUID(), "roleArn": roleARN, "roleSessionName": session, "durationSeconds": int(seconds)},
		Response: map[string]any{
			"credentials":                 map[string]any{"accessKeyId": k, "expiration": sdk.ISO(ts+seconds, false)},
			"subjectFromWebIdentityToken": sub, "provider": provider, "audience": aud,
			"assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session, "arn": sessionARN}},
		Resources: []any{roleResource(account, roleARN)}, ReadOnly: true})
	actor := &Actor{Kind: "ci", IP: ip, UA: cliUA, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + session, "arn": sessionARN, "accountId": account, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer":       issuer("Role", rid, roleARN, account, g.Role),
			"webIdFederationData": map[string]any{"federatedProvider": provider, "attributes": map[string]any{}},
			"attributes":          attrs(sdk.ISO(ts, false), "false"),
		}}}
	return rec, actor
}
