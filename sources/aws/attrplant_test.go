package aws

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// sessionNameRE is the gha@<owner>@<repo>@<commit> convention as a change-attribution tool matches it.
var sessionNameRE = regexp.MustCompile(`^gha@([A-Za-z0-9-]+)@([A-Za-z0-9._-]+)@([0-9a-f]{7,40})$`)

func TestGitHubSessionName(t *testing.T) {
	ctx := func(share float64) *sdk.Ctx {
		w, err := sdktest.NewWorld(func(c *cfg.Config) { c.GitHubOIDC.SessionNameShare = share })
		if err != nil {
			t.Fatal(err)
		}
		return sdk.NewCtx(1, w)
	}
	c := ctx(1)
	for _, repo := range []string{"example-org/infra", "example-org/platform-api", "example-organization/a-long-repository-name"} {
		name, ok := githubSessionName(c, repo)
		owner, rest, _ := strings.Cut(repo, "/")
		m := sessionNameRE.FindStringSubmatch(name)
		if !ok || len(name) > maxSessionName || m == nil || m[1] != owner || m[2] != rest {
			t.Fatalf("%s: session name %q (%d chars)", repo, name, len(name))
		}
	}
	if name, _ := githubSessionName(c, "example-org/infra"); len(sessionNameRE.FindStringSubmatch(name)[3]) != 40 {
		t.Fatalf("a short repository name keeps the full commit: %q", name)
	}
	if _, ok := githubSessionName(c, "example-organization-with-a-long-name/a-repository-name-much-too-long"); ok {
		t.Fatal("a name with no room for a 7-digit commit must keep the default")
	}
	if _, ok := githubSessionName(ctx(0), "example-org/infra"); ok {
		t.Fatal("share 0 must keep the default session name")
	}
}

// inFlight returns the CI calls whose session has no AssumeRoleWithWebIdentity record in evs, and the session
// creation time of each.
func inFlight(t *testing.T, evs []sdk.Ev) ([]sdk.Ev, []float64) {
	t.Helper()
	issued := map[string]bool{}
	for _, e := range evs {
		if rec(e)["eventName"] == "AssumeRoleWithWebIdentity" {
			issued[str0(creds(e), "accessKeyId")] = true
		}
	}
	var out []sdk.Ev
	var created []float64
	for _, e := range evs {
		sc, _ := ident(e)["sessionContext"].(map[string]any)
		if _, ok := sc["webIdFederationData"]; !ok || issued[str0(ident(e), "accessKeyId")] {
			continue
		}
		at, err := time.Parse(time.RFC3339, str0(sc["attributes"].(map[string]any), "creationDate"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
		created = append(created, float64(at.Unix()))
	}
	return out, created
}

// A deploy in flight at the window start writes with a GitHub OIDC session whose AssumeRoleWithWebIdentity record
// lies before the window: the records a change-attribution tool reads for a CI role it cannot resolve (SimpleChange's
// ci_role rule) or, with the gha@ session name, for the repository named by the session (github_session_name).
// Without the name the label is the CI role at medium, as design-v1 §5 (3) says; it was low (drift audit D11).
func TestDeployInFlightAtWindowStart(t *testing.T) {
	const start = end - 3*86400
	for _, named := range []bool{false, true} {
		evs := runWorld(t, 6000, func(c *cfg.Config) {
			c.AWS.Events.Deploy.InFlightAtStart = 2
			if named {
				c.GitHubOIDC.SessionNameShare = 1
			}
		})
		calls, created := inFlight(t, evs)
		session := sdktest.World().AWS.Events.Deploy.SessionMinutes * 60
		nwrites := 0
		for i, e := range calls {
			if created[i] >= start || created[i] < start-60 {
				t.Fatalf("session created at %v, want within a minute before the window start %v", created[i], start)
			}
			if e.TS > created[i]+session {
				t.Fatalf("%s at %v, after its session expired at %v", rec(e)["eventName"], e.TS, created[i]+session)
			}
			sc := ident(e)["sessionContext"].(map[string]any)
			if p := str0(sc["webIdFederationData"].(map[string]any), "federatedProvider"); !strings.HasSuffix(p, ":oidc-provider/token.actions.githubusercontent.com") {
				t.Fatalf("in-flight session from provider %q, want GitHub's", p)
			}
			arn := str0(ident(e), "arn")
			session := arn[strings.LastIndexByte(arn, '/')+1:]
			a := e.Label.Attribution
			switch m := sessionNameRE.FindStringSubmatch(session); {
			case named && (m == nil || a.Kind != "repo" || a.Confidence != "medium" || a.Value != m[1]+"/"+m[2]):
				t.Fatalf("named session %s labelled %+v", arn, a)
			case !named && (a.Kind != "ci_role" || a.Confidence != "medium" || session != "GitHubActions" ||
				a.Value != "arn:aws:iam::"+str0(ident(e), "accountId")+":role/"+arn[strings.Index(arn, "assumed-role/")+len("assumed-role/"):strings.LastIndexByte(arn, '/')]):
				t.Fatalf("unnamed session %s labelled %+v", arn, a)
			}
			if w := e.Label.Write; w != nil && *w {
				nwrites++
			}
		}
		if nwrites == 0 {
			t.Fatalf("named=%v: no write by a deploy in flight at the window start (%d calls)", named, len(calls))
		}
	}
	if calls, _ := inFlight(t, runWorld(t, 6000, nil)); len(calls) != 0 {
		t.Fatalf("%d CI calls without their session's record in the default configuration", len(calls))
	}
}

// ci_gitlab_oidc_deploy plants a web identity session from a provider that is not GitHub's, with its record in the
// output and a subject: the input of SimpleChange's web_identity rule. It is opt-in (named in --scenarios).
func TestGitLabOIDCDeploy(t *testing.T) {
	if !slices.Contains(optIn(), gitlabDeployName) || slices.Contains(sdktest.Selectable(map[string]bool{"aws": true}), gitlabDeployName) {
		t.Fatalf("%s must be registered as an opt-in scenario", gitlabDeployName)
	}
	var sc sdk.Scenario
	for _, s := range (source{}).Scenarios() {
		if s.Name == gitlabDeployName {
			sc = s
		}
	}
	g := sdktest.World().AWS.GitLabDeploySettings()
	wantSub := "project_path:" + g.ProjectPath + ":ref_type:branch:ref:" + g.Ref
	for seed := int64(1); seed <= 5; seed++ {
		evs := sdk.GenerateIncident(sdktest.Ctx(seed), sc, end, gitlabDeployName+"-1")
		assume := rec(evs[0])
		resp := assume["responseElements"].(map[string]any)
		provider := str0(resp, "provider")
		if assume["eventName"] != "AssumeRoleWithWebIdentity" || strings.Contains(provider, "githubusercontent") ||
			!strings.HasSuffix(provider, ":oidc-provider/"+g.Instance) || str0(resp, "subjectFromWebIdentityToken") != wantSub ||
			str0(ident(evs[0]), "identityProvider") != provider || str0(ident(evs[0]), "userName") != wantSub {
			t.Fatalf("seed %d: assume record %v", seed, assume)
		}
		k := str0(creds(evs[0]), "accessKeyId")
		writes := 0
		for _, e := range evs[1:] {
			sctx := ident(e)["sessionContext"].(map[string]any)
			if str0(ident(e), "accessKeyId") != k || str0(sctx["webIdFederationData"].(map[string]any), "federatedProvider") != provider ||
				!strings.HasPrefix(str0(ident(e), "arn"), "arn:aws:sts::") || !strings.Contains(str0(ident(e), "arn"), "/"+g.Role+"/GitLabRunner-") {
				t.Fatalf("seed %d: write %v does not carry the GitLab session", seed, ident(e))
			}
			l := e.Label
			if a := l.Attribution; a.Kind != "repo" || a.Confidence != "high" || a.Value != g.ProjectPath+"@refs/heads/"+g.Ref {
				t.Fatalf("seed %d: label %+v", seed, a)
			}
			if l.Write == nil || !*l.Write || l.PlannedInCode == nil || *l.PlannedInCode {
				t.Fatalf("seed %d: a pipeline write outside Terraform must be a write not planned in code: %+v", seed, l)
			}
			writes++
		}
		if writes < g.Writes.Min || writes > g.Writes.Max {
			t.Fatalf("seed %d: %d writes, want %d to %d", seed, writes, g.Writes.Min, g.Writes.Max)
		}
	}
}
