package aws

import (
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// workflows turns on EKS pods, some of whose calls start Step Functions executions.
func workflows(c *cfg.Config) {
	c.AWS.ResourceSkew = 1
	for _, a := range []string{"prod", "staging"} {
		c.AWS.GenerateResources = append(c.AWS.GenerateResources, cfg.AWSGenerated{Account: a, Type: "state_machine", Count: 120, ManagedShare: 1})
	}
	b := &c.AWS.Baseline
	b.Events.Reads, b.Events.EKS = 0.8, 0.2
	b.EKS = &cfg.AWSEKS{Workloads: 30, Namespaces: 7, Pods: 2, SessionMinutes: 60, RunShare: 0.2, WriteShare: 0.1,
		WriteKinds: []string{"aws_s3_bucket", "aws_ssm_parameter", "aws_instance"}, StartedBeforeWindow: 0.5}
}

// workflowRun is n events over the six hours before end with workflows on, each once.
func workflowRun(t *testing.T, n int) []sdk.Ev {
	t.Helper()
	w, err := sdktest.NewWorld(workflows)
	if err != nil {
		t.Fatal(err)
	}
	it, err := sdktest.Generate(sdk.NewCtx(1, w), sdktest.Plan{Count: n, Start: end - 6*3600, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	var evs []sdk.Ev
	seen := map[string]bool{}
	for _, e := range it {
		if e.NoEvent || e.Label.Duplicate || seen[str(rec(*e), "eventID")] {
			continue
		}
		seen[str(rec(*e), "eventID")] = true
		evs = append(evs, *e)
	}
	return evs
}

// The executions pods start take the configured share of their calls, change the state machine they name and reach
// most of the account's machines.
func TestPodExecutions(t *testing.T) {
	calls, runs, machines := 0, 0, map[string]bool{}
	for _, e := range workflowRun(t, 40000) {
		fed := sub(sub(ident(e), "sessionContext"), "webIdFederationData")
		if !strings.Contains(str(fed, "federatedProvider"), "oidc.eks.") {
			continue
		}
		calls++
		if rec(e)["eventName"] != "StartExecution" {
			continue
		}
		runs++
		part := strings.Split(str(sub(rec(e), "requestParameters"), "stateMachineArn"), ":")
		base := strings.Join(part[:7], ":")
		machines[base] = true
		if len(e.Changes) != 1 || e.Changes[0].Entity != "aws:"+base || e.Changes[0].Paths[0].Path != "executions" || e.Changes[0].Paths[0].Op != "add" {
			t.Fatalf("execution of %v: changes %+v", part, e.Changes)
		}
	}
	if share := float64(runs) / float64(calls); math.Abs(share-0.2) > 0.02 || len(machines) < 100 {
		t.Fatalf("%d of %d pod calls start executions, of %d machines", runs, calls, len(machines))
	}
}

// A pod's change links to its service account exactly when the record that opened its session is in the log. A
// session that began before the window has no link, and every call falls inside its session.
func TestEKSActorLinks(t *testing.T) {
	evs := workflowRun(t, 40000)
	type opened struct{ account, id, from, to string }
	keys := map[string]opened{}
	for _, e := range evs {
		r := rec(e)
		if p, ok := strings.CutPrefix(str(ident(e), "identityProvider"), "arn:aws:iam::"+e.Account+":oidc-provider/"); ok && strings.HasPrefix(p, "oidc.eks.") {
			resp := sub(r, "responseElements")
			keys[str(sub(resp, "credentials"), "accessKeyId")] = opened{p + ":" + str(resp, "subjectFromWebIdentityToken"),
				str(r, "eventID"), str(r, "eventTime"), str(sub(resp, "credentials"), "expiration")}
			if !strings.HasPrefix(str(ident(e), "userName"), "system:serviceaccount:") || str(resp, "subjectFromWebIdentityToken") != str(ident(e), "userName") {
				t.Fatalf("opening record %v", r)
			}
		}
	}
	linked, unlinked, roles := 0, 0, map[string]bool{}
	for _, e := range evs {
		r := rec(e)
		fed := sub(sub(ident(e), "sessionContext"), "webIdFederationData")
		if !strings.Contains(str(fed, "federatedProvider"), "oidc.eks.") {
			continue
		}
		roles[str(sub(sub(ident(e), "sessionContext"), "sessionIssuer"), "arn")] = true
		o, known := keys[str(ident(e), "accessKeyId")]
		if at := str(r, "eventTime"); known && (at < o.from || at > o.to) {
			t.Fatalf("call at %s outside its session %s to %s", at, o.from, o.to)
		}
		for _, ch := range e.Changes {
			if ch.Kind != sdk.KindWorkload || ch.ActorEntity != o.account || ch.ActorSession != o.id {
				t.Fatalf("%v by key of %+v: change %+v", r["eventName"], o, ch)
			}
			if known {
				linked++
			} else {
				unlinked++
			}
		}
	}
	if linked < 500 || unlinked < 10 || len(roles) != 60 {
		t.Fatalf("%d linked and %d unlinked changes by %d roles", linked, unlinked, len(roles))
	}
}

// Names are unique past the word lists, and which service account is busiest comes from the seed.
func TestPodWorkloadNames(t *testing.T) {
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		workflows(c)
		c.AWS.Baseline.EKS.Workloads, c.AWS.Baseline.EKS.Namespaces = 700, 40
	})
	if err != nil {
		t.Fatal(err)
	}
	c, other := sdk.NewCtx(1, w), sdk.NewCtx(2, w)
	roles, first := map[string]bool{}, podWorkloads(c, prod(c))
	for _, x := range first {
		roles[x.role] = true
	}
	if len(roles) != 700 {
		t.Fatalf("%d roles, want 700", len(roles))
	}
	if slices.Equal(first, podWorkloads(other, prod(c))) {
		t.Fatal("another seed gave the same order")
	}
}

// Pods may change IAM roles when asked to, but never the break-glass role: its use is a scenario of its own.
func TestPodsLeaveBreakGlassAlone(t *testing.T) {
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		workflows(c)
		c.AWS.Baseline.EKS.WriteKinds = []string{"aws_iam_role"}
	})
	if err != nil {
		t.Fatal(err)
	}
	c := sdk.NewCtx(1, w)
	for _, account := range []string{prod(c), staging(c)} {
		rs := podWritable(c, account)
		if len(rs) == 0 {
			t.Fatalf("account %s: no role to change", account)
		}
		for _, r := range rs {
			if !r.Managed {
				t.Errorf("account %s: pods may change %s", account, r.Name)
			}
		}
	}
}
