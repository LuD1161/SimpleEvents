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
	return runOnce(t, workflows, end-6*3600, n)
}

// runOnce is n AWS events from start to end in the world edit makes, each once.
func runOnce(t *testing.T, edit func(*cfg.Config), start float64, n int) []sdk.Ev {
	t.Helper()
	w, err := sdktest.NewWorld(edit)
	if err != nil {
		t.Fatal(err)
	}
	it, err := sdktest.Generate(sdk.NewCtx(1, w), sdktest.Plan{Count: n, Start: start, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}})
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

// nightlyPeak puts an 8x weight on UTC hour 0 of aws.baseline.eks.run_share.
var nightlyPeak = []cfg.HourMultiplier{{Hour: 0, Multiplier: 8}}

// dayRun is 60,000 events over the UTC day before end with workflows on (a light run share, as a busy cluster
// has), edited by more, each once.
func dayRun(t *testing.T, more func(*cfg.Config)) []sdk.Ev {
	t.Helper()
	return runOnce(t, func(c *cfg.Config) {
		workflows(c)
		c.AWS.Baseline.EKS.RunShare, c.AWS.Baseline.EKS.StartedBeforeWindow = 0.05, 0.05
		if more != nil {
			more(c)
		}
	}, end-86400, 60000)
}

// podExecutionsByHour counts, per UTC hour, the pods' calls and the executions among them.
func podExecutionsByHour(evs []sdk.Ev) (calls, runs [24]int) {
	for _, e := range evs {
		fed := sub(sub(ident(e), "sessionContext"), "webIdFederationData")
		if !strings.Contains(str(fed, "federatedProvider"), "oidc.eks.") {
			continue
		}
		h := int(math.Mod(e.TS, 86400) / 3600)
		calls[h]++
		if rec(e)["eventName"] == "StartExecution" {
			runs[h]++
		}
	}
	return calls, runs
}

// Without hour_multipliers run_share is the same every hour; with them the hour's share follows its weight over
// the day's activity-weighted mean, and never passes 1 - write_share.
func TestPodRunShareHourMultipliers(t *testing.T) {
	off, err := sdktest.NewWorld(workflows)
	if err != nil {
		t.Fatal(err)
	}
	c := sdk.NewCtx(1, off)
	for h := range 24 {
		if got := podRunShare(c, end+float64(h)*3600+1); got != 0.2 {
			t.Fatalf("hour %d without hour_multipliers: run share %v, want 0.2", h, got)
		}
	}
	on, err := sdktest.NewWorld(func(cf *cfg.Config) {
		workflows(cf)
		cf.AWS.Baseline.EKS.RunShare, cf.AWS.Baseline.EKS.HourMultipliers = 0.05, nightlyPeak
	})
	if err != nil {
		t.Fatal(err)
	}
	c = sdk.NewCtx(1, on)
	peak, rest := podRunShare(c, end+60), podRunShare(c, end+5*3600)
	if math.Abs(peak/rest-8) > 1e-9 || rest >= 0.05 || peak <= 0.05 {
		t.Fatalf("run share %v at the peak and %v elsewhere, want 8x apart around 0.05", peak, rest)
	}
	// The day's executions stay put: the activity-weighted mean of the hourly shares is run_share.
	var num, den float64
	for i := range 96 {
		ts := end + float64(i)*900
		act := on.Activity(ts)
		num += act * podRunShare(c, ts)
		den += act
	}
	if math.Abs(num/den-0.05) > 1e-9 {
		t.Fatalf("activity-weighted mean run share %v, want 0.05", num/den)
	}
	sharp, err := sdktest.NewWorld(func(cf *cfg.Config) {
		workflows(cf)
		cf.AWS.Baseline.EKS.HourMultipliers = []cfg.HourMultiplier{{Hour: 3, Multiplier: 1000}}
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := podRunShare(sdk.NewCtx(1, sharp), end+3*3600); got != 0.9 {
		t.Fatalf("a very sharp peak gives run share %v, want the cap 1 - write_share = 0.9", got)
	}
}

// A nightly peak on run_share moves the pods' executions into the peak hour and keeps the day's total.
func TestPodRunPeakShiftsExecutions(t *testing.T) {
	_, flat := podExecutionsByHour(dayRun(t, nil))
	calls, peaked := podExecutionsByHour(dayRun(t, func(c *cfg.Config) { c.AWS.Baseline.EKS.HourMultipliers = nightlyPeak }))
	sum := func(xs []int) (s int) {
		for _, x := range xs {
			s += x
		}
		return s
	}
	share := func(h int) float64 { return float64(peaked[h]) / float64(max(calls[h], 1)) }
	var others []float64
	for h := 1; h < 24; h++ {
		others = append(others, share(h))
	}
	slices.Sort(others)
	t.Logf("hour 0 run share %.4f, median hour %.4f; %d executions with the peak, %d without", share(0), others[len(others)/2], sum(peaked[:]), sum(flat[:]))
	if ratio := share(0) / others[len(others)/2]; ratio < 6 || ratio > 10 {
		t.Fatalf("hour 0 run share %.3f is %.1fx the median hour's %.3f, want about 8x", share(0), ratio, others[len(others)/2])
	}
	if a, b := sum(flat[:]), sum(peaked[:]); math.Abs(float64(b-a)) > 0.1*float64(a) {
		t.Fatalf("%d executions a day with the peak, %d without: the day's total should stay about the same", b, a)
	}
}

// untraceable is the share of changes by a role session whose opening record (the one whose
// responseElements.credentials issued the session's access key) is not in evs at or before the change.
func untraceable(evs []sdk.Ev) (bad, changes int) {
	issued := map[string]float64{}
	for _, e := range evs {
		if k := str(sub(sub(rec(e), "responseElements"), "credentials"), "accessKeyId"); k != "" {
			if at, ok := issued[k]; !ok || e.TS < at {
				issued[k] = e.TS
			}
		}
	}
	for _, e := range evs {
		if len(e.Changes) == 0 || str(rec(e), "errorCode") != "" {
			continue
		}
		changes++
		if str(ident(e), "type") != "AssumedRole" {
			continue
		}
		if at, ok := issued[str(ident(e), "accessKeyId")]; !ok || at > e.TS {
			bad++
		}
	}
	return bad, changes
}

// A 8x nightly peak of executions carried by the pods keeps almost every change traceable to the record that
// opened its session: pods open their sessions in the window. The same peak planned on aws.events.start_execution
// falls to Lambda and ECS sessions with no opening record, which is why the peak belongs on run_share.
func TestPodRunPeakStaysTraceable(t *testing.T) {
	bad, n := untraceable(dayRun(t, func(c *cfg.Config) { c.AWS.Baseline.EKS.HourMultipliers = nightlyPeak }))
	t.Logf("peak on run_share: %d of %d changes untraceable", bad, n)
	if n < 1000 || float64(bad) >= 0.01*float64(n) {
		t.Fatalf("%d of %d changes have no traceable session with the peak on run_share, want under 1%%", bad, n)
	}
	planned := func(c *cfg.Config) {
		perDay := 2000.0
		c.AWS.Baseline.EKS.RunShare = 0.005
		c.AWS.Schedule.MaxShare = 0.4
		c.AWS.Events.StartExecution = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay, HourMultipliers: nightlyPeak}}
	}
	bad, n = untraceable(dayRun(t, planned))
	t.Logf("peak on start_execution: %d of %d changes untraceable", bad, n)
	if float64(bad) < 0.05*float64(n) {
		t.Fatalf("only %d of %d changes untraceable with the peak on start_execution: the contrast this test guards is gone", bad, n)
	}
}
