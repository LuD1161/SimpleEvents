package aws

import (
	"io/fs"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	awsschema "github.com/LuD1161/SimpleEvents/sources/aws/schema"
)

// Every call offered for the read mix is a captured, successful, read-only call of the service's own API.
func TestCapturedCallsAreReadOnly(t *testing.T) {
	calls := CapturedCalls()
	if len(calls) < 100 {
		t.Fatalf("only %d captured calls offered", len(calls))
	}
	for _, n := range calls {
		cs := capturedSteps()[n]
		if !cs.step.ReadOnly || cs.step.Error != "" || !strings.HasPrefix(n, hostPrefix(cs.spec.Source)+":") {
			t.Errorf("%s: not a successful read-only call of %s", n, cs.spec.Source)
		}
	}
	for _, want := range []string{"ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ssm:GetParameter"} {
		if !slices.Contains(calls, want) {
			t.Errorf("%s is not offered", want)
		}
	}
}

// Captured calls in aws.baseline.captured take their weight's share of the reads, keep the captured shape (the
// requestParameters keys of the captured step), are read only, and are made by the configured caller.
func TestCapturedReadsInMix(t *testing.T) {
	const n = 20000
	evs := runWorld(t, n, func(c *cfg.Config) {
		total := 0.0
		for _, r := range c.AWS.Baseline.Reads {
			total += r.Weight
		}
		// ECR image pulls by workloads and SSM parameter reads by CI: together as much weight as every catalog read
		c.AWS.Baseline.Captured = []cfg.AWSCaptured{
			{Call: "ecr:BatchGetImage", Weight: total * 0.6, Caller: "workload"},
			{Call: "ssm:GetParametersByPath", Weight: total * 0.3, Caller: "ci"},
			{Call: "ecr:DescribeImages", Weight: total * 0.1, Caller: "person"},
		}
	})
	got := map[string]int{}
	reads := 0
	for _, e := range evs {
		r := rec(e)
		if r["readOnly"] == true && r["eventType"] == "AwsApiCall" {
			reads++
		}
		name := hostPrefix(str0(r, "eventSource")) + ":" + str0(r, "eventName")
		switch name {
		case "ecr:BatchGetImage", "ssm:GetParametersByPath", "ecr:DescribeImages":
		default:
			continue
		}
		got[name]++
		if r["readOnly"] != true || r["errorCode"] != nil {
			t.Fatalf("%s: not a successful read: %v", name, r)
		}
		cs := capturedSteps()[name]
		want, _ := apiValue(cs.step.Params, &apiFill{names: map[string]string{}, ids: map[string]string{}}, sdktest.Ctx(1), "").(map[string]any)
		params, _ := r["requestParameters"].(map[string]any)
		for k := range want {
			if _, ok := params[k]; !ok {
				t.Fatalf("%s: requestParameters lack the captured key %q: %v", name, k, params)
			}
		}
		typ := str0(ident(e), "type")
		arn := str0(ident(e), "arn")
		switch name {
		case "ecr:BatchGetImage": // a Lambda function's or an ECS task's role
			if typ != "AssumedRole" {
				t.Fatalf("workload call by %s %s", typ, arn)
			}
		case "ssm:GetParametersByPath": // the CI role's session
			if !strings.Contains(arn, ":assumed-role/"+sdktest.World().CIRole+"/") {
				t.Fatalf("ci call by %s", arn)
			}
		case "ecr:DescribeImages": // a person's Identity Center session
			if !strings.Contains(arn, "AWSReservedSSO_") {
				t.Fatalf("person call by %s", arn)
			}
		}
	}
	captured := got["ecr:BatchGetImage"] + got["ssm:GetParametersByPath"] + got["ecr:DescribeImages"]
	if reads == 0 || captured == 0 {
		t.Fatalf("no captured reads among %d reads", reads)
	}
	share := float64(got["ecr:BatchGetImage"]) / float64(captured)
	if math.Abs(share-0.6) > 0.05 {
		t.Errorf("ecr:BatchGetImage is %.3f of the captured reads, want 0.6 (%v)", share, got)
	}
	t.Logf("%d events, %d reads, captured %v", len(evs), reads, got)
}

// Validation rejects an unknown or write call, a duplicate, a bad weight and an unknown caller.
func TestCapturedValidation(t *testing.T) {
	base := string(sdktest.DefaultConfigYAML())
	anchor := "\n  baseline:\n"
	if !strings.Contains(base, anchor) {
		t.Fatal("no aws baseline section in the default configuration")
	}
	for name, tc := range map[string]struct{ yaml, want string }{
		"unknown":   {"[{call: ecr:Nothing, weight: 1, caller: ci}]", "not a captured read-only call"},
		"write":     {"[{call: ecr:PutImage, weight: 1, caller: ci}]", "not a captured read-only call"},
		"duplicate": {"[{call: ecr:ListImages, weight: 1, caller: ci}, {call: ecr:ListImages, weight: 1, caller: ci}]", "duplicate"},
		"weight":    {"[{call: ecr:ListImages, weight: -1, caller: ci}]", "must be a number >= 0"},
		"caller":    {"[{call: ecr:ListImages, weight: 1, caller: robot}]", "must be one of person, ci, workload"},
	} {
		y := strings.Replace(base, anchor, anchor+"    captured: "+tc.yaml+"\n", 1)
		err := sdktest.CheckConfig("captured.yaml", []byte(y))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	ok := strings.Replace(base, anchor, anchor+"    captured: [{call: ecr:BatchGetImage, weight: 5, caller: workload}]\n", 1)
	if err := sdktest.CheckConfig("captured.yaml", []byte(ok)); err != nil {
		t.Errorf("valid captured mix rejected: %v", err)
	}
}

// Every captured call, each made by every kind of caller in turn, passes every registered AWS sanity rule.
func TestCapturedReadsPassSanity(t *testing.T) {
	awsRuleSet(t)
	callers := cfg.AWSCapturedCallers
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		c.AWS.Baseline.Captured = nil
		for i, n := range CapturedCalls() {
			c.AWS.Baseline.Captured = append(c.AWS.Baseline.Captured, cfg.AWSCaptured{Call: n, Weight: 1, Caller: callers[i%len(callers)]})
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := sdktest.Plan{Count: 30000, Start: end - 3*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}}
	it, err := sdktest.Generate(sdk.NewCtx(1, w), plan)
	if err != nil {
		t.Fatal(err)
	}
	var evs []sdk.Ev
	for _, e := range it {
		if !e.NoEvent {
			evs = append(evs, *e)
		}
	}
	rs := decode(t, evs)
	if msgs := checkAll(t, sanity.NewEnv(w, end-3*86400, end, false), rs); len(msgs) > 0 {
		t.Fatalf("%d violations, first: %s", len(msgs), strings.Join(msgs[:min(10, len(msgs))], "\n"))
	}
	seen := map[string]bool{}
	for _, e := range evs {
		r := rec(e)
		seen[hostPrefix(str0(r, "eventSource"))+":"+str0(r, "eventName")] = true
	}
	missing := 0
	for _, n := range CapturedCalls() {
		if !seen[n] {
			missing++
		}
	}
	if missing > len(CapturedCalls())/10 {
		t.Errorf("%d of %d captured calls never emitted", missing, len(CapturedCalls()))
	}
}

// A scenario file's captured actions render their captured shape with the file's actor, and pass every AWS
// sanity rule.
func TestCapturedScenarioActions(t *testing.T) {
	awsRuleSet(t)
	const p = "../../internal/cli/testdata/scenariofiles/captured_reads.scenario.yaml"
	cp, err := sdk.CompileScenarioFile(p, map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	evs := sdk.GenerateIncident(sdktest.Ctx(5), sc, end-30*86400, sc.Name+"-1")
	got := map[string]string{}
	for _, e := range evs {
		r := rec(e)
		got[hostPrefix(str0(r, "eventSource"))+":"+str0(r, "eventName")] = str0(ident(e), "type")
	}
	want := map[string]string{"ecr:DescribeImages": "AssumedRole", "ssm:GetParametersByPath": "AssumedRole", "ecr:BatchGetImage": "IAMUser"}
	for call, typ := range want {
		if got[call] != typ {
			t.Errorf("%s by %q, want %s (%v)", call, got[call], typ, got)
		}
	}
	if msgs := checkAll(t, sanity.NewEnv(sdktest.World(), end-31*86400, end, false), decode(t, evs)); len(msgs) > 0 {
		t.Fatalf("%d violations, first: %s", len(msgs), strings.Join(msgs[:min(5, len(msgs))], "\n"))
	}
	if _, ok := capturedAction("aws.ssm.GetParameter"); ok {
		t.Error("the schema's own aws.ssm.GetParameter is taken for a captured action")
	}
}

// CallUses names each call's uses: a catalog read, a captured read and a captured write.
func TestCallUses(t *testing.T) {
	uses := map[string]CallUse{}
	for _, u := range CallUses() {
		uses[u.Call] = u
	}
	if u := uses["ec2:DescribeInstances"]; u.Mix != "reads" || u.Scenario == "" {
		t.Errorf("ec2:DescribeInstances: %+v", u)
	}
	if u := uses["ecr:BatchGetImage"]; u.Mix != "captured" || u.Scenario != "aws.ecr.BatchGetImage" || !u.Coverage {
		t.Errorf("ecr:BatchGetImage: %+v", u)
	}
	if u := uses["ecr:PutImage"]; u.Mix != "" || u.Scenario != "" || !u.Coverage {
		t.Errorf("ecr:PutImage: %+v", u)
	}
	if u := uses["lambda:ListFunctions20150331"]; u.Scenario == "" {
		t.Errorf("lambda:ListFunctions20150331 has no scenario action: %+v", u)
	}
}
