package aws

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Every successful AWS write carries its timeline truth (hub ADR-0002: every successful change is a row): four
// weeks of routine traffic with every AWS scenario and change story, so deploys, hand changes, scale-outs,
// lookalikes and planted writes all occur. The exceptions are the calls in truthExempt, each with its reason, and
// the API coverage runs' writes, which are not covered yet. A write that is neither is a missing row.
func TestEveryAWSWriteHasTruth(t *testing.T) { everyWriteHasTruth(t, sdktest.Ctx(5)) }

// The large-company preset (bulk resources, workload roles, EKS pods) keeps every write in the answer key. Its
// machine writes are off here: at this few events a day they would leave no slot for the week's rarer changes
// (TestLargeCompanyShape has them).
func TestEveryAWSWriteHasTruthLargeCompany(t *testing.T) {
	w, err := sdktest.LargeCompanyWorld(func(c *cfg.Config) {
		c.AWS.Events.MachineNoise, c.AWS.Events.StartExecution = nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c := sdktest.Ctx(5)
	c.World = w
	everyWriteHasTruth(t, c)
}

func everyWriteHasTruth(t *testing.T, c *sdk.Ctx) {
	t.Helper()
	plan := sdktest.Plan{Count: 200000, Start: end - 28*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}},
		Scenarios: append(sdktest.Selectable(map[string]bool{"aws": true}), optIn()...), PerScenario: 2}
	it, err := sdktest.Generate(c, plan)
	if err != nil {
		t.Fatal(err)
	}
	missing := map[string]int{}
	covered := map[string]int{}
	kinds := map[string]bool{}
	for _, e := range it {
		if e.NoEvent || e.Source != Kind || e.Label.Write == nil || !*e.Label.Write || e.Label.Lookalike == "api_run" {
			continue
		}
		name := rec(*e)["eventName"].(string)
		if _, ok := truthExempt[name]; ok {
			continue
		}
		if len(e.Changes) == 0 {
			missing[name]++
			continue
		}
		covered[name]++
		for _, ch := range e.Changes {
			if ch.Entity == "" || ch.Subject == "" || !slices.Contains([]string{"create", "update", "delete"}, ch.Action) {
				t.Errorf("%s: incomplete change %+v", name, ch)
			}
			if ch.Kind != "" {
				kinds[ch.Kind] = true
			}
		}
	}
	if len(missing) > 0 {
		t.Errorf("successful writes without timeline truth (add them to awsWrites, or to truthExempt with the reason): %v", missing)
	}
	for _, name := range []string{"RunInstances", "AuthorizeSecurityGroupIngress", "PutBucketTagging", "PutParameter", "UpdateFunctionCode20150331v2",
		"CreateTrail", "StopLogging", "DeleteTrail", "CreateUser", "AttachUserPolicy", "CreateAccessKey", "AttachRolePolicy"} {
		if covered[name] == 0 {
			t.Errorf("no %s with truth in the run: the check no longer reaches it", name)
		}
	}
	for _, k := range []string{sdk.KindDeploy, sdk.KindHandChange, sdk.KindScaleOut} {
		if !kinds[k] {
			t.Errorf("no change of kind %s in the run", k)
		}
	}
}

// The table's derivations, call by call: the entity each write names, its verb and path, and the lifetime it
// belongs to (a create starts one, a delete ends it, an entity the run never created began before the window).
func TestAutoChanges(t *testing.T) {
	c := sdktest.Ctx(1)
	a := &Actor{Identity: map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/ci/run"},
		Attribution: sdk.Attribution{Kind: "repo", Value: "example/app@refs/heads/main"}}
	person := &Actor{Identity: map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin/ana@example.com"},
		Attribution: sdk.Attribution{Kind: "person", Value: "ana@example.com"}}
	trail := "arn:aws:cloudtrail:us-east-1:111111111111:trail/alerting-test"
	cases := []struct {
		name     string
		actor    *Actor
		k        Call
		entity   string
		subject  string
		action   string
		paths    []string
		lifetime string // "new" for a fresh id: lifetime, else the exact token
		kind     string
	}{
		{"trail create", a, Call{Source: "cloudtrail.amazonaws.com", Name: "CreateTrail", Region: "us-east-1", Account: "111111111111",
			Params: map[string]any{"name": "alerting-test"}}, "aws:" + trail, trail, "create", nil, "new", sdk.KindDeploy},
		{"trail stop", a, Call{Source: "cloudtrail.amazonaws.com", Name: "StopLogging", Region: "us-east-1", Account: "111111111111",
			Params: map[string]any{"name": trail}}, "aws:" + trail, trail, "update", []string{"isLogging"}, "same", sdk.KindDeploy},
		{"trail delete", a, Call{Source: "cloudtrail.amazonaws.com", Name: "DeleteTrail", Region: "us-east-1", Account: "111111111111",
			Params: map[string]any{"name": trail}}, "aws:" + trail, trail, "delete", nil, "same", sdk.KindDeploy},
		{"trail after delete", a, Call{Source: "cloudtrail.amazonaws.com", Name: "StartLogging", Region: "us-east-1", Account: "111111111111",
			Params: map[string]any{"name": trail}}, "aws:" + trail, trail, "update", []string{"isLogging"}, sdk.LifetimePreWindow, sdk.KindDeploy},
		{"role without path in the entity", person, Call{Source: "iam.amazonaws.com", Name: "AttachRolePolicy", Account: "111111111111",
			Res:    &sdk.Resource{Kind: "aws_iam_role", Name: "app", ARN: "arn:aws:iam::111111111111:role/service/app"},
			Params: map[string]any{"roleName": "app", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}},
			"aws:arn:aws:iam::111111111111:role/app", "arn:aws:iam::111111111111:role/service/app", "update", []string{"attachedPolicies"}, sdk.LifetimePreWindow, sdk.KindHandChange},
		{"function configuration paths", a, Call{Source: "lambda.amazonaws.com", Name: "UpdateFunctionConfiguration20150331v2", Account: "111111111111",
			Res:    &sdk.Resource{Kind: "aws_lambda_function", ARN: "arn:aws:lambda:us-east-1:111111111111:function:f"},
			Params: map[string]any{"functionName": "f", "timeout": 30, "memorySize": 512}},
			"aws:arn:aws:lambda:us-east-1:111111111111:function:f", "arn:aws:lambda:us-east-1:111111111111:function:f", "update", []string{"memorySize", "timeout"}, sdk.LifetimePreWindow, sdk.KindDeploy},
		{"bucket by name", a, Call{Source: s3Source, Name: "PutBucketVersioning", Account: "111111111111", Params: map[string]any{"bucketName": "b"}},
			"aws:arn:aws:s3:::b", "arn:aws:s3:::b", "update", []string{"VersioningConfiguration"}, sdk.LifetimePreWindow, sdk.KindDeploy},
		{"user", a, Call{Source: "iam.amazonaws.com", Name: "CreateUser", Account: "111111111111", Params: map[string]any{"userName": "svc"}},
			"aws:arn:aws:iam::111111111111:user/svc", "arn:aws:iam::111111111111:user/svc", "create", nil, "new", sdk.KindDeploy},
		{"execution start", a, Call{Source: "states.amazonaws.com", Name: "StartExecution", Region: "us-east-1", Account: "111111111111",
			Params:   map[string]any{"stateMachineArn": "arn:aws:states:us-east-1:111111111111:stateMachine:orders", "name": "run-1", "input": "{}"},
			Response: map[string]any{"executionArn": "arn:aws:states:us-east-1:111111111111:execution:orders:run-1", "startDate": "2026-01-01T00:00:00Z"}},
			"aws:arn:aws:states:us-east-1:111111111111:stateMachine:orders", "arn:aws:states:us-east-1:111111111111:stateMachine:orders", "update", []string{"executions"}, sdk.LifetimePreWindow, sdk.KindDeploy},
		{"execution of an alias", a, Call{Source: "states.amazonaws.com", Name: "StartExecution", Region: "us-east-1", Account: "111111111111",
			Params:   map[string]any{"stateMachineArn": "arn:aws:states:us-east-1:111111111111:stateMachine:orders:live", "name": "run-2", "input": "{}"},
			Response: map[string]any{"executionArn": "arn:aws:states:us-east-1:111111111111:execution:orders:run-2", "startDate": "2026-01-01T00:00:00Z"}},
			"aws:arn:aws:states:us-east-1:111111111111:stateMachine:orders", "arn:aws:states:us-east-1:111111111111:stateMachine:orders", "update", []string{"executions"}, sdk.LifetimePreWindow, sdk.KindDeploy},
	}
	var last string
	for _, tc := range cases {
		chs := autoChanges(c, tc.actor, &tc.k, "ev-"+tc.name)
		if len(chs) != 1 {
			t.Fatalf("%s: %d changes", tc.name, len(chs))
		}
		ch := chs[0]
		var paths []string
		for _, p := range ch.Paths {
			paths = append(paths, p.Path)
		}
		sort.Strings(paths)
		if ch.Entity != tc.entity || ch.Subject != tc.subject || ch.Action != tc.action || !slices.Equal(paths, tc.paths) || ch.Kind != tc.kind {
			t.Errorf("%s: got %+v", tc.name, ch)
		}
		switch tc.lifetime {
		case "new":
			if !strings.HasPrefix(ch.Lifetime, sdk.LifetimeByID) {
				t.Errorf("%s: lifetime %q, want a new id: lifetime", tc.name, ch.Lifetime)
			}
		case "same":
			if ch.Lifetime != last {
				t.Errorf("%s: lifetime %q, want the create's %q", tc.name, ch.Lifetime, last)
			}
		default:
			if ch.Lifetime != tc.lifetime {
				t.Errorf("%s: lifetime %q, want %q", tc.name, ch.Lifetime, tc.lifetime)
			}
		}
		last = ch.Lifetime
		if tc.actor == person && ch.ActorEntity != sdk.PersonKey("ana@example.com") {
			t.Errorf("%s: actor entity %q", tc.name, ch.ActorEntity)
		}
	}
	// a write the table does not know, and an exempt one, carry no truth; an API run's write is left out
	if chs := autoChanges(c, a, &Call{Name: "SharedSnapshotVolumeCreated"}, "x"); chs != nil {
		t.Errorf("exempt call: %+v", chs)
	}
	// a CreateTags or DeleteTags on several resources writes one change per resource: the call's resource keeps
	// its ARN, the others are keyed by their id prefix; an id of another kind is left out
	for _, name := range []string{"CreateTags", "DeleteTags"} {
		k := Call{Source: "ec2.amazonaws.com", Name: name, Region: "us-east-1", Account: "111111111111",
			Res: &sdk.Resource{Kind: "aws_security_group", Name: "sg-0a1b", ARN: "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0a1b"},
			Params: map[string]any{"resourcesSet": map[string]any{"items": []any{
				map[string]any{"resourceId": "sg-0a1b"}, map[string]any{"resourceId": "i-0c2d"},
				map[string]any{"resourceId": "vpc-0e3f"}, map[string]any{"resourceId": "rtb-0123"}}}}}
		var got []string
		for _, ch := range autoChanges(c, a, &k, "ev-tags-"+name) {
			got = append(got, ch.Entity)
		}
		want := []string{"aws:arn:aws:ec2:us-east-1:111111111111:security-group/sg-0a1b", "aws:arn:aws:ec2:us-east-1:111111111111:instance/i-0c2d",
			"aws:arn:aws:ec2:us-east-1:111111111111:vpc/vpc-0e3f"}
		if !slices.Equal(got, want) {
			t.Errorf("%s entities %v, want %v", name, got, want)
		}
	}
	// the path names the inline policy, so each policy keeps its own before and after: a Put sets that policy's
	// document (op set, written as no op), a Delete removes it
	for name, op := range map[string]string{"PutRolePolicy": "", "DeleteRolePolicy": "remove", "PutUserPolicy": ""} {
		if w, ok := awsWrites[name]; !ok || w.path != "inlinePolicies" || w.op != op {
			t.Errorf("%s: %+v, want inlinePolicies op %q", name, w, op)
		}
		params := map[string]any{"roleName": "app", "userName": "app", "policyName": "s3-read"}
		chs := autoChanges(c, a, &Call{Name: name, Account: "111111111111", Params: params}, "ip-"+name)
		if len(chs) != 1 || len(chs[0].Paths) != 1 || chs[0].Paths[0].Path != "inlinePolicies/s3-read" || chs[0].Paths[0].Op != op {
			t.Errorf("%s paths: %+v", name, chs)
		}
	}
	if got := inlinePolicyPath(&Call{Params: map[string]any{}}); !slices.Equal(got, []string{"inlinePolicies"}) {
		t.Errorf("inlinePolicyPath without a name: %v", got)
	}
	// RunInstances names its instances from the response; an Auto Scaling launch is a scale-out
	asg := &Actor{Identity: map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/AWSServiceRoleForAutoScaling/AutoScaling"},
		Attribution: sdk.Attribution{Kind: "aws_service", Value: "autoscaling.amazonaws.com"}}
	chs := autoChanges(c, asg, &Call{Name: "RunInstances", Region: "us-east-1", Account: "111111111111",
		Response: map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"instanceId": "i-1"}, map[string]any{"instanceId": "i-2"}}}}}, "ri")
	if len(chs) != 2 || chs[1].Entity != "aws:arn:aws:ec2:us-east-1:111111111111:instance/i-2" || chs[0].Kind != sdk.KindScaleOut || chs[0].Action != "create" {
		t.Errorf("RunInstances: %+v", chs)
	}
	// a service event: typeless identity, named by invokedBy
	e := ec2ServiceEventOf(c, end, "111111111111", "us-east-1", "AutomatedDefaultVpcCreation")
	if len(e.Changes) != 1 || e.Changes[0].Action != "create" || e.Changes[0].ActorRaw != "ec2.amazonaws.com" || e.Changes[0].Kind != sdk.KindServiceEvent ||
		!strings.Contains(e.Changes[0].Entity, ":vpc/vpc-") {
		t.Errorf("AutomatedDefaultVpcCreation: %+v", e.Changes)
	}
	if e := ec2ServiceEventOf(c, end, "111111111111", "us-east-1", "SharedSnapshotVolumeCreated"); e.Changes != nil {
		t.Errorf("SharedSnapshotVolumeCreated: %+v", e.Changes)
	}
	// access keys: a key this run created keeps its id lifetime; one it never created began before the window
	created := autoChanges(c, a, &Call{Name: "CreateAccessKey", Account: "111111111111", Params: map[string]any{"userName": "svc"},
		Response: map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAEXAMPLE000000001"}}}, "k1")
	upd := autoChanges(c, a, &Call{Name: "UpdateAccessKey", Account: "111111111111",
		Params: map[string]any{"userName": "svc", "accessKeyId": "AKIAEXAMPLE000000001", "status": "Inactive"}}, "k2")
	old := autoChanges(c, a, &Call{Name: "DeleteAccessKey", Account: "111111111111",
		Params: map[string]any{"userName": "svc", "accessKeyId": "AKIAEXAMPLE000000009"}}, "k3")
	if created[0].Lifetime != sdk.LifetimeByID+"AKIAEXAMPLE000000001" || upd[0].Lifetime != created[0].Lifetime || upd[0].Paths[0].After != "Inactive" ||
		old[0].Lifetime != sdk.LifetimePreWindow || old[0].Action != "delete" {
		t.Errorf("access keys: %+v %+v %+v", created, upd, old)
	}
	if chs := autoChanges(c, a, &Call{Name: "UpdateAccessKey", Params: map[string]any{}}, "k4"); chs != nil {
		t.Errorf("a key call with no key id: %+v", chs)
	}
	if chs := autoChanges(c, a, &Call{Name: "PutBucketPolicy"}, "nobucket"); chs != nil {
		t.Errorf("a bucket call naming no bucket: %+v", chs)
	}
	// a key's owner: the root user's own key, an IAM user's own key, and a later call that names no user
	root := &Actor{Identity: map[string]any{"type": "Root", "arn": "arn:aws:iam::111111111111:root"}}
	rk := autoChanges(c, root, &Call{Name: "CreateAccessKey", Account: "111111111111",
		Response: map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAEXAMPLE000000002"}}}, "r1")
	self := &Actor{Identity: map[string]any{"type": "IAMUser", "userName": "dev", "arn": "arn:aws:iam::111111111111:user/dev"}}
	sk := autoChanges(c, self, &Call{Name: "CreateAccessKey", Account: "111111111111",
		Response: map[string]any{"accessKey": map[string]any{"accessKeyId": "AKIAEXAMPLE000000003"}}}, "s1")
	later := autoChanges(c, a, &Call{Name: "DeleteAccessKey", Account: "111111111111", Params: map[string]any{"accessKeyId": "AKIAEXAMPLE000000003"}}, "s2")
	if !slices.Equal(rk[0].Related, []string{"arn:aws:iam::111111111111:root"}) || !slices.Equal(sk[0].Related, []string{"arn:aws:iam::111111111111:user/dev"}) ||
		!slices.Equal(later[0].Related, sk[0].Related) || later[0].Lifetime != sk[0].Lifetime {
		t.Errorf("key owners: %+v %+v %+v", rk, sk, later)
	}
}
