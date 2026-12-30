package aws

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// noiseWorld is the default world with every kind of machine noise planned, a copy so the shared default is
// left as it is. The instance profile's role is the Lambda role (an iam_roles entry of every account); each
// account gets two ECR repositories managed in Terraform and one that is not, the managed ones in two Regions,
// and prod an instance in eu-west-1 as well.
func noiseWorld() *sdk.World {
	// A fresh world, not a copy of the shared default: copying it would race with tests that draw from it.
	fresh, err := sdktest.NewWorld(nil)
	if err != nil {
		panic(err)
	}
	w := fresh
	a := *w.AWS
	perDay := 24.0
	a.Events.MachineNoise = &cfg.AWSMachineNoise{
		SSMHeartbeat: &cfg.SSMHeartbeat{Rate: cfg.Rate{PerDay: &perDay}, InstanceRole: a.Baseline.Workloads.LambdaRole},
		ECRPush:      &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}},
	}
	w.AWS = &a
	w.Resources = slices.Clone(w.Resources)
	for _, acct := range []string{w.AWSProd, w.AWSStaging} {
		for _, rp := range []struct {
			name, region string
			managed      bool
		}{{"app", "us-east-1", true}, {"worker", "eu-west-1", true}, {"scratch", "us-west-2", false}} {
			w.Resources = append(w.Resources, sdk.Resource{Kind: "aws_ecr_repository", Name: rp.name, Region: rp.region, Account: acct,
				ARN: "arn:aws:ecr:" + rp.region + ":" + acct + ":repository/" + rp.name, Managed: rp.managed, TFName: map[bool]string{true: rp.name}[rp.managed]})
		}
	}
	w.Resources = append(w.Resources, sdk.Resource{Kind: "aws_instance", Name: "i-0eu00000000000001", Region: "eu-west-1", Account: w.AWSProd,
		ARN: "arn:aws:ec2:eu-west-1:" + w.AWSProd + ":instance/i-0eu00000000000001"})
	return w
}

// noiseSpecOf is the planned spec of a kind, failing the test when it is not planned.
func noiseSpecOf(t *testing.T, w *sdk.World, kind string) cadence.Spec {
	t.Helper()
	for _, sp := range plan(w) {
		if sp.Kind == "events.machine_noise."+kind {
			return sp
		}
	}
	t.Fatalf("events.machine_noise.%s is not planned", kind)
	return cadence.Spec{}
}

// noiseRecords drives one replay of a planned kind to its end, a slot every twelve seconds after the gap the
// sequence asks for, and returns its events. seed draws the replay's resource.
func noiseRecords(t *testing.T, w *sdk.World, kind string, unit int, seed uint64) []sdk.Ev {
	t.Helper()
	sp := noiseSpecOf(t, w, kind)
	seq := sp.Make(rand.New(rand.NewPCG(seed, 2)), apiSweepStart, unit)
	c := sdktest.Ctx(int64(seed))
	ts := float64(apiSweepStart)
	var out []sdk.Ev
	for range 1000 {
		e, gap, done := seq.Next(c, ts)
		if e.Record != nil {
			out = append(out, e)
		}
		if done {
			return out
		}
		ts += gap + 12
	}
	t.Fatalf("%s never ended", kind)
	return nil
}

// worldHas says whether the world has a resource of kind named name in account, and its Region.
func worldHas(w *sdk.World, kind, account, name string) (sdk.Resource, bool) {
	for _, r := range w.Resources {
		if r.Kind == kind && r.Account == account && r.Name == name {
			return r, true
		}
	}
	return sdk.Resource{}, false
}

// The default configuration plans no machine noise, so its output is the same as before the key existed.
func TestMachineNoiseOffByDefault(t *testing.T) {
	t.Parallel()
	if sdktest.World().AWS.Events.MachineNoise != nil {
		t.Fatal("the default configuration plans machine noise")
	}
	for _, sp := range plan(sdktest.World()) {
		if strings.HasPrefix(sp.Kind, "events.machine_noise.") {
			t.Errorf("%s planned by default", sp.Kind)
		}
	}
}

// An SSM heartbeat burst is the capture's heartbeats alone, by one of the account's own instances, in the
// instance profile role's session named by the instance id, in the instance's Region: no CI session, no other
// call. Host name, Availability Zone and its id agree with that Region, across the instances drawn.
func TestMachineNoiseSSMHeartbeat(t *testing.T) {
	t.Parallel()
	w := noiseWorld()
	role := w.AWS.Events.MachineNoise.SSMHeartbeat.InstanceRole
	if sp := noiseSpecOf(t, w, "ssm_heartbeat"); sp.Units != 2 {
		t.Fatalf("%d units, want one per account with instances", sp.Units)
	}
	regions := map[string]bool{}
	for seed := uint64(1); seed <= 40; seed++ {
		unit := int(seed % 2)
		account := []string{w.AWSProd, w.AWSStaging}[unit]
		evs := noiseRecords(t, w, "ssm_heartbeat", unit, seed)
		if want := len(ssmHeartbeats(apiSpecSet()["ssm"])); len(evs) != want || want == 0 {
			t.Fatalf("%d records, want the capture's %d heartbeats", len(evs), want)
		}
		var instance string
		for i, e := range evs {
			r, p := rec(e), sub(rec(e), "requestParameters")
			if str(r, "eventName") != "UpdateInstanceInformation" || str(r, "eventSource") != "ssm.amazonaws.com" {
				t.Fatalf("record %d: %s %s", i, str(r, "eventSource"), str(r, "eventName"))
			}
			if instance == "" {
				instance = str(p, "instanceId")
			}
			res, ok := worldHas(w, "aws_instance", account, str(p, "instanceId"))
			if !ok || str(p, "instanceId") != instance {
				t.Fatalf("record %d: instance %q is not one of the %s account's, or not the burst's %q", i, str(p, "instanceId"), account, instance)
			}
			region := str(r, "awsRegion")
			regions[region] = true
			if region != res.Region || str(r, "recipientAccountId") != account {
				t.Errorf("record %d: %s in %s, want the instance's %s in %s", i, region, str(r, "recipientAccountId"), res.Region, account)
			}
			if want := "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + instance; str(sub(r, "userIdentity"), "arn") != want {
				t.Errorf("record %d: userIdentity.arn %q, want %q", i, str(sub(r, "userIdentity"), "arn"), want)
			}
			if az, ok := p["availabilityZone"]; ok {
				suffix := ".ec2.internal"
				if region != "us-east-1" {
					suffix = "." + region + ".compute.internal"
				}
				if az != region+"a" || str(p, "availabilityZoneId") != azID(region, 1) || !strings.HasSuffix(str(p, "computerName"), suffix) {
					t.Errorf("record %d in %s: zone %v, zone id %q, host %q", i, region, az, str(p, "availabilityZoneId"), str(p, "computerName"))
				}
			}
			if e.Label.Write == nil || !*e.Label.Write || len(e.Changes) != 0 {
				t.Errorf("record %d: a successful write without a row (exempt): write=%v changes=%d", i, e.Label.Write, len(e.Changes))
			}
		}
	}
	if !regions["us-east-1"] || !regions["eu-west-1"] {
		t.Errorf("the bursts drawn ran in %v, want the instances' Regions us-east-1 and eu-west-1", regions)
	}
	if _, ok := truthExempt["UpdateInstanceInformation"]; !ok {
		t.Error("UpdateInstanceInformation is not exempt from the answer key")
	}
}

// Availability Zone ids and host names follow the Region.
func TestNoiseRegionNames(t *testing.T) {
	t.Parallel()
	for region, want := range map[string]string{"us-east-1": "use1-az1", "us-west-2": "usw2-az1", "eu-west-1": "euw1-az1",
		"eu-central-1": "euc1-az1", "ap-northeast-1": "apne1-az1", "ap-southeast-2": "apse2-az1", "sa-east-1": "sae1-az1"} {
		if got := azID(region, 1); got != want {
			t.Errorf("azID(%s) = %s, want %s", region, got, want)
		}
	}
	c := sdktest.Ctx(1)
	if h := ec2HostName(c, sdk.Resource{Name: "i-1", Region: "us-east-1"}); !strings.HasPrefix(h, "ip-172-31-") || !strings.HasSuffix(h, ".ec2.internal") {
		t.Errorf("us-east-1 host %q", h)
	}
	if h := ec2HostName(c, sdk.Resource{Name: "i-1", Region: "eu-west-1"}); !strings.HasSuffix(h, ".eu-west-1.compute.internal") {
		t.Errorf("eu-west-1 host %q", h)
	}
}

// An image push opens with the CI job's OIDC session and ends with PutImage, to one of the account's ECR
// repositories managed in Terraform, in its Region. PutImage's row points the push's tag at the digest the
// response names, on that repository; tags differ from push to push. Every other write of the push is exempt.
func TestMachineNoiseECRPush(t *testing.T) {
	t.Parallel()
	w := noiseWorld()
	tags, repos := map[string]bool{}, map[string]bool{}
	for seed := uint64(1); seed <= 12; seed++ {
		unit := int(seed % 2)
		account := []string{w.AWSProd, w.AWSStaging}[unit]
		evs := noiseRecords(t, w, "ecr_push", unit, seed)
		if len(evs) < 3 {
			t.Fatalf("%d records", len(evs))
		}
		if r := rec(evs[0]); str(r, "eventName") != "AssumeRoleWithWebIdentity" {
			t.Fatalf("first record %s, want the CI job's OIDC session", str(r, "eventName"))
		}
		last := rec(evs[len(evs)-1])
		if str(last, "eventName") != "PutImage" {
			t.Fatalf("last record %s, want PutImage", str(last, "eventName"))
		}
		layers := 0
		for i, e := range evs[1:] {
			r := rec(e)
			name := str(r, "eventName")
			if str(r, "eventSource") != "ecr.amazonaws.com" || str(r, "recipientAccountId") != account {
				t.Fatalf("record %d: %s %s in %s", i+1, str(r, "eventSource"), name, str(r, "recipientAccountId"))
			}
			if repo := str(sub(r, "requestParameters"), "repositoryName"); repo != "" {
				res, ok := worldHas(w, "aws_ecr_repository", account, repo)
				if !ok || !res.Managed || res.Region != str(r, "awsRegion") {
					t.Fatalf("record %d: %s to repository %q in %s, not a managed repository of the %s account in that Region", i+1, name, repo, str(r, "awsRegion"), account)
				}
				repos[repo] = true
			}
			if name == "InitiateLayerUpload" {
				layers++
			}
			if e.Label.Write == nil || !*e.Label.Write {
				continue
			}
			if _, ok := truthExempt[name]; ok {
				if len(e.Changes) != 0 {
					t.Errorf("record %d: exempt %s has %d rows", i+1, name, len(e.Changes))
				}
				continue
			}
			if name != "PutImage" || len(e.Changes) != 1 {
				t.Fatalf("record %d: %s with %d rows", i+1, name, len(e.Changes))
			}
			ch := e.Changes[0]
			tag := str(sub(r, "requestParameters"), "imageTag")
			tags[tag] = true
			digest := str(sub(sub(sub(r, "responseElements"), "image"), "imageId"), "imageDigest")
			res, _ := worldHas(w, "aws_ecr_repository", account, str(sub(r, "requestParameters"), "repositoryName"))
			if ch.Action != "update" || ch.Entity != "aws:"+res.ARN || len(ch.Paths) != 1 || len(tag) != 7 ||
				ch.Paths[0].Path != "imageTags/"+tag || ch.Paths[0].After != digest || digest == "" || !ch.Paths[0].Known {
				t.Errorf("PutImage row %+v, want imageTags/%s set to %s on %s", ch, tag, digest, res.ARN)
			}
		}
		if layers == 0 {
			t.Error("the push uploads no layer")
		}
	}
	if len(tags) < 10 {
		t.Errorf("12 pushes carried %d distinct tags: %v", len(tags), tags)
	}
	if repos["scratch"] || !repos["app"] || !repos["worker"] {
		t.Errorf("pushes went to %v, want the managed app and worker only", repos)
	}
}

// An account with no resource to replay against has no stream: the replay never invents one.
func TestMachineNoiseNeedsWorldResources(t *testing.T) {
	t.Parallel()
	w := noiseWorld()
	var kept []sdk.Resource
	for _, r := range w.Resources {
		if r.Kind == "aws_ecr_repository" && r.Account == w.AWSStaging {
			continue
		}
		kept = append(kept, r)
	}
	w.Resources = kept
	if sp := noiseSpecOf(t, w, "ecr_push"); sp.Units != 1 {
		t.Errorf("ecr_push has %d streams, want prod's only", sp.Units)
	}
	n := *w.AWS.Events.MachineNoise
	h := *n.SSMHeartbeat
	h.InstanceRole = "no-such-role"
	n.SSMHeartbeat = &h
	a := *w.AWS
	a.Events.MachineNoise = &n
	w.AWS = &a
	for _, sp := range plan(w) {
		if sp.Kind == "events.machine_noise.ssm_heartbeat" {
			t.Errorf("heartbeats planned with an instance role no account has")
		}
	}
}

// An untagged push adds an image to the repository without moving a tag.
func TestPutImageUntagged(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(1)
	a := &Actor{Kind: "ci", Identity: map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/ci/job"}}
	arn := "arn:aws:ecr:us-east-1:111111111111:repository/app"
	k := Call{Name: "PutImage", Account: "111111111111", Region: "us-east-1", Params: map[string]any{"repositoryName": "app"},
		Resources: []any{map[string]any{"ARN": arn}},
		Response:  map[string]any{"image": map[string]any{"imageId": map[string]any{"imageDigest": "sha256:00"}}}}
	chs := autoChanges(c, a, &k, "untagged")
	if len(chs) != 1 || chs[0].Entity != "aws:"+arn || len(chs[0].Paths) != 1 {
		t.Fatalf("rows %+v", chs)
	}
	if p := chs[0].Paths[0]; p.Path != "images" || p.Op != "add" || p.After != "sha256:00" {
		t.Errorf("path %+v, want images added with the digest", p)
	}
}

// A kind whose capture lacks its records plans nothing rather than inventing them.
func TestMachineNoiseNeedsCapture(t *testing.T) {
	t.Parallel()
	empty := &apispec.Spec{}
	if got := ecrPush(empty); got != nil {
		t.Errorf("a capture without a push gave %d calls", len(got))
	}
	if got := ssmHeartbeats(empty); got != nil {
		t.Errorf("a capture without heartbeats gave %d calls", len(got))
	}
	unfinished := &apispec.Spec{Calls: []apispec.Call{{Step: apispec.Step{Op: "InitiateLayerUpload"}}}}
	if got := ecrPush(unfinished); got != nil {
		t.Errorf("a push with no PutImage gave %d calls", len(got))
	}
}

// The SSM Agent's compliance report and patch-snapshot request, and AWS Config's rule evaluation, run against
// the account's instance or bucket as that agent or service (never a CI job); each changes no configuration, so
// the answer key exempts it.
func TestMachineNoiseAgentAndServiceReports(t *testing.T) {
	t.Parallel()
	fresh, err := sdktest.NewWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := fresh
	a := *w.AWS
	perDay := 24.0
	role := a.Baseline.Workloads.LambdaRole
	a.Events.MachineNoise = &cfg.AWSMachineNoise{
		SSMCompliance:     &cfg.SSMHeartbeat{Rate: cfg.Rate{PerDay: &perDay}, InstanceRole: role},
		SSMPatchSnapshot:  &cfg.SSMHeartbeat{Rate: cfg.Rate{PerDay: &perDay}, InstanceRole: role},
		ConfigEvaluations: &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}},
	}
	w.AWS = &a
	w.Resources = slices.Clone(w.Resources)
	for _, acct := range []string{w.AWSProd, w.AWSStaging} {
		w.Resources = append(w.Resources,
			sdk.Resource{Kind: "aws_instance", Name: "i-0a" + acct[4:8] + "0000000000001", Region: "us-east-1", Account: acct,
				ARN: "arn:aws:ec2:us-east-1:" + acct + ":instance/i-0a" + acct[4:8] + "0000000000001"},
			sdk.Resource{Kind: "aws_s3_bucket", Name: "bucket-" + acct[4:8], Region: "us-east-1", Account: acct,
				ARN: "arn:aws:s3:::bucket-" + acct[4:8], Managed: true})
	}
	for _, kind := range []string{"ssm_compliance", "ssm_patch_snapshot", "config_evaluations"} {
		if sp := noiseSpecOf(t, w, kind); sp.Units != 2 {
			t.Errorf("%s: %d units, want one per account with its resource", kind, sp.Units)
		}
	}
	seen := map[string]int{}
	for _, kind := range []string{"ssm_compliance", "ssm_patch_snapshot", "config_evaluations"} {
		for seed := uint64(1); seed <= 8; seed++ {
			unit := int(seed % 2)
			account := []string{w.AWSProd, w.AWSStaging}[unit]
			evs := noiseRecords(t, w, kind, unit, seed)
			if len(evs) != 1 {
				t.Fatalf("%s: %d records, want 1", kind, len(evs))
			}
			e := evs[0]
			r, p, uid := rec(e), sub(rec(e), "requestParameters"), sub(rec(e), "userIdentity")
			seen[kind]++
			var wantRegion string
			switch kind {
			case "ssm_compliance", "ssm_patch_snapshot":
				op, key := "PutComplianceItems", "resourceId"
				if kind == "ssm_patch_snapshot" {
					op, key = "GetDeployablePatchSnapshotForInstance", "instanceId"
				}
				if str(r, "eventName") != op || str(r, "eventSource") != "ssm.amazonaws.com" {
					t.Fatalf("%s: %s %s", kind, str(r, "eventSource"), str(r, "eventName"))
				}
				id := str(p, key)
				res, ok := worldHas(w, "aws_instance", account, id)
				if !ok {
					t.Errorf("%s: request names instance %q, not one of %s's", kind, id, account)
					continue
				}
				wantRegion = res.Region
				if str(uid, "type") != "AssumedRole" || str(uid, "arn") != "arn:aws:sts::"+account+":assumed-role/"+role+"/"+id {
					t.Errorf("%s caller %v, want the instance agent's session %s", kind, uid, id)
				}
				if kind == "ssm_patch_snapshot" && str(p, "snapshotId") == "" {
					t.Errorf("ssm_patch_snapshot request %v", p)
				}
			case "config_evaluations":
				if str(r, "eventName") != "PutEvaluations" || str(r, "eventSource") != "config.amazonaws.com" {
					t.Fatalf("config_evaluations: %s %s", str(r, "eventSource"), str(r, "eventName"))
				}
				if str(uid, "type") != "AWSService" || str(uid, "invokedBy") != "config.amazonaws.com" {
					t.Errorf("config_evaluations caller %v, want AWS Config as a service", uid)
				}
				evals, _ := p["evaluations"].([]any)
				if len(evals) != 1 {
					t.Fatalf("config_evaluations request %v, want one evaluation", p)
				}
				ev, _ := evals[0].(map[string]any)
				if str(ev, "complianceType") != "COMPLIANT" || str(ev, "complianceResourceType") != "AWS::S3::Bucket" {
					t.Errorf("config_evaluations evaluation %v", ev)
				}
				res, ok := worldHas(w, "aws_s3_bucket", account, str(ev, "complianceResourceId"))
				if !ok {
					t.Errorf("config_evaluations evaluates %q (request %v), want one of %s's buckets", str(ev, "complianceResourceId"), p, account)
					continue
				}
				wantRegion = res.Region
			}
			if str(r, "recipientAccountId") != account || str(r, "awsRegion") != wantRegion {
				t.Errorf("%s in %s/%s, want %s/%s", kind, str(r, "awsRegion"), str(r, "recipientAccountId"), account, wantRegion)
			}
			if e.Label.Write == nil || !*e.Label.Write || len(e.Changes) != 0 {
				t.Errorf("%s: a successful write without a row (exempt): write=%v changes=%d", kind, e.Label.Write, len(e.Changes))
			}
			if str(uid, "userName") != "" || str(uid, "invokedBy") == "ci" {
				t.Errorf("%s: caller %v looks like a CI job", kind, uid)
			}
		}
	}
	if len(seen) != 3 {
		t.Fatalf("only %v were exercised", seen)
	}
}
