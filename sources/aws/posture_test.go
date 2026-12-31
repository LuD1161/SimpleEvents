package aws

import (
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// postureWorld is the posture-noise preset's world.
func postureWorld(t *testing.T) *sdk.World {
	t.Helper()
	w, err := sdktest.PostureNoiseWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// postureSpecOf is the planned object of aws.events.posture_writes in w's plan.
func postureSpecOf(t *testing.T, w *sdk.World) cadence.Spec {
	t.Helper()
	for _, sp := range plan(w) {
		if sp.Kind == "events.posture_writes" {
			return sp
		}
	}
	t.Fatal("aws.events.posture_writes plans nothing")
	return cadence.Spec{}
}

// postureJob is the records of one planned posture write, driven to its end: the CI session, the write, and the
// records AWS logged after it.
func postureJob(t *testing.T, w *sdk.World, sp cadence.Spec, seed uint64) []sdk.Ev {
	t.Helper()
	seq := sp.Make(rand.New(rand.NewPCG(seed, 7)), apiSweepStart, 0)
	c := sdktest.Ctx(int64(seed))
	c.World = w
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
	t.Fatal("a posture write never ended")
	return nil
}

// postureCall is the service:eventName of a record.
func postureCall(e sdk.Ev) string {
	r := rec(e)
	return hostPrefix(str(r, "eventSource")) + ":" + str(r, "eventName")
}

// Every call of the preset is a captured successful write of a CI caller, and its where picks a captured form;
// the default plans no posture write.
func TestPosturePresetResolves(t *testing.T) {
	t.Parallel()
	for _, sp := range plan(sdktest.World()) {
		if sp.Kind == "events.posture_writes" {
			t.Fatal("the default configuration plans posture writes")
		}
	}
	for _, x := range postureWorld(t).AWS.Events.PostureWrites.Calls {
		f, ok := postureFind(x.Call, x.Where)
		if !ok {
			t.Errorf("%s %v: no captured form", x.Call, x.Where)
			continue
		}
		if !postureEligible(f.call.Step) {
			t.Errorf("%s: the form found is not a successful CI write", x.Call)
		}
	}
	if _, ok := postureFind("s3:PutBucketVersioning", []string{"VersioningConfiguration.Status=Nope"}); ok {
		t.Error("a where no form meets found one")
	}
	if !slices.Contains(PostureCalls(), "kms:EnableKeyRotation") || slices.Contains(PostureCalls(), "kms:ListKeys") {
		t.Error("the posture catalog should hold the captured writes and no read")
	}
}

// weakening says why a posture record would weaken the account, or "": the writes the preset must never plant,
// by what AWS documents each request to do.
func weakening(r map[string]any) string {
	p := sub(r, "requestParameters")
	name := str(r, "eventName")
	switch {
	case strings.HasPrefix(name, "Delete") || strings.HasPrefix(name, "Disable") || strings.HasPrefix(name, "Stop") ||
		strings.HasPrefix(name, "Authorize") || strings.HasPrefix(name, "Detach") || name == "PutBucketPolicy" || name == "PutBucketAcl":
		return "a call that removes a control or grants access"
	case name == "PutBucketPublicAccessBlock":
		for k, v := range sub(p, "PublicAccessBlockConfiguration") {
			if b, ok := v.(bool); ok && !b {
				return k + " false"
			}
		}
	case name == "PutBucketVersioning" && str(sub(p, "VersioningConfiguration"), "Status") != "Enabled":
		return "versioning not Enabled"
	case name == "PutBucketLogging" && sub(sub(p, "BucketLoggingStatus"), "LoggingEnabled") == nil:
		return "logging turned off"
	case name == "UpdateContinuousBackups" && sub(p, "pointInTimeRecoverySpecification")["pointInTimeRecoveryEnabled"] != true:
		return "point-in-time recovery off"
	case name == "PutRetentionPolicy":
		if d, _ := p["retentionInDays"].(int64); d < 365 {
			return "retention under a year"
		}
	case name == "UpdateTrail" && p["enableLogFileValidation"] == false:
		return "log file validation off"
	case name == "UpdateAccountPasswordPolicy":
		if n, _ := p["minimumPasswordLength"].(int64); n < 14 {
			return "a short minimum password length"
		}
	case name == "EnableSnapshotBlockPublicAccess" && str(sub(p, "EnableSnapshotBlockPublicAccessRequest"), "State") != "block-all-sharing":
		return "snapshot sharing not blocked"
	case name == "RevokeSecurityGroupIngress", name == "CreateBucket", name == "PutBucketEncryption", name == "PutBucketTagging",
		name == "CreateTags", name == "TagResource", name == "CreateKey", name == "EnableKeyRotation", name == "CreateFlowLogs",
		name == "EnableEbsEncryptionByDefault", name == "StartLogging", name == "RotateSecret":
		return ""
	}
	return ""
}

// Driven one job at a time, the preset's posture writes come at about their configured shares, each a CI job (the
// OIDC session, then the write) in the captured form its where picks, none a weakening form; every successful
// write has its answer-key row unless the table exempts it; and a write that names a bucket, a security group or
// a KMS key names one of the account's own.
func TestPostureNoiseWrites(t *testing.T) {
	t.Parallel()
	w := postureWorld(t)
	sp := postureSpecOf(t, w)
	calls := w.AWS.Events.PostureWrites.Calls
	total := 0.0
	want := map[string]float64{}
	for _, x := range calls {
		total += x.Weight
		want[x.Call] += x.Weight
	}
	const jobs = 3000
	got := map[string]int{}
	for seed := uint64(1); seed <= jobs; seed++ {
		evs := postureJob(t, w, sp, seed)
		if len(evs) < 2 || str(rec(evs[0]), "eventName") != "AssumeRoleWithWebIdentity" {
			t.Fatalf("job %d: %d records, want the CI session first", seed, len(evs))
		}
		write := evs[1]
		r := rec(write)
		call := postureCall(write)
		got[call]++
		if want[call] == 0 {
			t.Fatalf("job %d: %s is not a configured call", seed, call)
		}
		if why := weakening(r); why != "" {
			t.Errorf("job %d: %s weakens the account: %s", seed, call, why)
		}
		account := str(r, "recipientAccountId")
		p := sub(r, "requestParameters")
		switch hostPrefix(str(r, "eventSource")) {
		case "s3":
			b := str(p, "bucketName")
			if _, ok := worldHas(w, "aws_s3_bucket", account, b); ok != (call != "s3:CreateBucket") {
				t.Errorf("job %d: %s on bucket %q: one of the %s account's %v, want only a create to name a new one", seed, call, b, account, ok)
			}
		case "kms":
			if id := str(p, "keyId"); call != "kms:CreateKey" && !strings.HasSuffix(kmsKeyARN(sdktest.Ctx(int64(seed)), account, str(r, "awsRegion")), "/"+id) {
				t.Errorf("job %d: %s on key %q, not the account's application key", seed, call, id)
			}
		}
		if call == "ec2:RevokeSecurityGroupIngress" {
			if _, ok := worldHas(w, "aws_security_group", account, str(p, "groupId")); !ok {
				t.Errorf("job %d: revoke on %q, not a security group of the %s account", seed, str(p, "groupId"), account)
			}
		}
		for i, e := range evs[1:] {
			er := rec(e)
			if ro, _ := er["readOnly"].(bool); ro || str(er, "errorCode") != "" || e.Label.Write == nil || !*e.Label.Write {
				continue
			}
			if _, exempt := truthExempt[str(er, "eventName")]; !exempt && len(e.Changes) == 0 {
				t.Errorf("job %d: %s changes something but has no truth row", seed, postureCall(e))
			}
			for _, ch := range e.Changes {
				// The write is the CI job's deploy; the records after it are a service's or its function's own.
				if ch.Entity == "" || ch.Subject == "" || (i == 0 && ch.Kind != sdk.KindDeploy) {
					t.Errorf("job %d: %s: incomplete row %+v", seed, postureCall(e), ch)
				}
			}
		}
	}
	for call, wt := range want {
		share := wt / total
		exp := share * jobs
		// Four standard deviations of a binomial count: a seeded test, so this only guards against a wrong draw.
		if d := math.Abs(float64(got[call]) - exp); d > 4*math.Sqrt(exp*(1-share)) {
			t.Errorf("%s: %d of %d jobs, want about %.0f (weight %v of %v)", call, got[call], jobs, exp, wt, total)
		}
	}
}

// A call configured with a weight of 0 is never planned, and with no call left nothing is planned; a create
// draws the name of what it creates for each job.
func TestPostureWritesWithoutTargets(t *testing.T) {
	t.Parallel()
	w, err := sdktest.PostureNoiseWorld(func(c *cfg.Config) {
		pw := *c.AWS.Events.PostureWrites
		pw.Calls = []cfg.AWSPostureWrite{{Call: "s3:PutBucketTagging", Weight: 1}, {Call: "iam:UpdateAccountPasswordPolicy", Weight: 0}}
		c.AWS.Events.PostureWrites = &pw
	})
	if err != nil {
		t.Fatal(err)
	}
	sp := postureSpecOf(t, w)
	for seed := uint64(1); seed <= 20; seed++ {
		if call := postureCall(postureJob(t, w, sp, seed)[1]); call != "s3:PutBucketTagging" {
			t.Fatalf("job %d: %s, want the only call with a weight", seed, call)
		}
	}
	w2, err := sdktest.PostureNoiseWorld(func(c *cfg.Config) {
		pw := *c.AWS.Events.PostureWrites
		pw.Calls = []cfg.AWSPostureWrite{{Call: "s3:PutBucketTagging", Weight: 0}}
		c.AWS.Events.PostureWrites = &pw
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range plan(w2) {
		if s.Kind == "events.posture_writes" {
			t.Error("posture writes planned with no call of weight above 0")
		}
	}
	// A create draws the name of what it creates per job: the same for the same job, another for another.
	w3, err := sdktest.PostureNoiseWorld(func(c *cfg.Config) {
		pw := *c.AWS.Events.PostureWrites
		pw.Calls = []cfg.AWSPostureWrite{{Call: "s3:CreateBucket", Weight: 1}}
		c.AWS.Events.PostureWrites = &pw
	})
	if err != nil {
		t.Fatal(err)
	}
	sp3 := postureSpecOf(t, w3)
	bucket := func(seed uint64) string {
		return str(sub(rec(postureJob(t, w3, sp3, seed)[1]), "requestParameters"), "bucketName")
	}
	if a, b, other := bucket(5), bucket(5), bucket(6); !strings.HasPrefix(a, "s3-smoke-") || a != b || a == other {
		t.Errorf("created buckets %q, %q (same job) and %q (another), want a drawn name per job", a, b, other)
	}
}
