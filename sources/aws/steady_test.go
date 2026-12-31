package aws

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// steadyRun is a 28-day AWS-only run of the world w (the default when nil) with no scenarios, through the real
// engine: enough days for the rarest steady write to appear a few times at its default rate.
func steadyRun(t *testing.T, w *sdk.World) []sdk.Ev {
	t.Helper()
	c := sdktest.Ctx(3)
	if w != nil {
		c.World = w
	}
	plan := sdktest.Plan{Count: 60000, Start: end - 28*86400, End: end, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}}
	it, err := sdktest.Generate(c, plan)
	if err != nil {
		t.Fatal(err)
	}
	var out []sdk.Ev
	for _, e := range it {
		if !e.NoEvent && e.Source == Kind {
			out = append(out, *e)
		}
	}
	return out
}

// successfulWrites counts a run's successful writes (readOnly false, no errorCode) by event name, and in all.
func successfulWrites(evs []sdk.Ev) (map[string]int, int) {
	by, total := map[string]int{}, 0
	for _, e := range evs {
		r := rec(e)
		if r["readOnly"] != false || r["errorCode"] != nil {
			continue
		}
		by[str(r, "eventName")]++
		total++
	}
	return by, total
}

// The default configuration plans the three steady writes, and a default run has each at about its configured
// share of the successful writes (default.yaml: about 1.0%, 0.3% and 0.2%). The bounds are wide: at 28 days the
// rarest is a handful of records.
func TestSteadyWritesDefaultShares(t *testing.T) {
	t.Parallel()
	by, total := successfulWrites(steadyRun(t, nil))
	if total < 500 {
		t.Fatalf("only %d successful writes in 28 days", total)
	}
	for _, want := range []struct {
		name   string
		lo, hi float64
	}{{"CreateLogStream", 0.006, 0.016}, {"DeleteLogStream", 0.001, 0.006}, {"SendSSHPublicKey", 0.0005, 0.005}} {
		share := float64(by[want.name]) / float64(total)
		t.Logf("%s: %d of %d successful writes, %.2f%%", want.name, by[want.name], total, 100*share)
		if share < want.lo || share > want.hi {
			t.Errorf("%s is %.2f%% of successful writes (%d of %d), want %.2f%% to %.2f%%", want.name, 100*share, by[want.name], total, 100*want.lo, 100*want.hi)
		}
	}
}

// steadyWorld is a fresh default world with the steady writes edited by edit.
func steadyWorld(t *testing.T, edit func(sw *cfg.AWSSteadyWrites)) *sdk.World {
	t.Helper()
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		sw := *c.AWS.Events.SteadyWrites
		edit(&sw)
		c.AWS.Events.SteadyWrites = &sw
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A rate of 0 plans none of that kind and leaves the others; the block left out plans none at all.
func TestSteadyWritesOverride(t *testing.T) {
	t.Parallel()
	zero := 0.0
	w := steadyWorld(t, func(sw *cfg.AWSSteadyWrites) {
		sw.CreateLogStream = &cfg.Planned{Rate: cfg.Rate{PerDay: &zero}}
		sw.SSHPublicKey = &cfg.SSHPublicKey{Rate: cfg.Rate{PerWorkday: &zero}, ConsoleShare: 0.5}
	})
	by, _ := successfulWrites(steadyRun(t, w))
	if by["CreateLogStream"] != 0 || by["SendSSHPublicKey"] != 0 || by["DeleteLogStream"] == 0 {
		t.Errorf("with create_log_stream and ssh_public_key at 0: CreateLogStream %d, SendSSHPublicKey %d, DeleteLogStream %d",
			by["CreateLogStream"], by["SendSSHPublicKey"], by["DeleteLogStream"])
	}
	off, err := sdktest.NewWorld(func(c *cfg.Config) { c.AWS.Events.SteadyWrites = nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, sp := range plan(off) {
		if strings.HasPrefix(sp.Kind, "events.steady_writes.") {
			t.Errorf("%s planned with steady_writes left out", sp.Kind)
		}
	}
}

// steadyRecords drives n occurrences of a steady write in the default world.
func steadyRecords(t *testing.T, w *sdk.World, kind string, n int) []sdk.Ev {
	t.Helper()
	evs := specRecords(t, w, planSpecOf(t, w, "steady_writes."+kind), 0, 7, n)
	if len(evs) != n {
		t.Fatalf("%s: %d records, want %d", kind, len(evs), n)
	}
	return evs
}

var (
	lambdaStream = regexp.MustCompile(`^\d{4}/\d{2}/\d{2}/\[\$LATEST\][0-9a-f]{32}$`)
	ecsStream    = regexp.MustCompile(`^ecs/([a-z0-9-]+)/[0-9a-f]{32}$`)
)

// A log stream call is a workload's (a Lambda function's or an ECS task's role session) with the CloudWatch Logs
// shape: the group and stream in requestParameters, responseElements null, apiVersion 20140328. A Lambda stream is
// in its function's group and Region and carries the date; an ECS stream names its family and task.
func TestSteadyWritesLogStreamShape(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	wl := w.AWS.Baseline.Workloads
	for _, kind := range []string{"create_log_stream", "delete_log_stream"} {
		lambda, ecs := 0, 0
		for _, e := range steadyRecords(t, w, kind, 40) {
			r := rec(e)
			id, p := sub(r, "userIdentity"), sub(r, "requestParameters")
			name := map[string]string{"create_log_stream": "CreateLogStream", "delete_log_stream": "DeleteLogStream"}[kind]
			if str(r, "eventSource") != "logs.amazonaws.com" || str(r, "eventName") != name || r["readOnly"] != false ||
				r["responseElements"] != nil || str(r, "apiVersion") != "20140328" || len(p) != 2 {
				t.Fatalf("%s: %v", kind, r)
			}
			if str(id, "type") != "AssumedRole" || id["invokedBy"] != nil || !strings.Contains(str(r, "userAgent"), " api/cloudwatchlogs#") {
				t.Errorf("%s: identity %v, user agent %q", kind, id, str(r, "userAgent"))
			}
			if e.Changes != nil || e.Label.Write == nil || !*e.Label.Write {
				t.Errorf("%s: a write the answer key exempts, got changes %v", kind, e.Changes)
			}
			_, session := sessionOf(&Actor{Identity: id})
			group, stream := str(p, "logGroupName"), str(p, "logStreamName")
			switch workloadRoleOf(r) {
			case wl.LambdaRole:
				lambda++
				fn, ok := worldHas(w, "aws_lambda_function", e.Account, session)
				if group != "/aws/lambda/"+session || !lambdaStream.MatchString(stream) || !ok || str(r, "awsRegion") != fn.Region {
					t.Errorf("%s by Lambda: group %q stream %q in %s (function %v)", kind, group, stream, str(r, "awsRegion"), fn)
				}
				day := sdk.ISO(e.TS, false)[:10]
				if date := strings.ReplaceAll(stream[:10], "/", "-"); (kind == "create_log_stream") != (date == day) {
					t.Errorf("%s by Lambda on %s: stream dated %s", kind, day, date)
				}
			case wl.ECSTaskRole:
				ecs++
				m := ecsStream.FindStringSubmatch(stream)
				if m == nil || group != "/ecs/"+m[1] || !strings.HasSuffix(stream, "/"+session) || !strings.HasPrefix(wl.ECSTaskRole, m[1]) {
					t.Errorf("%s by ECS: group %q stream %q, session %q", kind, group, stream, session)
				}
			default:
				t.Errorf("%s: role %q is not a workload's", kind, workloadRoleOf(r))
			}
		}
		if lambda == 0 || ecs == 0 {
			t.Errorf("%s: %d by Lambda, %d by ECS; want both", kind, lambda, ecs)
		}
	}
}

// SendSSHPublicKey is a person's IAM Identity Center session, from the console or the CLI, with the API's request
// and response: one of the account's instances in its own Region and zone, ec2-user, an ed25519 public key as sent,
// and the requestId (the record's own) with success true.
func TestSteadyWritesSSHPublicKeyShape(t *testing.T) {
	t.Parallel()
	w := sdktest.World()
	console, cli := 0, 0
	for _, e := range steadyRecords(t, w, "ssh_public_key", 40) {
		r := rec(e)
		id, p, resp := sub(r, "userIdentity"), sub(r, "requestParameters"), sub(r, "responseElements")
		if str(r, "eventSource") != "ec2-instance-connect.amazonaws.com" || str(r, "eventName") != "SendSSHPublicKey" || r["readOnly"] != false || len(p) != 4 {
			t.Fatalf("%v", r)
		}
		inst, ok := worldHas(w, "aws_instance", e.Account, str(p, "instanceId"))
		region := str(r, "awsRegion")
		if !ok || inst.Region != region || !regexp.MustCompile(`^`+region+`[abc]$`).MatchString(str(p, "availabilityZone")) || str(p, "instanceOSUser") != "ec2-user" {
			t.Errorf("request %v in %s (instance %v)", p, region, inst)
		}
		key := str(p, "sSHPublicKey")
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(key, "ssh-ed25519 "))
		if !strings.HasPrefix(key, "ssh-ed25519 ") || err != nil || len(raw) != 51 || string(raw[4:15]) != "ssh-ed25519" || len(key) < 80 {
			t.Errorf("public key %q", key)
		}
		if len(resp) != 2 || resp["success"] != true || str(resp, "requestId") != str(r, "requestID") {
			t.Errorf("response %v, requestID %q", resp, str(r, "requestID"))
		}
		if str(id, "type") != "AssumedRole" || !strings.Contains(str(id, "arn"), "/AWSReservedSSO_"+w.AWSBaseline.PermissionSet.Changes+"_") ||
			e.Label.Attribution.Kind != "person" {
			t.Errorf("identity %v, attribution %v", id, e.Label.Attribution)
		}
		if e.Changes != nil {
			t.Errorf("changes %v: the answer key exempts a one-time key", e.Changes)
		}
		switch ua := str(r, "userAgent"); {
		case r["sessionCredentialFromConsole"] == "true" && ua == w.AWS.UserAgents.Console && r["tlsDetails"] == nil:
			console++
		case r["sessionCredentialFromConsole"] == nil && strings.Contains(ua, "md/command#ec2-instance-connect.send-ssh-public-key") && r["tlsDetails"] != nil:
			cli++
		default:
			t.Errorf("neither a console nor a CLI call: user agent %q, record %v", ua, r)
		}
	}
	if console == 0 || cli == 0 {
		t.Errorf("%d from the console, %d from the CLI; want both at console_share 0.5", console, cli)
	}
}

// An account without instances has no SendSSHPublicKey: no instance to connect to.
func TestSteadyWritesSSHNeedsInstances(t *testing.T) {
	t.Parallel()
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		for i := range c.AWS.Resources {
			c.AWS.Resources[i].Instances = nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if evs := specRecords(t, w, planSpecOf(t, w, "steady_writes.ssh_public_key"), 0, 7, 10); len(evs) != 0 {
		t.Errorf("%d SendSSHPublicKey records with no instance", len(evs))
	}
}
