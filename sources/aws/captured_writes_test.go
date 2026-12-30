package aws

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/apispec"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// writesWorld is noiseWorld with the SSM agent's association and inventory reports, Run Command and the KMS
// grant kinds planned as well.
func writesWorld() *sdk.World {
	w := noiseWorld()
	a := *w.AWS
	n := *a.Events.MachineNoise
	perDay := 24.0
	role := a.Baseline.Workloads.LambdaRole
	n.SSMAssociation = &cfg.SSMHeartbeat{Rate: cfg.Rate{PerDay: &perDay}, InstanceRole: role}
	n.SSMInventory = &cfg.SSMHeartbeat{Rate: cfg.Rate{PerDay: &perDay}, InstanceRole: role}
	n.SSMCommand = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}}
	n.KMSCreateGrant = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}}
	n.KMSRetireGrant = &cfg.Planned{Rate: cfg.Rate{PerDay: &perDay}}
	a.Events.MachineNoise = &n
	w.AWS = &a
	return w
}

// The SSM agent's association and inventory reports are one record each, by one of the account's instances, in
// the instance profile role's session named by the instance id, in the instance's Region; successful writes
// without an answer-key row. Inventory types are AWS ones, drawn per report.
func TestMachineNoiseSSMAgentReports(t *testing.T) {
	t.Parallel()
	w := writesWorld()
	role := w.AWS.Events.MachineNoise.SSMAssociation.InstanceRole
	for kind, op := range map[string]string{"ssm_association": "UpdateInstanceAssociationStatus", "ssm_inventory": "PutInventory"} {
		if sp := noiseSpecOf(t, w, kind); sp.Units != 2 {
			t.Fatalf("%s: %d units, want one per account with instances", kind, sp.Units)
		}
		if _, ok := truthExempt[op]; !ok {
			t.Errorf("%s is not exempt from the answer key", op)
		}
		types := map[string]bool{}
		for seed := uint64(1); seed <= 30; seed++ {
			unit := int(seed % 2)
			account := []string{w.AWSProd, w.AWSStaging}[unit]
			evs := noiseRecords(t, w, kind, unit, seed)
			if len(evs) != 1 {
				t.Fatalf("%s: %d records, want the one report", kind, len(evs))
			}
			e := evs[0]
			r, p := rec(e), sub(rec(e), "requestParameters")
			if str(r, "eventName") != op || str(r, "eventSource") != "ssm.amazonaws.com" || str(r, "errorCode") != "" {
				t.Fatalf("%s: %s %s %s", kind, str(r, "eventSource"), str(r, "eventName"), str(r, "errorCode"))
			}
			instance := str(p, "instanceId")
			res, ok := worldHas(w, "aws_instance", account, instance)
			if !ok || str(r, "awsRegion") != res.Region || str(r, "recipientAccountId") != account {
				t.Fatalf("%s: instance %q in %s, not one of the %s account's in its Region", kind, instance, str(r, "awsRegion"), account)
			}
			if want := "arn:aws:sts::" + account + ":assumed-role/" + role + "/" + instance; str(sub(r, "userIdentity"), "arn") != want {
				t.Errorf("%s: userIdentity.arn %q, want the agent's %q", kind, str(sub(r, "userIdentity"), "arn"), want)
			}
			if e.Label.Write == nil || !*e.Label.Write || len(e.Changes) != 0 {
				t.Errorf("%s: write=%v with %d rows, want an exempt write", kind, e.Label.Write, len(e.Changes))
			}
			if kind == "ssm_inventory" {
				items, _ := p["items"].([]any)
				if len(items) != 1 {
					t.Fatalf("inventory items %v", p["items"])
				}
				typ := str(items[0].(map[string]any), "typeName")
				if !strings.HasPrefix(typ, "AWS:") {
					t.Errorf("inventory type %q, want an AWS inventory type", typ)
				}
				types[typ] = true
			}
		}
		if kind == "ssm_inventory" && len(types) < 3 {
			t.Errorf("30 reports carried %d inventory types: %v", len(types), types)
		}
	}
}

// Run Command opens with the CI job's OIDC session, then sends AWS-RunShellScript to one of the account's
// instances in its Region; the row adds the response's commandId to that instance's commands.
func TestMachineNoiseSSMCommand(t *testing.T) {
	t.Parallel()
	w := writesWorld()
	commands := map[string]bool{}
	for seed := uint64(1); seed <= 12; seed++ {
		unit := int(seed % 2)
		account := []string{w.AWSProd, w.AWSStaging}[unit]
		evs := noiseRecords(t, w, "ssm_command", unit, seed)
		if len(evs) != 2 || str(rec(evs[0]), "eventName") != "AssumeRoleWithWebIdentity" {
			t.Fatalf("%d records, want the OIDC session and the command", len(evs))
		}
		e := evs[1]
		r, p := rec(e), sub(rec(e), "requestParameters")
		ids, _ := p["instanceIds"].([]any)
		if str(r, "eventName") != "SendCommand" || str(p, "documentName") != "AWS-RunShellScript" || len(ids) != 1 {
			t.Fatalf("%s with %v", str(r, "eventName"), p)
		}
		res, ok := worldHas(w, "aws_instance", account, ids[0].(string))
		if !ok || res.Region != str(r, "awsRegion") {
			t.Fatalf("command to %v in %s, not an instance of the %s account in its Region", ids[0], str(r, "awsRegion"), account)
		}
		id := str(sub(sub(r, "responseElements"), "command"), "commandId")
		commands[id] = true
		if len(e.Changes) != 1 {
			t.Fatalf("SendCommand with %d rows", len(e.Changes))
		}
		ch := e.Changes[0]
		if ch.Action != "update" || ch.Entity != "aws:"+res.ARN || len(ch.Paths) != 1 || ch.Paths[0].Path != "ssmCommands/"+id ||
			ch.Paths[0].Op != "add" || ch.Paths[0].After != "AWS-RunShellScript" || id == "" {
			t.Errorf("row %+v, want ssmCommands/%s add AWS-RunShellScript on %s", ch, id, res.ARN)
		}
	}
	if len(commands) < 10 {
		t.Errorf("12 commands carried %d command ids", len(commands))
	}
}

// A grant is created on, or retired from, the account's application key in a Region the account runs in, after
// the CI job's OIDC session. CreateGrant names a managed role of the account as grantee; its row sets the
// grant's own path, grants/<grantId> from the response, and RetireGrant's removes the grant its
// additionalEventData names. Both rows are on the key the record lists.
func TestMachineNoiseKMSGrants(t *testing.T) {
	t.Parallel()
	w := writesWorld()
	for kind, op := range map[string]string{"kms_create_grant": "CreateGrant", "kms_retire_grant": "RetireGrant"} {
		if sp := noiseSpecOf(t, w, kind); sp.Units != 2 {
			t.Fatalf("%s: %d units, want one per account", kind, sp.Units)
		}
		for seed := uint64(1); seed <= 12; seed++ {
			unit := int(seed % 2)
			account := []string{w.AWSProd, w.AWSStaging}[unit]
			evs := noiseRecords(t, w, kind, unit, seed)
			if len(evs) != 2 || str(rec(evs[0]), "eventName") != "AssumeRoleWithWebIdentity" {
				t.Fatalf("%s: %d records, want the OIDC session and the call", kind, len(evs))
			}
			e := evs[1]
			r := rec(e)
			region := str(r, "awsRegion")
			if str(r, "eventName") != op || str(r, "recipientAccountId") != account || str(r, "errorCode") != "" {
				t.Fatalf("%s: %s in %s, error %q", kind, str(r, "eventName"), str(r, "recipientAccountId"), str(r, "errorCode"))
			}
			key := kmsKeyARN(sdktest.Ctx(int64(seed)), account, region)
			resources, _ := r["resources"].([]any)
			if len(resources) != 1 || str(resources[0].(map[string]any), "ARN") != key {
				t.Fatalf("%s: resources %v, want the application key %s", kind, r["resources"], key)
			}
			if len(e.Changes) != 1 {
				t.Fatalf("%s with %d rows", op, len(e.Changes))
			}
			ch := e.Changes[0]
			grant := str(sub(r, "responseElements"), "grantId")
			if op == "RetireGrant" {
				grant = str(sub(r, "additionalEventData"), "grantId")
			}
			if ch.Action != "update" || ch.Entity != "aws:"+key || len(ch.Paths) != 1 || grant == "" || ch.Paths[0].Path != "grants/"+grant || !ch.Paths[0].Known {
				t.Fatalf("%s row %+v, want path grants/%s on %s", op, ch, grant, key)
			}
			switch op {
			case "CreateGrant":
				p := sub(r, "requestParameters")
				grantee := strings.TrimPrefix(str(p, "granteePrincipal"), "arn:aws:iam::"+account+":role/")
				if res, ok := worldHas(w, "aws_iam_role", account, grantee); !ok || !res.Managed {
					t.Errorf("grantee %q is not a managed role of the %s account", str(p, "granteePrincipal"), account)
				}
				if ch.Paths[0].Op != "" {
					t.Errorf("CreateGrant path %+v, want the grant's path set", ch.Paths[0])
				}
			case "RetireGrant":
				if ch.Paths[0].Op != "remove" {
					t.Errorf("RetireGrant path %+v, want the grant's path removed", ch.Paths[0])
				}
			}
		}
	}
}

// A kind whose capture lacks the call plans nothing; the cuts keep only the records they ask for.
func TestCapturedWriteCuts(t *testing.T) {
	t.Parallel()
	empty := &apispec.Spec{}
	for name, cut := range map[string]func(*apispec.Spec) []apispec.Call{
		"association": agentStep("UpdateInstanceAssociationStatus"), "command": ciCall("SendCommand", runShellScript), "grant": ciCall("CreateGrant", plainGrant),
	} {
		if got := cut(empty); got != nil {
			t.Errorf("%s: an empty capture gave %d calls", name, len(got))
		}
	}
	// PutInventory was a CI call in the capture: the cut moves it to the agent's session.
	calls := agentStep("PutInventory")(apiSpecSet()["ssm"])
	if len(calls) != 1 || calls[0].Caller != "" || calls[0].Service != ssmAgent {
		t.Fatalf("PutInventory cut %+v, want one record in the agent's session", calls)
	}
	tagged := map[string]any{"documentName": "AWS-RunShellScript", "targets": []any{}}
	if runShellScript(tagged) {
		t.Error("a command to tag targets was kept")
	}
	if plainGrant(map[string]any{"retiringPrincipal": "arn:aws:iam::111111111111:role/r"}) {
		t.Error("a grant with a retiring principal was kept")
	}
}

// Every new kind is off by default, and the reads are in no default mix.
func TestCapturedWritesOffByDefault(t *testing.T) {
	t.Parallel()
	for _, sp := range plan(sdktest.World()) {
		for _, k := range []string{"ssm_association", "ssm_inventory", "ssm_command", "kms_create_grant", "kms_retire_grant"} {
			if sp.Kind == "events.machine_noise."+k {
				t.Errorf("%s planned by default", sp.Kind)
			}
		}
	}
	for _, r := range sdktest.World().AWS.Baseline.Reads {
		switch r.Call {
		case "codeartifact:ReadFromRepository", "codeartifact:ListPackageVersions", "tagging:GetResources", "inspector2:ListCoverage":
			t.Errorf("%s is in the default read mix", r.Call)
		}
	}
}

// The package, tag and coverage reads can be weighted in aws.baseline.reads. A package fetch names the package
// and version in its request and the tarball's URI in additionalEventData, on the account's own domain.
func TestPackageTagCoverageReads(t *testing.T) {
	t.Parallel()
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		c.AWS.Baseline.Reads = []cfg.Weighted{{Call: "codeartifact:ReadFromRepository", Weight: 4}, {Call: "codeartifact:ListPackageVersions", Weight: 1},
			{Call: "tagging:GetResources", Weight: 1}, {Call: "inspector2:ListCoverage", Weight: 1}}
		c.AWS.Baseline.Errors.Share = 0
	})
	if err != nil {
		t.Fatal(err)
	}
	c := sdktest.Ctx(3)
	c.World = w
	seen := map[string]int{}
	for i := range 400 {
		e := baselineRead(c, float64(apiSweepStart+i*60), w.AWSProd)
		r := rec(e)
		name := str(r, "eventName")
		seen[name]++
		p := sub(r, "requestParameters")
		if name != "ReadFromRepository" {
			continue
		}
		if str(r, "eventSource") != "codeartifact.amazonaws.com" || r["readOnly"] != true || str(p, "domainOwner") != str(r, "recipientAccountId") {
			t.Fatalf("package fetch %v", r)
		}
		if id := sub(r, "userIdentity"); str(id, "invokedBy") == "" && !strings.HasPrefix(str(r, "userAgent"), "npm/") {
			t.Errorf("package fetch with user agent %q, want npm's", str(r, "userAgent"))
		}
		want := "/npm/" + str(p, "packageName") + "/-/" + str(p, "packageName") + "-" + str(p, "packageVersion") + ".tgz"
		if x := sub(r, "additionalEventData"); str(x, "httpMethod") != "GET" || str(x, "requestUri") != want {
			t.Errorf("additionalEventData %v, want GET %s", x, want)
		}
	}
	for _, n := range []string{"ReadFromRepository", "ListPackageVersions", "GetResources", "ListCoverage"} {
		if seen[n] == 0 {
			t.Errorf("%s never drawn: %v", n, seen)
		}
	}
	if seen["ReadFromRepository"] < seen["ListCoverage"] {
		t.Errorf("weights not followed: %v", seen)
	}
}
