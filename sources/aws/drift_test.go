package aws

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	awsschema "github.com/LuD1161/SimpleEvents/sources/aws/schema"
)

// incidentOf generates one incident of the scenario file at path.
func incidentOf(t *testing.T, path string, seed int64) []sdk.Ev {
	t.Helper()
	cp, err := sdk.CompileScenarioFile(path, map[string]fs.FS{"aws": awsschema.FS})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := FileScenario(cp)
	if err != nil {
		t.Fatal(err)
	}
	return sdk.GenerateIncident(sdktest.Ctx(seed), sc, end-30*86400, sc.Name+"-1")
}

// A DetachRolePolicy in a scenario file writes its truth row, as AttachRolePolicy does: update of the role's
// attachedPolicies, op remove. The schema had no change effect for it, so the detach had no row (drift audit D28).
func TestFileDetachRolePolicyRow(t *testing.T) {
	seq, subjects, lives := changeRows(incidentOf(t, "testdata/drift/detach_role_policy.scenario.yaml", 7))
	want := "update AttachRolePolicy attachedPolicies:add,update DetachRolePolicy attachedPolicies:remove"
	if strings.Join(seq, ",") != want || subjects[0] != subjects[1] || lives[0] != lives[1] {
		t.Fatalf("rows %v on %v in %v, want %s on one role", seq, subjects, lives, want)
	}
}

// revoked_key_used's last call, the backup key making a bucket public, is a successful change, so it has a truth
// row: update of the bucket's AccessControlPolicy (drift audit D22; hub ADR-0002 "outcome": only success rows are
// changes, and every success is one).
func TestRevokedKeyUsedAclRow(t *testing.T) {
	sc, _ := sdk.ScenarioByName(revokedName)
	for seed := int64(1); seed <= 3; seed++ {
		evs := sdk.GenerateIncident(sdktest.Ctx(seed), sc, end-86400, "r-1")
		last := evs[len(evs)-1]
		if rec(last)["eventName"] != "PutBucketAcl" || len(last.Changes) != 1 {
			t.Fatalf("seed %d: last event %v with changes %+v", seed, rec(last)["eventName"], last.Changes)
		}
		ch := last.Changes[0]
		bucket := rec(last)["requestParameters"].(map[string]any)["bucketName"].(string)
		if ch.Action != "update" || !strings.HasSuffix(ch.Subject, ":::"+bucket) || ch.Entity != "aws:"+ch.Subject ||
			len(ch.Paths) != 1 || ch.Paths[0].Path != "AccessControlPolicy" || ch.Paths[0].Op != "set" || ch.Lifetime != sdk.LifetimePreWindow ||
			ch.ActorRaw != str0(ident(last), "arn") {
			t.Fatalf("seed %d: %+v", seed, ch)
		}
	}
}
