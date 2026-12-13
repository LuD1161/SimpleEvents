package aws

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// The Outcome table holds the capture's observations: no rejected call is logged, every probed family has its
// error code, sessions outlive their key but not IAM, and unprobed families carry no code.
func TestOutcomeTable(t *testing.T) {
	for _, tc := range []struct {
		kind   credKind
		state  deadState
		fam    apiFamily
		dead   bool
		code   string
		assume bool
	}{
		{longLivedKey, credValid, famSTS, false, "", false},
		{longLivedKey, keyDisabled, famSTS, true, "InvalidClientTokenId", false},
		{longLivedKey, keyDeleted, famIAM, true, "InvalidClientTokenId", false},
		{longLivedKey, keyUnknown, famS3, true, "InvalidAccessKeyId", false},
		{longLivedKey, keyUserDeleted, famEC2, true, "AuthFailure", false},
		{longLivedKey, keyDisabled, famOther, true, "", true},
		{userSession, keyDisabled, famS3, false, "", false},
		{userSession, keyDeleted, famEC2, false, "", false},
		{userSession, credValid, famIAM, true, "InvalidClientTokenId", false},
		{userSession, keyDisabled, famIAM, true, "InvalidClientTokenId", false},
		{userSession, keyUserDeleted, famSTS, true, "InvalidClientTokenId", false},
		{userSession, sessionExpired, famSTS, true, "ExpiredToken", false},
		{userSession, sessionExpired, famIAM, true, "ExpiredToken", false},
		{userSession, sessionExpired, famS3, true, "ExpiredToken", false},
		{userSession, sessionExpired, famEC2, true, "RequestExpired", false},
	} {
		o, dead := outcomeOf(tc.kind, tc.state, tc.fam)
		if dead != tc.dead || o.ErrorCode != tc.code || (dead && o.Logged) || (tc.assume != (o.Evidence == Assumed)) {
			t.Errorf("%+v: got %+v dead %v", tc, o, dead)
		}
		if dead && !tc.assume && (o.Evidence != Observed || !strings.Contains(o.Source, "deadcreds")) {
			t.Errorf("%+v: an observed row must cite the capture: %+v", tc, o)
		}
	}
	for src, fam := range map[string]apiFamily{"sts.amazonaws.com": famSTS, "iam.amazonaws.com": famIAM, "s3.amazonaws.com": famS3,
		"ec2.amazonaws.com": famEC2, "kms.amazonaws.com": famOther} {
		if familyOf(src) != fam {
			t.Errorf("family of %s", src)
		}
	}
	for d, want := range map[deadState]string{keyDisabled: "is disabled", keyDeleted: "was deleted", keyUserDeleted: "deleted user", keyUnknown: "never issued"} {
		if !strings.Contains(deadWhy(d), want) {
			t.Errorf("deadWhy(%d) = %q", d, deadWhy(d))
		}
	}
	for st, want := range map[sdk.CredState]deadState{sdk.CredActive: credValid, sdk.CredDisabled: keyDisabled, sdk.CredDeleted: keyDeleted, sdk.CredAbsent: keyUnknown} {
		if deadOf(st) != want {
			t.Errorf("deadOf(%v)", st)
		}
	}
}

// revoked_key_used: the stolen key's first call, the backup key it mints, the disable, rejected tries at least 60 s
// after it (labels with the incident id and the observed error), then the backup key from the same address, with
// the detection on its write. The user keeps two keys, and the claimed user's plan has no later baseline change.
func TestRevokedKeyUsed(t *testing.T) {
	sc, ok := sdk.ScenarioByName(revokedName)
	if !ok {
		t.Fatal("revoked_key_used is not registered")
	}
	for seed := int64(1); seed <= 5; seed++ {
		c := sdktest.Ctx(seed)
		evs := sdk.GenerateIncident(c, sc, end-86400, "r-1")
		if len(evs) < 7 {
			t.Fatalf("seed %d: %d events", seed, len(evs))
		}
		var names []string
		var disable, firstTry float64
		var ip string
		tries := 0
		for i, e := range evs {
			if i > 0 && e.TS < evs[i-1].TS {
				t.Fatalf("seed %d: event %d out of order", seed, i)
			}
			if e.NoEvent {
				tries++
				if firstTry == 0 {
					firstTry = e.TS
				}
				l := e.Label
				if l.Incident == nil || *l.Incident != "r-1" || l.NoEvent.Reason != sdk.ReasonAuthRejected || l.Noise != "" ||
					!strings.Contains(l.NoEvent.Change, "(HTTP 403)") || !strings.Contains(l.NoEvent.Change, "disabled") {
					t.Fatalf("seed %d: rejected try label %+v %+v", seed, l, l.NoEvent)
				}
				continue
			}
			r := rec(e)
			names = append(names, r["eventName"].(string))
			switch r["eventName"] {
			case "UpdateAccessKey":
				disable = e.TS
				if len(e.Changes) != 1 || e.Changes[0].Cause != "r-1" || ident(e)["type"] != "AssumedRole" {
					t.Fatalf("seed %d: disable %+v", seed, e.Changes)
				}
			case "CreateAccessKey":
				if len(e.Changes) != 1 || e.Changes[0].Cause != "r-1" {
					t.Fatalf("seed %d: backup key truth %+v", seed, e.Changes)
				}
			}
			if ident(e)["type"] == "IAMUser" {
				if ip == "" {
					ip = r["sourceIPAddress"].(string)
				} else if r["sourceIPAddress"] != ip {
					t.Fatalf("seed %d: the attacker moved address", seed)
				}
			}
		}
		want := []string{"GetCallerIdentity", "CreateAccessKey", "UpdateAccessKey", "GetCallerIdentity", "PutBucketAcl"}
		if strings.Join(names, ",") != strings.Join(want, ",") || tries < 2 || tries > 6 {
			t.Fatalf("seed %d: %v with %d tries", seed, names, tries)
		}
		if firstTry-disable < 60 {
			t.Fatalf("seed %d: first try %.1f s after the disable, want >= 60", seed, firstTry-disable)
		}
		last := evs[len(evs)-1]
		if len(last.Label.Detections) != 1 || last.Label.Detections[0] != revokedName {
			t.Fatalf("seed %d: detection %v", seed, last.Label.Detections)
		}
		stolen := ident(evs[0])["accessKeyId"]
		if ident(last)["accessKeyId"] == stolen || ident(last)["userName"] != ident(evs[0])["userName"] {
			t.Fatalf("seed %d: the pivot is not the same user's backup key", seed)
		}
	}
}
