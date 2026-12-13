package aws

import (
	"math"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

func genChange(t *testing.T, name string) []sdk.Ev {
	t.Helper()
	for _, sc := range (source{}).Scenarios() {
		if sc.Name == name {
			if !sc.OptIn || len(sc.Detections) != 0 {
				t.Fatalf("%s must be opt-in and expect no detection", name)
			}
			return sdk.GenerateIncident(sdktest.Ctx(6), sc, 1793491200.25, name+"-1")
		}
	}
	t.Fatalf("no scenario %s", name)
	return nil
}

func names(evs []sdk.Ev) string {
	var out []string
	for _, e := range evs {
		out = append(out, rec(e)["eventName"].(string))
	}
	return strings.Join(out, ",")
}

// The recreated bucket: one name, two lifetimes, the second starting with its own create, all by one SSO person.
func TestBucketRecreated(t *testing.T) {
	evs := genChange(t, "change.s3_bucket_recreated")
	if got := names(evs); got != "CreateBucket,PutBucketPolicy,PutBucketLifecycle,DeleteBucket,CreateBucket,PutBucketPolicy" {
		t.Fatalf("events %s", got)
	}
	lives := []string{"L1", "L1", "L1", "L1", "L2", "L2"}
	for i, e := range evs {
		ch := e.Changes[0]
		if ch.Lifetime != lives[i] || ch.Entity != "aws:"+ch.Subject || ch.Subject != evs[0].Changes[0].Subject || ch.ActorEntity == "" {
			t.Fatalf("event %d: %+v", i, ch)
		}
		if rec(e)["requestParameters"].(map[string]any)["bucketName"] != strings.TrimPrefix(ch.Subject, "arn:aws:s3:::") {
			t.Fatalf("event %d names another bucket", i)
		}
	}
	if gap := evs[4].TS - evs[3].TS; gap < 60*sdktest.World().ChangeStories.BucketRecreate.RecreateAfterMinutes.Min {
		t.Fatalf("recreated %.0fs after the delete", gap)
	}
}

// The tie: two people write one policy in the same CloudTrail second.
func TestSameSecondPolicy(t *testing.T) {
	evs := genChange(t, "change.same_second_policy")
	if got := names(evs); got != "CreateBucket,PutBucketPolicy,PutBucketPolicy" {
		t.Fatalf("events %s", got)
	}
	if evs[1].Changes[0].ActorRaw == evs[2].Changes[0].ActorRaw || evs[1].Changes[0].ActorEntity == evs[2].Changes[0].ActorEntity {
		t.Fatal("the two writes must come from two people")
	}
	if rec(evs[1])["eventTime"] != rec(evs[2])["eventTime"] || math.Floor(evs[1].TS) != math.Floor(evs[2].TS) || evs[1].TS >= evs[2].TS {
		t.Fatalf("times %v %v", evs[1].TS, evs[2].TS)
	}
}

// The self-asserted session: the session is named after another employee, and the truth links the actor to nobody
// and forbids that employee.
func TestSelfAssertedSession(t *testing.T) {
	evs := genChange(t, "change.self_asserted_session")
	if got := names(evs); got != "AssumeRole,PutBucketTagging" {
		t.Fatalf("events %s", got)
	}
	named := rec(evs[0])["requestParameters"].(map[string]any)["roleSessionName"].(string)
	ch := evs[1].Changes[0]
	if ch.ActorEntity != "" || ch.ActorNot != sdk.PersonKey(named) || !strings.HasSuffix(ch.ActorRaw, "/"+named) {
		t.Fatalf("truth %+v for session %s", ch, named)
	}
	if owner := sdktest.World().OwnedIamUser().Owner; owner == named || evs[1].Label.Attribution.Value != owner ||
		evs[1].Label.Attribution.SessionName != named || evs[1].Label.Attribution.Confidence != "low" {
		t.Fatalf("label %+v", evs[1].Label.Attribution)
	}
	if ch.Lifetime != sdk.LifetimePreWindow || len(evs[0].Changes) != 0 {
		t.Fatal("the bucket existed before the window and the role assumption changes nothing")
	}
}

// The connected-later half: an Identity Center session of the person, linked to them.
func TestConnectedLaterHalf(t *testing.T) {
	c := sdktest.Ctx(2)
	p := c.World.ActivePeople[0]
	e := ConnectedLaterHalf(c, 1793491200, p, "i-1", "change.person_connected_later")
	ch := e.Changes[0]
	if ch.ActorEntity != sdk.PersonKey(p.Email()) || !strings.Contains(ch.ActorRaw, "AWSReservedSSO_PowerUserAccess_") ||
		e.Label.Person != p.Email() || *e.Label.Story != "change.person_connected_later" {
		t.Fatalf("%+v %+v", ch, e.Label)
	}
}

// A failed call carries no change; the interleaved ACL is its own path; the role attachment is an add.
func TestFailedAndInterleaved(t *testing.T) {
	evs := genChange(t, "change.failed_and_interleaved")
	if got := names(evs); got != "CreateBucket,PutBucketPolicy,PutBucketAcl,PutBucketPolicy,PutBucketPolicy,AttachRolePolicy" {
		t.Fatalf("events %s", got)
	}
	denied := evs[3]
	if rec(denied)["errorCode"] != "AccessDenied" || len(denied.Changes) != 0 || *denied.Label.Write {
		t.Fatalf("the denied call: %v, changes %v", rec(denied)["errorCode"], denied.Changes)
	}
	if p := evs[2].Changes[0].Paths[0]; p.Path != "AccessControlPolicy" || p.Op != "set" {
		t.Fatalf("ACL path %+v", p)
	}
	if p := evs[5].Changes[0].Paths[0]; p.Op != "add" || evs[5].Changes[0].Lifetime != sdk.LifetimePreWindow {
		t.Fatalf("role path %+v", evs[5].Changes[0])
	}
}
