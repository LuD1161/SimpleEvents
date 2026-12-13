package aws

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// keyLifecycle builds one record of each access key and user lifecycle call, successful, plus the failures the
// builders offer, with the same actor CreateAccessKey's escalation uses: a long-lived IAM user key.
func keyLifecycle(t *testing.T, seed int64) (ok, failed []sdk.Ev) {
	t.Helper()
	c := sdktest.Ctx(seed)
	acct := prod(c)
	actor := iamUserActor(c.World.OwnedIamUser(), acct, key(c, false), c.IPIn(c.World.Net.Servers), userID(c, c.World.OwnedIamUser().Name))
	user := "temp-" + c.Hex(6)
	ts := end - 3600.0
	keyID := key(c, false)
	ok = []sdk.Ev{
		Event(c, ts+60, actor, UpdateAccessKeyCall(acct, user, keyID, KeyInactive)),
		Event(c, ts+90, actor, UpdateAccessKeyCall(acct, user, keyID, KeyActive)),
		Event(c, ts+120, actor, DeleteAccessKeyCall(acct, user, keyID)),
		Event(c, ts+180, actor, DeleteUserCall(acct, user)),
	}
	withErr := func(k Call, e *ErrInfo) Call { k.Err = e; return k }
	failed = []sdk.Ev{
		Event(c, ts+200, actor, withErr(UpdateAccessKeyCall(acct, user, keyID, KeyInactive), NoSuchAccessKey(keyID))),
		Event(c, ts+210, actor, withErr(DeleteAccessKeyCall(acct, user, keyID), NoSuchAccessKey(keyID))),
		Event(c, ts+220, actor, withErr(DeleteUserCall(acct, user), NoSuchUser(user))),
		Event(c, ts+230, actor, withErr(DeleteUserCall(acct, user), UserHasKeys())),
	}
	return ok, failed
}

// TestKeyLifecycleShape checks the fields a real UpdateAccessKey, DeleteAccessKey and DeleteUser record carries:
// the request parameters by name, a null response, the management-event flags, resources only on DeleteUser, and
// errorCode with errorMessage (and no response) on failure.
func TestKeyLifecycleShape(t *testing.T) {
	ok, failed := keyLifecycle(t, 3)
	wantParams := map[string][]string{
		"UpdateAccessKey": {"accessKeyId", "status", "userName"},
		"DeleteAccessKey": {"accessKeyId", "userName"},
		"DeleteUser":      {"userName"},
	}
	for i, e := range append(slices.Clone(ok), failed...) {
		r := rec(e)
		name := r["eventName"].(string)
		if r["eventSource"] != "iam.amazonaws.com" || r["awsRegion"] != "us-east-1" || r["eventType"] != "AwsApiCall" ||
			r["readOnly"] != false || r["managementEvent"] != true || r["eventCategory"] != "Management" || r["eventVersion"] != "1.11" {
			t.Fatalf("%s: record fields %v", name, r)
		}
		if r["responseElements"] != nil {
			t.Fatalf("%s: responseElements %v, want null", name, r["responseElements"])
		}
		p := r["requestParameters"].(map[string]any)
		var keys []string
		for k := range p {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if !slices.Equal(keys, wantParams[name]) {
			t.Fatalf("%s: requestParameters keys %v, want %v", name, keys, wantParams[name])
		}
		if id, has := p["accessKeyId"].(string); has && (!strings.HasPrefix(id, "AKIA") || !strings.Contains(id, "EXAMPLE")) {
			t.Fatalf("%s: access key id %q is not a synthetic AKIA key", name, id)
		}
		if name == "DeleteUser" {
			res := r["resources"].([]any)
			want := map[string]any{"accountId": r["recipientAccountId"], "type": "AWS::IAM::User",
				"ARN": "arn:aws:iam::" + r["recipientAccountId"].(string) + ":user/" + p["userName"].(string)}
			if len(res) != 1 || !sameMap(res[0].(map[string]any), want) {
				t.Fatalf("DeleteUser resources %v, want [%v]", res, want)
			}
		} else if _, has := r["resources"]; has {
			t.Fatalf("%s: resources %v; real key records carry none", name, r["resources"])
		}
		failure := i >= len(ok)
		code, _ := r["errorCode"].(string)
		msg, _ := r["errorMessage"].(string)
		if failure != (code != "" && msg != "") {
			t.Fatalf("%s: errorCode %q errorMessage %q (failure %v)", name, code, msg, failure)
		}
		if *e.Label.Write == failure {
			t.Fatalf("%s: label write %v for failure %v", name, *e.Label.Write, failure)
		}
	}
	if s := rec(ok[0])["requestParameters"].(map[string]any)["status"]; s != KeyInactive {
		t.Fatalf("deactivation status %v", s)
	}
	if s := rec(ok[1])["requestParameters"].(map[string]any)["status"]; s != KeyActive {
		t.Fatalf("reactivation status %v", s)
	}
}

// A root user's own key names no IAM user, as in a root CreateAccessKey.
func TestRootKeyParamsNameNoUser(t *testing.T) {
	c := sdktest.Ctx(1)
	keyID := key(c, false)
	for _, k := range []Call{UpdateAccessKeyCall(prod(c), "", keyID, KeyInactive), DeleteAccessKeyCall(prod(c), "", keyID)} {
		if _, has := k.Params["userName"]; has || k.Params["accessKeyId"] != keyID {
			t.Fatalf("%s root params %v", k.Name, k.Params)
		}
	}
}

// The records pass the conformance checks the generated stream gets: top-level keys seen in real records, the
// request parameters are input members of the IAM API model, and every AWS sanity rule accepts them.
func TestKeyLifecycleConformance(t *testing.T) {
	var corpus shapes
	load(t, "aws_cloudtrail_shapes.json", &corpus)
	var api apiModels
	load(t, "api_input_members.json", &api)
	known := map[string]bool{}
	for _, k := range append(slices.Clone(corpus.TopLevel.Always), corpus.TopLevel.Optional...) {
		known[k] = true
	}
	ok, failed := keyLifecycle(t, 5)
	evs := append(slices.Clone(ok), failed...)
	for _, e := range evs {
		r := rec(e)
		name := r["eventName"].(string)
		for k := range r {
			if !known[k] {
				t.Fatalf("%s: key %s is in no real record", name, k)
			}
		}
		for _, k := range corpus.TopLevel.Always {
			if _, has := r[k]; !has {
				t.Fatalf("%s: missing always-present key %s", name, k)
			}
		}
		members := api.Services["iam.amazonaws.com"].Operations[name]
		if len(members) == 0 {
			t.Fatalf("%s is not an operation of the IAM API model", name)
		}
		for k := range r["requestParameters"].(map[string]any) {
			if !slices.Contains(members, k) {
				t.Fatalf("%s: requestParameters.%s is not an input member %v", name, k, members)
			}
		}
		if real, has := corpus.Events["iam.amazonaws.com:"+name]; has {
			if rv, has := real["requestParameters"]; has {
				if m := mismatches(skel(r["requestParameters"]), rv, ""); len(m) > 0 {
					t.Fatalf("%s requestParameters: %v", name, m)
				}
			}
		}
	}
	x := sanity.NewEnv(sdktest.World(), end-3*86400, end, false)
	if msgs := checkAll(t, x, decode(t, evs)); len(msgs) > 0 {
		t.Fatalf("sanity violations: %v", msgs)
	}
}

// Every built record has its catalog row, in awsEventRows once a flow emits it (UpdateAccessKey and DeleteAccessKey,
// through the credential plan) and parked in accessKeyRows until then: the documentation generator only accepts a
// row once an event emits it.
func TestKeyLifecycleCatalogRows(t *testing.T) {
	ok, _ := keyLifecycle(t, 7)
	rows := map[string]sdk.EventDoc{}
	for _, row := range accessKeyRows {
		rows[row.ID] = row.Doc
		if row.Doc.When == "" || row.Doc.UI == "" || row.Doc.Transitive == "" {
			t.Errorf("%s: incomplete row", row.ID)
		}
	}
	all := map[string]sdk.EventDoc{}
	for _, row := range awsEventRows {
		if _, dup := rows[row.ID]; dup {
			t.Errorf("%s is in both awsEventRows and accessKeyRows", row.ID)
		}
		all[row.ID] = row.Doc
	}
	for id, d := range rows {
		all[id] = d
	}
	seen := map[string]bool{}
	for _, e := range ok {
		id, _ := awsEventID(rec(e))
		seen[id] = true
		if _, has := all[id]; !has {
			t.Errorf("%s has no catalog row", id)
		}
	}
	for id := range rows {
		if !seen[id] {
			t.Errorf("row %s matches no builder", id)
		}
	}
}

func sameMap(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
