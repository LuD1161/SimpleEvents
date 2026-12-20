package apispec

import (
	"reflect"
	"strings"
	"testing"
)

// full is a spec with every kind of entry: ids of each kind, a name with a domain and one that extends another
// (a secret's name in its ARN), a shape holding numbers and a time as a
// JSON number of milliseconds ({epoch-ms}), a list and a string that goes on after a placeholder, a map keyed by a
// placeholder, a user among the callers,
// a service acting after a call through its service-linked role (under its own path, in a session the run draws),
// a function's execution role another service assumes (a session that is a name), the first service as its own
// event in another Region under AWS Internal, the second as its own event under its own name with additionalEventData,
// a message alone and a requestID it composed, the children of a call carrying its requestID ({call}), a call
// to another service's API in the caller's own session (through AWS Internal as its endpoint), a record
// with resources and with additionalEventData, a failed call that logs a response (as KMS does), one that logs
// the code alone, and a message template.
const full = `{"about":"a","service":"svc","source":"svc.amazonaws.com","model":"svc/2026-01-01",
 "operations":{"APICall":{"readOnly":false,"logged":"yes"},"Read":{"readOnly":true,"logged":"partial"},"Rotate":{"readOnly":false,"logged":"yes"}},
 "names":{"{r1}":{"key":"name","type":"db","what":"team","domain":"example.com"},"{r2}":{"key":"arn","type":"secret","of":"{r1}","what":"team"}},
 "ids":{"{i1}":{"kind":"hex","n":12},"{i2}":{"kind":"uuid"},"{i3}":{"kind":"base32","n":20},"{i4}":{"kind":"lower","n":10},"{i5}":{"kind":"digits","n":8},
         "{i6}":{"kind":"b64","n":43},"{i7}":{"kind":"b64url","n":300},"{i8}":{"prefix":"02:","kind":"hexpairs","n":5}},
 "shapes":{"s1":{"name":"{r1}","n":1.5,"m":2,"list":["{i1}","{r1}y"]},"s2":{"y":"{i2}","launchTime":"{epoch-ms}"},"s3":[{"arn":"arn:aws:svc:{region}:{account}:x/{r1}"},{"arn":"arn:aws:svc:{region}:{account}:secret/{r2}"}],
           "s4":{"rotation":"ON_DEMAND","context":{"{r1}":"on"}},"s5":{"keyMaterialId":"{i2}"}},
 "keysets":[["eventID"],["eventID","errorCode"]],
 "services":{"svc.amazonaws.com":{"role":"Role","session":"{i2}","path":"mrk.svc.amazonaws.com"},
             "rot.amazonaws.com":{"role":"{r1}","session":"{r1}","assumed_by":"lambda.amazonaws.com"}},
 "users":{"user":{"name":"{r1}","id":"{i3}","accessKey":"{i5}"}},
 "calls":[
  {"op":"APICall","caller":"ci","params":"s1","response":"s2","resources":"s3","pause":10,"keys":0,"additional":"s5",
   "after":[{"op":"Read","count":2,"pause":30,"keys":1,"params":null,"response":"s1"},
            {"op":"Read","request_id":"{call}:arn:aws:svc:{region}:{account}:x/{r1}","pause":1,"keys":1},
            {"op":"Rotate","service":"svc.amazonaws.com","event":"AwsServiceEvent","via":"AWS Internal","details":"s4","region":"{region2}","pause":5,"keys":0},
            {"op":"Delete","service":"rot.amazonaws.com","event":"AwsServiceEvent","via":"rot.amazonaws.com","additional":"s5","pause":5,"keys":1,
             "request_id":"Deletion-arn:aws:svc:{region}:{account}:x/{r1} at {time}","message":"The deletion of {r1} failed"},
            {"op":"GenerateKey","api":"kms.amazonaws.com","via":"svc.amazonaws.com","endpoint":"AWS Internal","read_only":true,"pause":1,"keys":1}]},
  {"op":"Read","caller":"user","message":"User {caller} on {action} at {time} {account2}","resources":null,"keys":1},
  {"op":"APICall","caller":"restricted","error":"AccessDenied","response":"s2","keys":1,"after":[{"op":"Sync","service":"rot.amazonaws.com","keys":1}]}
 ]}`

// Parse compiles every entry as the source reads it: placeholders without their braces, numbers as int64 or
// float64, strings with placeholders as parts, a message left nil when the record logs the code alone, and a
// record's resources as the list they are.
func TestParseCompilesEveryEntry(t *testing.T) {
	s, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if s.Model != "svc/2026-01-01" || s.Users["user"] != (User{Name: "r1", ID: "i3", AccessKey: "i5"}) ||
		s.Names["r1"] != (Name{Key: "name", Type: "db", What: "team", Domain: "example.com"}) ||
		s.Names["r2"] != (Name{Key: "arn", Type: "secret", What: "team", Of: "r1"}) || s.IDs["i1"] != (ID{Kind: "hex", N: 12}) ||
		s.IDs["i2"] != (ID{Kind: "uuid"}) || s.IDs["i6"] != (ID{Kind: "b64", N: 43}) || s.IDs["i7"] != (ID{Kind: "b64url", N: 300}) ||
		s.IDs["i8"] != (ID{Prefix: "02:", Kind: "hexpairs", N: 5}) || len(s.Keysets) != 2 ||
		s.Services["svc.amazonaws.com"] != (Service{Role: "Role", Session: "{i2}", Path: "mrk.svc.amazonaws.com"}) ||
		s.Services["rot.amazonaws.com"] != (Service{Role: "{r1}", Session: "{r1}", AssumedBy: "lambda.amazonaws.com"}) {
		t.Fatalf("model, users, names, ids, services or keysets: %+v", s)
	}
	c := s.Calls[0]
	p := c.Params.(map[string]any)
	if p["n"] != float64(1.5) || p["m"] != int64(2) || !reflect.DeepEqual(c.Response.(map[string]any)["y"], Parts{Ref("i2")}) ||
		!reflect.DeepEqual(c.Response.(map[string]any)["launchTime"], Parts{Ref("epoch-ms")}) ||
		len(c.Resources.([]any)) != 2 ||
		!reflect.DeepEqual(c.Resources.([]any)[1], map[string]any{"arn": Parts{"arn:aws:svc:", Ref("region"), ":", Ref("account"), ":secret/", Ref("r2")}}) ||
		c.Pause != 10 || c.Message != nil || c.Error != "" || c.Count != 0 || c.Region != "" || c.Event != "" || c.Details != nil ||
		!reflect.DeepEqual(c.Additional, map[string]any{"keyMaterialId": Parts{Ref("i2")}}) {
		t.Fatalf("first call: %+v", c)
	}
	list := p["list"].([]any)
	if !reflect.DeepEqual(list[0], Parts{Ref("i1")}) || len(list[1].(Parts)) != 2 || list[1].(Parts)[1] != "y" {
		t.Errorf("a string that goes on after its placeholder: %v", list)
	}
	a := c.After[0]
	if a.Op != "Read" || a.Count != 2 || a.Pause != 30 || a.Message != nil || a.Params != nil || a.Service != "" || a.Via != "" || a.Region != "" {
		t.Errorf("after: %+v", a)
	}
	// A record the service gave a requestID of its own: the call's requestID ({call}) and the secret's ARN.
	child := c.After[1]
	if want := (Parts{Ref("call"), ":arn:aws:svc:", Ref("region"), ":", Ref("account"), ":x/", Ref("r1")}); !reflect.DeepEqual(child.RequestID, want) || child.Message != nil {
		t.Errorf("composed requestID: %v", child.RequestID)
	}
	// A service event after the call: the service's name, the event type, the shape of its details and its Region.
	svc := c.After[2]
	if svc.Op != "Rotate" || svc.Service != "svc.amazonaws.com" || svc.Event != "AwsServiceEvent" || svc.Via != "AWS Internal" || svc.Region != "{region2}" || svc.Pause != 5 ||
		svc.Caller != "" || svc.Params != nil || svc.Response != nil || svc.RequestID != nil || svc.Message != nil ||
		svc.Details.(map[string]any)["rotation"] != "ON_DEMAND" {
		t.Errorf("service event: %+v", svc)
	}
	if context, ok := svc.Details.(map[string]any)["context"].(map[string]any); !ok || len(context) != 1 || context["{r1}"] != "on" {
		t.Errorf("a map keyed by a placeholder keeps its key: %v", context)
	}
	if refs := Refs(svc.Details); len(refs) != 1 || refs[0] != Ref("r1") {
		t.Errorf("the refs of the details, the map's key among them: %v", refs)
	}
	// A call to another service's API in the caller's own session, through this one: the API's service and the name it is made under.
	k := c.After[4]
	if k.Op != "GenerateKey" || k.Api != "kms.amazonaws.com" || k.Via != "svc.amazonaws.com" || k.Endpoint != "AWS Internal" || k.Caller != "" || k.Service != "" || k.Pause != 1 {
		t.Errorf("a call to another service's API: %+v", k)
	}
	// Read only: the operation's for the spec's own operations, the step's for a record of another service's API.
	if !k.ReadOnly || c.ReadOnly || !c.After[0].ReadOnly || c.After[2].ReadOnly {
		t.Errorf("read only: call %v, read %v, event %v, other API %v", c.ReadOnly, c.After[0].ReadOnly, c.After[2].ReadOnly, k.ReadOnly)
	}
	// A service event under the service's own name, with additionalEventData, a requestID it composed and why it failed.
	own := c.After[3]
	if own.Via != "rot.amazonaws.com" || own.Details != nil || !reflect.DeepEqual(own.Additional, map[string]any{"keyMaterialId": Parts{Ref("i2")}}) ||
		len(own.RequestID.(Parts)) != 8 || own.RequestID.(Parts)[0] != "Deletion-arn:aws:svc:" || own.RequestID.(Parts)[7] != Ref("time") ||
		len(own.Message.(Parts)) != 3 || own.Message.(Parts)[2] != " failed" || own.Error != "" {
		t.Errorf("service event under its own name: %+v", own)
	}
	if m := s.Calls[1].Message.(Parts); len(m) != 8 || m[1] != Ref("caller") || m[7] != Ref("account2") || s.Calls[1].Params != nil {
		t.Errorf("message: %v", m)
	}
	if d := s.Calls[2]; d.Error != "AccessDenied" || d.Params != nil || d.RequestID != nil || !reflect.DeepEqual(d.Response, c.Response) || d.After[0].Service != "rot.amazonaws.com" ||
		d.After[0].Count != 0 || d.After[0].Event != "" || d.After[0].Details != nil || d.After[0].RequestID != nil {
		t.Errorf("failed call: %+v", d)
	}
	var names, ids int
	for _, r := range Refs(s.Calls[0].Params) {
		if r == Ref("r1") {
			names++
		}
		if r == Ref("i1") {
			ids++
		}
	}
	if names != 2 || ids != 1 {
		t.Errorf("refs of the first shape: %v", Refs(s.Calls[0].Params))
	}
}

// A map's key is a placeholder when it is one alone; RegionIndex is N of regionN.
func TestKeyRefAndRegionIndex(t *testing.T) {
	for k, want := range map[string]Ref{"{r1}": "r1", "{i2}": "i2", "{region2}": "region2", "{account}": "account"} {
		if r, ok := KeyRef(k); !ok || r != want {
			t.Errorf("KeyRef(%q) = %q, %v", k, r, ok)
		}
	}
	for _, k := range []string{"{r1}x", "r1", "{}", "{r 1}", "{", "x{r1}"} {
		if r, ok := KeyRef(k); ok {
			t.Errorf("KeyRef(%q) = %q, want no placeholder", k, r)
		}
	}
	for r, want := range map[Ref]int{"region": 0, "region2": 2, "region12": 12} {
		if RegionIndex(r) != want {
			t.Errorf("RegionIndex(%s) = %d, want %d", r, RegionIndex(r), want)
		}
	}
}

// Parse fails on a file that breaks the format anywhere, naming the place: each error branch of the format.
func TestParseRejectsEveryBreak(t *testing.T) {
	replace := func(old, new string) string {
		t.Helper()
		if strings.Count(full, old) != 1 {
			t.Fatalf("%q appears %d times", old, strings.Count(full, old))
		}
		return strings.Replace(full, old, new, 1)
	}
	for _, tc := range []struct{ name, text, want string }{
		{"not JSON", full[:len(full)-1], "unexpected end"},
		{"no service", `{"service":"","source":"s"}`, "apispec: service, source, shapes, keysets and calls are required"},
		{"id of no character", replace(`"{i1}":{"kind":"hex","n":12}`, `"{i1}":{"kind":"hex","n":0}`), "i1: id of 0 characters"},
		{"id too long", replace(`"{i1}":{"kind":"hex","n":12}`, `"{i1}":{"kind":"hex","n":129}`), "i1: id of 129 characters"},
		{"id of unknown kind", replace(`"{i1}":{"kind":"hex","n":12}`, `"{i1}":{"kind":"oct","n":12}`), `i1: unknown id kind "oct"`},
		{"a digest too long", replace(`"{i6}":{"kind":"b64","n":43}`, `"{i6}":{"kind":"b64","n":129}`), "i6: id of 129 characters"},
		{"an encoded message too long", replace(`"{i7}":{"kind":"b64url","n":300}`, `"{i7}":{"kind":"b64url","n":4097}`), "i7: id of 4097 characters"},
		{"shape id", replace(`"shapes":{"s1":{`, `"shapes":{"x1":{`), `shape id "x1"`},
		{"name no bound", replace(`"s1":{"name":"{r1}"`, `"s1":{"name":"{r7}"`), "r7 names no bound name"},
		{"id no bound", replace(`"y":"{i2}"`, `"y":"{i9}"`), "i9 names no bound id"},
		{"an endpoint that is not AWS Internal", replace(`"endpoint":"AWS Internal"`, `"endpoint":"svc.amazonaws.com"`), `endpoint "svc.amazonaws.com" is not AWS Internal`},
		{"an endpoint on a service event", replace(`"op":"Rotate","service":"svc.amazonaws.com","event":"AwsServiceEvent","via":"AWS Internal",`,
			`"op":"Rotate","service":"svc.amazonaws.com","event":"AwsServiceEvent","via":"AWS Internal","endpoint":"AWS Internal",`),
			"endpoint is for a record logged through a service"},
		{"an endpoint on the caller's own record", replace(`"op":"Sync","service":"rot.amazonaws.com","keys":1`, `"op":"Sync","service":"rot.amazonaws.com","endpoint":"AWS Internal","keys":1`),
			"endpoint is for a record logged through a service"},
		{"map key no bound", replace(`"context":{"{r1}":"on"}`, `"context":{"{r7}":"on"}`), "shape s4: r7 names no bound name"},
		{"keyset", replace(`"resources":"s3","pause":10,"keys":0`, `"resources":"s3","pause":10,"keys":5`), "keyset 5"},
		{"unknown service", replace(`"service":"rot.amazonaws.com","keys":1}`, `"service":"other.amazonaws.com","keys":1}`), `unknown service "other.amazonaws.com"`},
		{"operation unknown", replace(`"op":"Sync","service":"rot.amazonaws.com","keys":1`, `"op":"Sync","keys":1`), "Sync is not an operation of the spec"},
		{"caller unknown", replace(`"caller":"user"`, `"caller":"nobody"`), `caller "nobody"`},
		{"call without caller", replace(`"op":"APICall","caller":"ci"`, `"op":"APICall","caller":""`), "a call is made by ci, restricted or a user"},
		{"call by a service", replace(`"caller":"restricted","error"`, `"caller":"restricted","service":"svc.amazonaws.com","error"`), "a call is made by ci, restricted or a user"},
		{"user id no bound", replace(`"id":"{i3}"`, `"id":"{i9}"`), "user user: i9 names no bound id"},
		{"region of a step", replace(`"region":"{region2}"`, `"region":"region2"`), `region "region2"`},
		{"event type", replace(`"event":"AwsServiceEvent","via":"AWS Internal"`, `"event":"AwsInternal","via":"AWS Internal"`), `unknown event type "AwsInternal"`},
		{"details without event", replace(`"event":"AwsServiceEvent","via":"AWS Internal",`, ``), "serviceEventDetails only with eventType AwsServiceEvent"},
		{"event without details or additional", replace(`"details":"s4"`, `"details":null`), "a service event says what it did"},
		{"event without via", replace(`"via":"AWS Internal",`, ``), "a service event says under what name it acts"},
		{"service event without service", replace(`"service":"svc.amazonaws.com","event"`, `"event"`), "a service event names its service"},
		{"role without session", replace(`"role":"Role","session":"{i2}"`, `"role":"Role"`), "service svc.amazonaws.com: no role or session"},
		{"a role placeholder no service assumes", replace(`"session":"{r1}","assumed_by":"lambda.amazonaws.com"`, `"session":"{r1}"`),
			`service rot.amazonaws.com: role "{r1}" is a name placeholder: only a role another service assumes (assumed_by) is the account's own`},
		{"session a placeholder inside a string", replace(`"session":"{i2}"`, `"session":"sess-{i2}"`), `session "sess-{i2}" is a name or an id placeholder`},
		{"session no bound id", replace(`"session":"{i2}"`, `"session":"{i9}"`), "service svc.amazonaws.com session: i9 names no bound id"},
		{"session name no bound", replace(`"role":"{r1}","session":"{r1}","assumed_by"`, `"role":"{r1}","session":"{r7}","assumed_by"`), "service rot.amazonaws.com session: r7 names no bound name"},
		{"call in a message", replace(`at {time} {account2}`, `at {time} {call}`), "{call} is only for a request_id"},
		{"call in a call's request_id", replace(`{"op":"Read","caller":"user","message"`, `{"op":"Read","caller":"user","request_id":"{call}","message"`), "{call} is only for a request_id"},
		{"call in a shape", replace(`"s2":{"y":"{i2}","launchTime":"{epoch-ms}"}`, `"s2":{"y":"{i2}","launchTime":"{call}"}`), "shape s2: {call} is only for a request_id"},
		{"a name extending one that is not bound", replace(`"of":"{r1}"`, `"of":"{r7}"`), "name {r2}: of {r7} names no bound name"},
		{"a name extending itself", replace(`"of":"{r1}"`, `"of":"{r2}"`), "name {r2}: extends {r2}, itself or a name that extends it"},
		{"two names extending each other", replace(`"what":"team","domain"`, `"of":"{r2}","what":"team","domain"`), "name {r1}: extends {r1}, itself or a name that extends it"},
		{"the API of this spec's own service", replace(`"api":"kms.amazonaws.com"`, `"api":"svc.amazonaws.com"`), `api "svc.amazonaws.com" is another service's DNS name`},
		{"an API that is no DNS name", replace(`"api":"kms.amazonaws.com"`, `"api":"KMS"`), `api "KMS" is another service's DNS name`},
		{"another service's API without via", replace(`"api":"kms.amazonaws.com","via":"svc.amazonaws.com"`, `"api":"kms.amazonaws.com"`), "a call to another service's API is made through this one (via)"},
		{"read_only on the spec's own operation", replace(`"op":"Rotate","service"`, `"op":"Rotate","read_only":true,"service"`), "read_only is for a record of another service's API or a service event; Rotate is the spec's own operation"},
	} {
		if _, err := Parse([]byte(tc.text)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want an error naming %q", tc.name, err, tc.want)
		}
	}
	// A step that names no shape.
	broken := strings.Replace(full, `"response":"s2"`, `"response":"s9"`, 1)
	if _, err := Parse([]byte(broken)); err == nil || !strings.Contains(err.Error(), "no shape s9") {
		t.Errorf("missing shape accepted: %v", err)
	}
}
