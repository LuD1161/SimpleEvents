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
// a function's execution role another service assumes (a session that is a name), an instance profile keyed by
// EC2 whose records are this service's own (source, in_scope_of, role_delivery), a record before the first call
// (before) whose issuer is not the role's id, a role with several sessions (one per record: the instance, a
// constant, the caller's own), a record with AWS Internal as its source, one with the scope alone as its identity,
// one the service makes as itself (identity service), a call whose record names another endpoint (host), a time as
// a JSON number of seconds ({epoch-s}),
// the first service as its own
// event in another Region under AWS Internal, the second as its own event under its own name with additionalEventData,
// a message alone and a requestID it composed, the children of a call carrying its requestID ({call}), a call
// to another service's API in the caller's own session (through this one as its endpoint, or the caller's own), a
// record with resources and with additionalEventData, a failed call that logs a response (as KMS does), one that
// logs the code alone, and a message template.
const full = `{"about":"a","service":"svc","source":"svc.amazonaws.com","model":"svc/2026-01-01",
 "operations":{"APICall":{"readOnly":false,"logged":"yes"},"Read":{"readOnly":true,"logged":"partial"},"Rotate":{"readOnly":false,"logged":"yes"},
               "Register":{"readOnly":false,"logged":"yes"},"Control":{"readOnly":false,"logged":"yes"},"Open":{"readOnly":false,"logged":"yes"},"Send":{"readOnly":false,"logged":"yes"}},
 "names":{"{r1}":{"key":"name","type":"db","what":"team","domain":"example.com"},"{r2}":{"key":"arn","type":"secret","of":"{r1}","what":"team"}},
 "ids":{"{i1}":{"kind":"hex","n":12},"{i2}":{"kind":"uuid"},"{i3}":{"kind":"base32","n":20},"{i4}":{"kind":"lower","n":10},"{i5}":{"kind":"digits","n":8},
         "{i6}":{"kind":"b64","n":43},"{i7}":{"kind":"b64url","n":300},"{i8}":{"prefix":"02:","kind":"hexpairs","n":5}},
 "shapes":{"s1":{"name":"{r1}","n":1.5,"m":2,"list":["{i1}","{r1}y"]},"s2":{"y":"{i2}","launchTime":"{epoch-ms}","startTime":"{epoch-s}"},"s3":[{"arn":"arn:aws:svc:{region}:{account}:x/{r1}"},{"arn":"arn:aws:svc:{region}:{account}:secret/{r2}"}],
           "s4":{"rotation":"ON_DEMAND","context":{"{r1}":"on"}},"s5":{"keyMaterialId":"{i2}"},
           "s6":{"issuerType":"AWS::EC2::Instance","credentialsIssuedTo":"arn:aws:ec2:{region}:{account}:instance/{i3}"}},
 "keysets":[["eventID"],["eventID","errorCode"]],
 "services":{"svc.amazonaws.com":{"role":"Role","session":"{i2}","path":"mrk.svc.amazonaws.com"},
             "rot.amazonaws.com":{"role":"{r1}","session":"{r1}","assumed_by":"lambda.amazonaws.com"},
             "ec2.amazonaws.com":{"role":"{r1}","session":"{i3}","assumed_by":"ec2.amazonaws.com","source":"svc.amazonaws.com","in_scope_of":"s6","role_delivery":"2.0"}},
 "users":{"user":{"name":"{r1}","id":"{i3}","accessKey":"{i5}"}},
 "before":[{"op":"Register","service":"ec2.amazonaws.com","session":"{i3}","issuer":"{account}:aws:ec2-instance","params":"s1","response":"s2","pause":0,"keys":0}],
 "calls":[
  {"op":"APICall","caller":"ci","params":"s1","response":"s2","resources":"s3","pause":10,"keys":0,"additional":"s5",
   "after":[{"op":"Read","count":2,"pause":30,"keys":1,"params":null,"response":"s1","data":true},
            {"op":"Read","request_id":"{call}:arn:aws:svc:{region}:{account}:x/{r1}","pause":1,"keys":1},
            {"op":"Rotate","service":"svc.amazonaws.com","event":"AwsServiceEvent","via":"AWS Internal","details":"s4","region":"{region2}","pause":5,"keys":0},
            {"op":"Delete","service":"rot.amazonaws.com","event":"AwsServiceEvent","via":"rot.amazonaws.com","additional":"s5","pause":5,"keys":1,
             "request_id":"Deletion-arn:aws:svc:{region}:{account}:x/{r1} at {time}","message":"The deletion of {r1} failed"},
            {"op":"GenerateKey","api":"kms.amazonaws.com","via":"svc.amazonaws.com","endpoint":"AWS Internal","read_only":true,"pause":1,"keys":1},
            {"op":"CreateKey","api":"kms.amazonaws.com","params":"s1","pause":1,"keys":1},
            {"op":"Control","service":"ec2.amazonaws.com","session":"{i3}","source":"AWS Internal","host":"svcmessages.{region}.amazonaws.com","response":"s1","pause":2,"keys":0},
            {"op":"Open","service":"ec2.amazonaws.com","identity":"scope","params":"s1","pause":2,"keys":0},
            {"op":"Send","service":"svc.amazonaws.com","session":"{caller-session}","pause":5,"keys":0},
            {"op":"Send","service":"svc.amazonaws.com","session":"StateManagerService","pause":5,"keys":0},
            {"op":"APICall","identity":"service","via":"svc.amazonaws.com","params":"s1","pause":1,"keys":0}]},
  {"op":"Read","caller":"user","host":"stream-svc.{region}.amazonaws.com","message":"User {caller} on {action} at {time} {account2}","resources":null,"keys":1},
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
		s.Services["rot.amazonaws.com"] != (Service{Role: "{r1}", Session: "{r1}", AssumedBy: "lambda.amazonaws.com"}) ||
		s.Services["ec2.amazonaws.com"] != (Service{Role: "{r1}", Session: "{i3}", AssumedBy: "ec2.amazonaws.com", Source: "svc.amazonaws.com", InScopeOf: "s6", RoleDelivery: "2.0"}) {
		t.Fatalf("model, users, names, ids, services or keysets: %+v", s)
	}
	c := s.Calls[0]
	p := c.Params.(map[string]any)
	if p["n"] != float64(1.5) || p["m"] != int64(2) || !reflect.DeepEqual(c.Response.(map[string]any)["y"], Parts{Ref("i2")}) ||
		!reflect.DeepEqual(c.Response.(map[string]any)["launchTime"], Parts{Ref("epoch-ms")}) ||
		!reflect.DeepEqual(c.Response.(map[string]any)["startTime"], Parts{Ref("epoch-s")}) ||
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
	if a.Op != "Read" || a.Count != 2 || a.Pause != 30 || a.Message != nil || a.Params != nil || a.Service != "" || a.Via != "" || a.Region != "" ||
		!a.Data || c.Data { // a data event (CloudWatch's metric reads), and a management event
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
	// A call to another service's API in the caller's own session, through this one: the API's service and the name it is made under;
	// and one the caller made itself.
	k := c.After[4]
	if k.Op != "GenerateKey" || k.Api != "kms.amazonaws.com" || k.Via != "svc.amazonaws.com" || k.Endpoint != "AWS Internal" || k.Caller != "" || k.Service != "" || k.Pause != 1 {
		t.Errorf("a call to another service's API: %+v", k)
	}
	// Read only: the operation's for the spec's own operations, the step's for a record of another service's API.
	if mine := c.After[5]; !k.ReadOnly || c.ReadOnly || !c.After[0].ReadOnly || c.After[2].ReadOnly || mine.ReadOnly || mine.Via != "" || mine.Endpoint != "" ||
		len(c.After) != 11 || !reflect.DeepEqual(mine.Params, c.Params) {
		t.Errorf("read only: call %v, read %v, event %v, other API %v, the caller's own %v", c.ReadOnly, c.After[0].ReadOnly, c.After[2].ReadOnly, k.ReadOnly, mine)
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
	// A record before the first call, and the role behind it: an instance profile keyed by EC2, whose records are
	// this spec's own, a session per record, the scope alone as identity, AWS's network as the source, and an issuer
	// that is not the role's id.
	b := s.Before[0]
	if len(s.Before) != 1 || b.Op != "Register" || b.Service != "ec2.amazonaws.com" || b.Session != "{i3}" || b.Pause != 0 ||
		!reflect.DeepEqual(b.Issuer, Parts{Ref("account"), ":aws:ec2-instance"}) || !reflect.DeepEqual(b.Params, c.Params) || b.Caller != "" {
		t.Errorf("before: %+v", b)
	}
	if want := (Parts{"arn:aws:ec2:", Ref("region"), ":", Ref("account"), ":instance/", Ref("i3")}); !reflect.DeepEqual(s.Shapes["s6"].(map[string]any)["credentialsIssuedTo"], want) {
		t.Errorf("the instance the credentials were issued to: %v", s.Shapes["s6"])
	}
	ctl, open, caller, own := c.After[6], c.After[7], c.After[8], c.After[9]
	if ctl.Source != AWSInternal || ctl.Session != "{i3}" || ctl.Identity != "" || open.Identity != "scope" || open.Session != "" || open.Source != "" ||
		caller.Session != "{caller-session}" || own.Session != "StateManagerService" || own.Service != "svc.amazonaws.com" || own.Issuer != nil {
		t.Errorf("a role with several sessions, the scope alone, AWS Internal: %+v %+v %+v %+v", ctl, open, caller, own)
	}
	if want := (Parts{"svcmessages.", Ref("region"), ".amazonaws.com"}); !reflect.DeepEqual(ctl.Host, want) || open.Host != nil {
		t.Errorf("the host tlsDetails names, on the record from AWS Internal alone: %+v, %+v", ctl.Host, open.Host)
	}
	// The service acting as itself, under its own name; a call whose record names another of the service's endpoints.
	if self := c.After[10]; self.Identity != IdentityService || self.Via != "svc.amazonaws.com" || self.Service != "" || self.Caller != "" || self.Session != "" {
		t.Errorf("the service as itself: %+v", self)
	}
	if _, err := Parse([]byte(strings.Replace(full, `"identity":"service","via":"svc.amazonaws.com"`, `"identity":"service","via":"svc.amazonaws.com","api":"sts.amazonaws.com"`, 1))); err != nil {
		t.Errorf("a service calling another API in its own name: %v", err)
	}
	if want := (Parts{"stream-svc.", Ref("region"), ".amazonaws.com"}); !reflect.DeepEqual(s.Calls[1].Host, want) || c.Host != nil {
		t.Errorf("the host a call's record names: %+v", s.Calls[1].Host)
	}
	// A call the service logs under another name than the operation's (Sign-In's CreateOAuth2TokenWithIAM is
	// logged as CreateOAuth2Token), on a host of the dual-stack or the sign-in service's OAuth domain: the Region's
	// placeholder may come first.
	for host, want := range map[string]Parts{
		"svc.{region}.api.aws":       {"svc.", Ref("region"), ".api.aws"},
		"{region2}.oauth.signin.aws": {Ref("region2"), ".oauth.signin.aws"},
	} {
		named, err := Parse([]byte(strings.Replace(full, `"caller":"user","host":"stream-svc.{region}.amazonaws.com"`, `"caller":"user","name":"ReadThing","host":"`+host+`"`, 1)))
		if err != nil {
			t.Fatalf("a call logged under another name on %s: %v", host, err)
		}
		if got := named.Calls[1]; got.Name != "ReadThing" || got.Op != "Read" || !reflect.DeepEqual(got.Host, want) {
			t.Errorf("a call logged under another name on %s: %+v", host, got.Step)
		}
	}
	if s.Calls[1].Name != "" {
		t.Errorf("a call logged under its operation's name names one: %q", s.Calls[1].Name)
	}
	// A service whose session is the caller's own.
	if s, err := Parse([]byte(strings.Replace(full, `"role":"Role","session":"{i2}"`, `"role":"Role","session":"{caller-session}"`, 1))); err != nil || s.Services["svc.amazonaws.com"].Session != "{caller-session}" {
		t.Errorf("a service in the caller's session: %v", err)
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
	if r, ok := KeyRef("{time+900}"); !ok || r != "time+900" || RefKind(r) != "time" || TimeOffset(r) != 900 {
		t.Errorf("{time+900}: %q %v, kind %s, offset %d", r, ok, RefKind(r), TimeOffset(r))
	}
	for _, r := range []Ref{"time", "time-ms", "r1"} {
		if TimeOffset(r) != 0 {
			t.Errorf("TimeOffset(%s) = %d, want 0", r, TimeOffset(r))
		}
	}
	if _, ok := KeyRef("{time+0}"); ok {
		t.Error("{time+0} is a placeholder")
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
		{"a public key too long", replace(`"{i6}":{"kind":"b64","n":43}`, `"{i6}":{"kind":"b64","n":4097}`), "i6: id of 4097 characters"},
		{"an encoded message too long", replace(`"{i7}":{"kind":"b64url","n":300}`, `"{i7}":{"kind":"b64url","n":4097}`), "i7: id of 4097 characters"},
		{"shape id", replace(`"shapes":{"s1":{`, `"shapes":{"x1":{`), `shape id "x1"`},
		{"name no bound", replace(`"s1":{"name":"{r1}"`, `"s1":{"name":"{r7}"`), "r7 names no bound name"},
		{"id no bound", replace(`"y":"{i2}"`, `"y":"{i9}"`), "i9 names no bound id"},
		{"an endpoint that is not AWS Internal", replace(`"endpoint":"AWS Internal"`, `"endpoint":"svc.example.org"`), `endpoint "svc.example.org" is not AWS Internal or an AWS host`},
		{"a host that is not a name under amazonaws.com", replace(`"host":"svcmessages.{region}.amazonaws.com"`, `"host":"svcmessages.example.org"`), `host "svcmessages.example.org" is a name under amazonaws.com`},
		{"a host naming the caller", replace(`"host":"svcmessages.{region}.amazonaws.com"`, `"host":"{caller}.svc.amazonaws.com"`), `host "{caller}.svc.amazonaws.com" is a name under amazonaws.com`},
		{"a host naming no bound name", replace(`"host":"svcmessages.{region}.amazonaws.com"`, `"host":"{r9}.svc.amazonaws.com"`), "host: r9 names no bound name"},
		{"a host on a record logged through a service", replace(`"op":"GenerateKey","api":"kms.amazonaws.com","via":"svc.amazonaws.com","endpoint":"AWS Internal",`,
			`"op":"GenerateKey","api":"kms.amazonaws.com","via":"svc.amazonaws.com","endpoint":"AWS Internal","host":"svcmessages.{region}.amazonaws.com",`), "host is for a record with tlsDetails"},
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
		{"a service event in the caller's session through a service", replace(`"service":"svc.amazonaws.com","event"`, `"event"`), "a service event in the caller's session is logged as the caller's, through no service"},
		{"role without session", replace(`"role":"Role","session":"{i2}"`, `"role":"Role"`), "service svc.amazonaws.com: no role or session"},
		{"a role placeholder no service assumes", replace(`"session":"{r1}","assumed_by":"lambda.amazonaws.com"`, `"session":"{r1}"`),
			`service rot.amazonaws.com: role "{r1}" is a name placeholder: only a role another service assumes (assumed_by) is the account's own`},
		{"session a time inside a string", replace(`"session":"{i2}"`, `"session":"sess-{time}"`), `session "sess-{time}" is a name or an id placeholder`},
		{"session with two placeholders", replace(`"session":"{i2}"`, `"session":"{i2}-{i2}"`), `session "{i2}-{i2}" is a name or an id placeholder`},
		{"session template naming no id", replace(`"session":"{i2}"`, `"session":"sess-{i9}"`), "service svc.amazonaws.com session: i9 names no bound id"},
		{"session no bound id", replace(`"session":"{i2}"`, `"session":"{i9}"`), "service svc.amazonaws.com session: i9 names no bound id"},
		{"session name no bound", replace(`"role":"{r1}","session":"{r1}","assumed_by"`, `"role":"{r1}","session":"{r7}","assumed_by"`), "service rot.amazonaws.com session: r7 names no bound name"},
		{"call in a message", replace(`at {time} {account2}`, `at {time} {call}`), "{call} is only for a request_id"},
		{"call in a call's request_id", replace(`{"op":"Read","caller":"user","host"`, `{"op":"Read","caller":"user","request_id":"{call}","host"`), "{call} is only for a request_id"},
		{"call in a shape", replace(`"s2":{"y":"{i2}","launchTime":"{epoch-ms}","startTime":"{epoch-s}"}`, `"s2":{"y":"{i2}","launchTime":"{call}"}`), "before 0 (Register): {call} is only for a request_id"},
		{"a name extending one that is not bound", replace(`"of":"{r1}"`, `"of":"{r7}"`), "name {r2}: of {r7} names no bound name"},
		{"a name extending itself", replace(`"of":"{r1}"`, `"of":"{r2}"`), "name {r2}: extends {r2}, itself or a name that extends it"},
		{"two names extending each other", replace(`"what":"team","domain"`, `"of":"{r2}","what":"team","domain"`), "name {r1}: extends {r1}, itself or a name that extends it"},
		{"the API of this spec's own service for an operation it lists", replace(`"op":"GenerateKey","api":"kms.amazonaws.com","via"`, `"op":"Read","api":"svc.amazonaws.com","via"`),
			`api "svc.amazonaws.com" is another service's DNS name`},
		{"an API that is no DNS name", replace(`"api":"kms.amazonaws.com","via"`, `"api":"KMS","via"`), `api "KMS" is another service's DNS name`},
		{"an endpoint on the caller's own call to another API", replace(`"op":"CreateKey","api"`, `"op":"CreateKey","endpoint":"AWS Internal","api"`), "endpoint is for a record logged through a service"},
		{"read_only on the spec's own operation", replace(`"op":"Rotate","service"`, `"op":"Rotate","read_only":true,"service"`), "read_only is for a record of another service's API or a service event; Rotate is the spec's own operation"},
		{"a session on a caller's record", replace(`"caller":"user","host"`, `"caller":"user","session":"x","host"`), "session is for a record of a service's role"},
		{"a session on a service event", replace(`"event":"AwsServiceEvent","via":"AWS Internal",`, `"event":"AwsServiceEvent","session":"x","via":"AWS Internal",`), "session is for a record of a service's role"},
		{"a session on another service's API", replace(`"op":"CreateKey","api"`, `"op":"CreateKey","session":"x","api"`), "session is for a record of a service's role"},
		{"a session with a time inside", replace(`"session":"StateManagerService"`, `"session":"sess-{time}"`), `session "sess-{time}" is a constant, or {caller-session}, {account} or a name or an id placeholder within constant text`},
		{"a session template naming no id", replace(`"session":"StateManagerService"`, `"session":"sess-{i9}"`), "i9 names no bound id"},
		{"a session naming no id", replace(`"session":"{caller-session}"`, `"session":"{i9}"`), "i9 names no bound id"},
		{"an identity that is not the scope", replace(`"identity":"scope"`, `"identity":"account"`), `identity "account"`},
		{"the service as itself under no service's name", replace(`"identity":"service","via":"svc.amazonaws.com"`, `"identity":"service","via":"Some Service"`),
			"a record of a service acting as itself is logged under a service's name"},
		{"the service as itself with a host", replace(`"identity":"service","via":"svc.amazonaws.com"`, `"identity":"service","via":"svc.amazonaws.com","host":"stream-svc.{region}.amazonaws.com"`),
			"host is for a record with tlsDetails"},
		{"a call's host that is not a name under amazonaws.com", replace(`"host":"stream-svc.{region}.amazonaws.com"`, `"host":"stream.example.org"`), `host "stream.example.org" is a name under amazonaws.com`},
		{"an AWS service's identity without the service", replace(`"op":"CreateKey","api"`, `"op":"CreateKey","identity":"service","api"`), "logged under a service's name"},
		{"an AWS service's identity with a role", replace(`"op":"Open","service":"ec2.amazonaws.com","identity":"scope"`, `"op":"Open","service":"ec2.amazonaws.com","via":"x.amazonaws.com","identity":"service"`),
			"names no role or service event"},
		{"an AWS service's identity to this spec's own API", replace(`"op":"CreateKey","api":"kms.amazonaws.com"`, `"op":"Read","api":"svc.amazonaws.com","identity":"service","via":"x.amazonaws.com"`),
			`api "svc.amazonaws.com" is another service's DNS name`},
		{"an identity on a caller's record", replace(`"caller":"user","host"`, `"caller":"user","identity":"scope","host"`), "identity is for a record of a service's role"},
		{"a source that is not AWS Internal", replace(`"source":"AWS Internal"`, `"source":"AWS Anything"`), `source "AWS Anything" is not AWS Internal`},
		{"a source with a via", replace(`"source":"AWS Internal","host"`, `"source":"AWS Internal","via":"svc.amazonaws.com","host"`), "source and via both say where the call came from"},
		{"a source on a caller's record", replace(`"op":"CreateKey","api"`, `"op":"CreateKey","source":"AWS Internal","api"`), "source is for a record of a service's role"},
		{"an issuer on a caller's record", replace(`"caller":"user","host"`, `"caller":"user","issuer":"{account}","host"`), "issuer is for a record of a service's role"},
		{"an issuer naming no id", replace(`"issuer":"{account}:aws:ec2-instance"`, `"issuer":"{i9}:aws:ec2-instance"`), "issuer: i9 names no bound id"},
		{"a service source no service assumes the role", replace(`"assumed_by":"ec2.amazonaws.com","source":"svc.amazonaws.com","in_scope_of":"s6"`, `"source":"svc.amazonaws.com","in_scope_of":"s6"`),
			`service ec2.amazonaws.com: source "svc.amazonaws.com" is the eventSource of the role's records, for a role another service assumes`},
		{"a service source that is the service itself", replace(`"source":"svc.amazonaws.com","in_scope_of"`, `"source":"ec2.amazonaws.com","in_scope_of"`),
			`service ec2.amazonaws.com: source "ec2.amazonaws.com" is the eventSource of the role's records, for a role another service assumes`},
		{"a service source that is no DNS name", replace(`"source":"svc.amazonaws.com","in_scope_of"`, `"source":"Other","in_scope_of"`),
			`service ec2.amazonaws.com: source "Other" is the eventSource of the role's records, for a role another service assumes`},
		{"the service as itself under a name that is no service's", replace(`"identity":"service","via":"svc.amazonaws.com","params"`, `"identity":"service","via":"AWS Other","params"`),
			`a record of a service acting as itself is logged under a service's name (via "AWS Other")`},
		{"in_scope_of without the service that assumes the role", replace(`"assumed_by":"ec2.amazonaws.com","source":"svc.amazonaws.com","in_scope_of":"s6"`, `"source":"svc.amazonaws.com","in_scope_of":"s6"`),
			"service ec2.amazonaws.com: in_scope_of is for a role another service assumes (an EC2 instance profile)"},
		{"in_scope_of naming no shape", replace(`"in_scope_of":"s6"`, `"in_scope_of":"s9"`), "service ec2.amazonaws.com: no shape s9"},
		{"role_delivery without in_scope_of", replace(`"in_scope_of":"s6","role_delivery"`, `"role_delivery"`), "role_delivery says how the credentials of an instance profile (in_scope_of) reached the instance"},
		{"a name that is the operation's own", replace(`"caller":"user","host"`, `"caller":"user","name":"Read","host"`), `name "Read" is the operation's own: leave it out`},
		{"a host under api.aws without the Region", replace(`"host":"svcmessages.{region}.amazonaws.com"`, `"host":"svc.api.aws"`), `host "svc.api.aws" is a name under amazonaws.com`},
		{"a host under another domain of AWS's", replace(`"host":"svcmessages.{region}.amazonaws.com"`, `"host":"svc.{region}.aws.dev"`), `host "svc.{region}.aws.dev" is a name under amazonaws.com`},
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

// The roles ECS assumes for a task: each keyed by the service and the role's what (the review tells them apart),
// its records another service's (source), the task as its scope; ECS assuming a role in STS as itself, once from
// AWS Internal.
func TestParseTaskRoles(t *testing.T) {
	text := strings.Replace(full, `"s6":{`, `"s9":{"issuerType":"AWS::ECS::Task","credentialsIssuedTo":"arn:aws:ecs:{region}:{account}:task/{r1}/{i1}"},"s6":{`, 1)
	text = strings.Replace(text, `"services":{`, `"services":{"task.amazonaws.com/task-role":{"role":"{r1}","session":"{i1}","assumed_by":"task.amazonaws.com","source":"other.amazonaws.com","in_scope_of":"s9"},`, 1)
	text = strings.Replace(text, `{"op":"APICall","identity":"service","via":"svc.amazonaws.com","params":"s1","pause":1,"keys":0}]}`,
		`{"op":"APICall","identity":"service","via":"svc.amazonaws.com","params":"s1","pause":1,"keys":0},
            {"op":"AssumeRole","api":"sts.amazonaws.com","identity":"service","via":"AWS Internal","pause":1,"keys":0},
            {"op":"GetParameters","service":"task.amazonaws.com/task-role","pause":1,"keys":0}]}`, 1)
	s, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	after := s.Calls[0].After
	internal, task := after[len(after)-2], after[len(after)-1]
	if internal.Via != AWSInternal || internal.Identity != IdentityService || internal.Api != "sts.amazonaws.com" || task.Service != "task.amazonaws.com/task-role" ||
		s.Services["task.amazonaws.com/task-role"] != (Service{Role: "{r1}", Session: "{i1}", AssumedBy: "task.amazonaws.com", Source: "other.amazonaws.com", InScopeOf: "s9"}) {
		t.Errorf("AWS Internal as itself, a task's role: %+v %+v %+v", internal, task, s.Services["task.amazonaws.com/task-role"])
	}
}

// The callers other than the job and the role without permissions: an IAM user with its key or with temporary
// credentials, a session of a role the run assumed (with its session name and source identity) and a SAML user
// (no key). A name may be an email address, and a call may name a service's global endpoint.
func TestParseOtherCallers(t *testing.T) {
	users := `"users":{"user":{"name":"{r1}","id":"{i3}","accessKey":"{i5}"},"tok":{"kind":"token","name":"{r1}","id":"{i3}","accessKey":"{i1}"},` +
		`"role-a":{"kind":"role","name":"{r1}","id":"{i3}","accessKey":"{i5}","session":"{r2}","source_identity":"{r1}"},"saml":{"kind":"saml","name":"{r1}","id":"{i6}"}}`
	text := strings.Replace(full, `"users":{"user":{"name":"{r1}","id":"{i3}","accessKey":"{i5}"}}`, users, 1)
	text = strings.Replace(text, `"what":"team","domain":"example.com"}`, `"what":"team","domain":"example.com","mail":"example.com"}`, 1)
	text = strings.Replace(text, `{"op":"Read","caller":"user","host":"stream-svc.{region}.amazonaws.com","message"`, `{"op":"Read","caller":"role-a","host":"svc.amazonaws.com","message"`, 1)
	s, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if s.Users["role-a"] != (User{Kind: "role", Name: "r1", ID: "i3", AccessKey: "i5", Session: "r2", SourceIdentity: "r1"}) ||
		s.Users["saml"] != (User{Kind: "saml", Name: "r1", ID: "i6"}) || s.Users["tok"].Kind != "token" || s.Names["r1"].Mail != "example.com" ||
		s.Calls[1].Caller != "role-a" || s.Calls[1].Host != "svc.amazonaws.com" {
		t.Fatalf("users %+v, call %+v", s.Users, s.Calls[1])
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"an unknown kind", `"kind":"token"`, `"kind":"robot"`, `user tok: unknown kind "robot"`},
		{"a SAML user with a key", `"kind":"saml","name":"{r1}","id":"{i6}"`, `"kind":"saml","name":"{r1}","id":"{i6}","accessKey":"{i5}"`, "user saml: a key is for every caller but a SAML user"},
		{"a role's session without a key", `"accessKey":"{i5}","session":"{r2}"`, `"session":"{r2}"`, "user role-a: a key is for every caller but a SAML user"},
		{"a role's session without a name", `,"session":"{r2}","source_identity":"{r1}"`, ``, "user role-a: a session name and a source identity are for a role's session alone"},
		{"a source identity on a user", `"kind":"token","name":"{r1}"`, `"kind":"token","source_identity":"{r1}","name":"{r1}"`, "user tok: a session name and a source identity are for a role's session alone"},
		{"a user without an id", `"kind":"saml","name":"{r1}","id":"{i6}"`, `"kind":"saml","name":"{r1}"`, "user saml: no name or id"},
		{"a session naming no name", `"session":"{r2}"`, `"session":"{r9}"`, "user role-a: r9 names no bound name"},
	} {
		if strings.Count(text, tc.old) != 1 {
			t.Fatalf("%s: %q appears %d times", tc.name, tc.old, strings.Count(text, tc.old))
		}
		if _, err := Parse([]byte(strings.Replace(text, tc.old, tc.new, 1))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want an error naming %q", tc.name, err, tc.want)
		}
	}
}

// S3's forms parse: an anonymous call by a client that is no AWS SDK (its own user agent) to a bucket's
// virtual-hosted name, a data event, a presigned URL's expiry ({epoch}) and a version's id (token), a call to the
// account's control endpoint, the key of a batch delete logged as S3's own event in the caller's session naming
// the call as its parent ({call} in additionalEventData), and a record carried over an AWS host as its endpoint.
func TestParseAcceptsS3Forms(t *testing.T) {
	text := strings.Replace(full, `"{i8}":{"prefix":"02:","kind":"hexpairs","n":5}}`, `"{i8}":{"prefix":"02:","kind":"hexpairs","n":5},"{i9}":{"kind":"token","n":32}}`, 1)
	text = strings.Replace(text, `"s5":{"keyMaterialId":"{i2}"},`, `"s5":{"keyMaterialId":"{i2}"},"s7":{"Expires":"{epoch}","versionId":"{i9}"},"s8":{"parentRequestID":"{call}"},`, 1)
	text = strings.Replace(text, `"endpoint":"AWS Internal","read_only":true`, `"endpoint":"transport.amazonaws.com","read_only":true`, 1)
	text = strings.Replace(text, "\n ]}", `,
  {"op":"Read","caller":"anonymous","agent":"curl/7.88.1","data":true,"host":"{r1}.s3.amazonaws.com","params":"s7","error":"AccessDenied","keys":1},
  {"op":"APICall","caller":"restricted","data":true,"host":"{account}.s3-control.{region}.amazonaws.com","keys":0,
   "after":[{"op":"Rotate","event":"AwsServiceEvent","data":true,"additional":"s8","error":"AccessDenied","keys":1}]}
 ]}`, 1)
	spec, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	anon, del := spec.Calls[3], spec.Calls[4]
	if anon.Caller != Anonymous || !anon.Data || anon.Agent != "curl/7.88.1" || spec.IDs["i9"].Kind != "token" ||
		!reflect.DeepEqual(anon.Params, map[string]any{"Expires": Parts{Ref("epoch")}, "versionId": Parts{Ref("i9")}}) {
		t.Errorf("the anonymous call: %+v", anon)
	}
	key := del.After[0]
	if !del.Data || key.Event != "AwsServiceEvent" || key.Service != "" || !key.Data ||
		!reflect.DeepEqual(key.Additional, map[string]any{"parentRequestID": Parts{Ref("call")}}) {
		t.Errorf("the batch delete's key: %+v", key)
	}
	if spec.Calls[0].After[4].Endpoint != "transport.amazonaws.com" {
		t.Errorf("the endpoint: %+v", spec.Calls[0].After[4])
	}
	// Only a record's additionalEventData may name the call it follows, not its request parameters.
	if _, err := Parse([]byte(strings.Replace(text, `"additional":"s8","error"`, `"params":"s8","error"`, 1))); err == nil || !strings.Contains(err.Error(), "{call} is only for a request_id") {
		t.Errorf("{call} in a key's request parameters: %v", err)
	}
}

// A data event (Bedrock's model invocations): data on a call, and on the data copy of a double-logged call, a
// record after it under the call's own requestID. A step without data is a management event.
func TestParseDataEvent(t *testing.T) {
	const call = `{"op":"APICall","caller":"restricted","error":"AccessDenied","response":"s2","keys":1,"after":[{"op":"Sync","service":"rot.amazonaws.com","keys":1}]}`
	const bedrock = `{"op":"APICall","caller":"restricted","error":"AccessDenied","response":"s2","keys":1,"data":true,` +
		`"after":[{"op":"APICall","request_id":"{call}","keys":1,"data":true}]}`
	if strings.Count(full, call) != 1 {
		t.Fatal("the denied call of the full spec moved")
	}
	s, err := Parse([]byte(strings.Replace(full, call, bedrock, 1)))
	if err != nil {
		t.Fatal(err)
	}
	d := s.Calls[2]
	if !d.Data || s.Calls[0].Data || len(d.After) != 1 {
		t.Fatalf("the call: %+v", d)
	}
	if a := d.After[0]; a.Op != "APICall" || !a.Data || !reflect.DeepEqual(a.RequestID, Parts{Ref("call")}) {
		t.Fatalf("the data copy after the call: %+v", a)
	}
}

// A data event, and a record a service logs as made by a service itself (identity: service): another service
// delivering to this one (SNS to a subscribed SQS queue), or this one under its own name.
func TestParseDataAndAServiceItself(t *testing.T) {
	const call = `{"op":"APICall","caller":"restricted","error":"AccessDenied","response":"s2","keys":1,"after":[{"op":"Sync","service":"rot.amazonaws.com","keys":1}]}`
	const delivered = `{"op":"APICall","caller":"restricted","error":"AccessDenied","response":"s2","keys":1,"data":true,` +
		`"after":[{"op":"Deliver","identity":"service","via":"other.amazonaws.com","data":true,"keys":1}]}`
	if strings.Count(full, call) != 1 {
		t.Fatal("the denied call of the full spec moved")
	}
	text := strings.Replace(full, call, delivered, 1)
	s, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	d := s.Calls[2]
	if !d.Data || d.Identity != "" || s.Calls[0].Data {
		t.Fatalf("the call: %+v", d)
	}
	if a := d.After[0]; a.Op != "Deliver" || a.Identity != IdentityService || a.Via != "other.amazonaws.com" || !a.Data || a.ReadOnly {
		t.Fatalf("the delivery: %+v", a)
	}
	if _, err := Parse([]byte(strings.Replace(text, `"via":"other.amazonaws.com"`, `"via":"svc.amazonaws.com"`, 1))); err != nil {
		t.Errorf("the service under its own name: %v", err)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"no service's name", `"via":"other.amazonaws.com"`, `"via":"Other Service"`, "logged under a service's name"},
		{"no via", `"via":"other.amazonaws.com",`, ``, "logged under a service's name"},
		{"the service with a role", `"identity":"service","via":"other.amazonaws.com",`, `"identity":"service","via":"other.amazonaws.com","service":"rot.amazonaws.com",`, "names no role or service event"},
		{"an unknown op without the service itself", `"identity":"service","via":"other.amazonaws.com",`, ``, "Deliver is not an operation of the spec"},
	} {
		if strings.Count(text, tc.old) != 1 {
			t.Fatalf("%s: %q appears %d times", tc.name, tc.old, strings.Count(text, tc.old))
		}
		if _, err := Parse([]byte(strings.Replace(text, tc.old, tc.new, 1))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %v, want an error naming %q", tc.name, err, tc.want)
		}
	}
}

// DynamoDB's forms: a data event, a host on the account's own endpoint
// ({account}.ddb.{region}.amazonaws.com), and a stream label, a zone-less time ({time-local}).
func TestParseDataAccountHostAndLocalTime(t *testing.T) {
	const call = `{"op":"Read","caller":"user","host":"stream-svc.{region}.amazonaws.com","message":"User {caller} on {action} at {time} {account2}","resources":null,"keys":1}`
	const ddb = `{"op":"Read","caller":"user","message":"Stream {time-local} of {account}","resources":null,"keys":1,` +
		`"data":true,"host":"{account}.ddb.{region}.amazonaws.com"}`
	if strings.Count(full, call) != 1 {
		t.Fatal("the user's read of the full spec moved")
	}
	s, err := Parse([]byte(strings.Replace(full, call, ddb, 1)))
	if err != nil {
		t.Fatal(err)
	}
	r := s.Calls[1]
	if !r.Data || s.Calls[0].Data ||
		!reflect.DeepEqual(r.Host, Parts{Ref("account"), ".ddb.", Ref("region"), ".amazonaws.com"}) ||
		!reflect.DeepEqual(r.Message, Parts{"Stream ", Ref("time-local"), " of ", Ref("account")}) {
		t.Fatalf("the data event: %+v", r)
	}
	if RefKind(Ref("time-local")) != "time-local" {
		t.Errorf("RefKind(time-local) = %q", RefKind(Ref("time-local")))
	}
	bad := strings.Replace(full, call, strings.Replace(ddb, `"host":"{account}.ddb.`, `"host":"{account2}.ddb.`, 1), 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "is a name under amazonaws.com") {
		t.Errorf("a host on another account: Parse = %v", err)
	}
}

// A service whose API is several (IAM Identity Center: sso, identitystore) has calls whose records go to another
// eventSource than the spec's own (api on a call): the operation is the spec's own all the same, and is read-only
// as the spec says. {caller-id} is the principalId of the caller's session, which a response may name.
func TestParseACallToAnotherAPIOfTheService(t *testing.T) {
	s, err := Parse([]byte(`{"about":"a","service":"suite","source":"svc.amazonaws.com","model":"svc/2026-01-01 store/2026-01-02",
 "operations":{"Make":{"readOnly":false,"logged":"yes"},"ListThings":{"readOnly":true,"logged":"yes"}},"names":{},"ids":{},
 "shapes":{"s1":{"createdBy":"{caller-id}","updatedBy":"{caller-id}"}},"keysets":[["eventID"]],"services":{},
 "calls":[{"op":"Make","caller":"ci","keys":0},{"op":"ListThings","caller":"ci","api":"store.amazonaws.com","response":"s1","keys":0}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := s.Calls[1]
	if c.Api != "store.amazonaws.com" || !c.ReadOnly || s.Calls[0].Api != "" ||
		!reflect.DeepEqual(c.Response, map[string]any{"createdBy": Parts{Ref("caller-id")}, "updatedBy": Parts{Ref("caller-id")}}) ||
		RefKind(Ref("caller-id")) != "caller-id" {
		t.Fatalf("call: %+v", c)
	}
}

// A service calling another service's API as itself (identity service: userIdentity is the type AWSService and
// invokedBy alone) names that API and the name it acts under, and no role, caller or event of its own.
func TestParseIdentityService(t *testing.T) {
	const own = `{"op":"CreateKey","api":"kms.amazonaws.com","params":"s1","pause":1,"keys":1}`
	const self = `{"op":"AssumeRole","api":"sts.amazonaws.com","identity":"service","via":"svc.amazonaws.com","read_only":true,"pause":1,"keys":1}`
	if strings.Count(full, own) != 1 {
		t.Fatal("the full spec changed")
	}
	s, err := Parse([]byte(strings.Replace(full, own, self, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if st := s.Calls[0].After[5]; st.Identity != IdentityService || st.Via != "svc.amazonaws.com" || st.Api != "sts.amazonaws.com" || !st.ReadOnly {
		t.Errorf("the service as itself: %+v", st)
	}
	if _, err := Parse([]byte(strings.Replace(full, own, strings.Replace(self, `"via":"svc.amazonaws.com",`, ``, 1), 1))); err == nil ||
		!strings.Contains(err.Error(), "acting as itself is logged under a service's name") {
		t.Errorf("without via: Parse = %v", err)
	}
	for name, step := range map[string]string{
		"with a service":   strings.Replace(self, `"identity":"service",`, `"identity":"service","service":"svc.amazonaws.com",`, 1),
		"with a caller":    strings.Replace(self, `"identity":"service",`, `"identity":"service","caller":"ci",`, 1),
		"as its own event": strings.Replace(self, `"identity":"service",`, `"identity":"service","service":"svc.amazonaws.com","event":"AwsServiceEvent","details":"s4",`, 1),
	} {
		if _, err := Parse([]byte(strings.Replace(full, own, step, 1))); err == nil || !strings.Contains(err.Error(), "identity service is a service's own call") {
			t.Errorf("%s: Parse = %v", name, err)
		}
	}
}

func TestParseCrossServiceRoleAPI(t *testing.T) {
	const own = `{"op":"CreateKey","api":"kms.amazonaws.com","params":"s1","pause":1,"keys":1}`
	const role = `{"op":"CreateStack","service":"svc.amazonaws.com","api":"cloudformation.amazonaws.com","pause":1,"keys":1}`
	s, err := Parse([]byte(strings.Replace(full, own, role, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if st := s.Calls[0].After[5]; st.Service != "svc.amazonaws.com" || st.Api != "cloudformation.amazonaws.com" {
		t.Errorf("the service role's call to another API: %+v", st)
	}
	for _, api := range []string{"cloudformation", "svc.amazonaws.com"} {
		invalid := strings.Replace(role, "cloudformation.amazonaws.com", api, 1)
		if _, err := Parse([]byte(strings.Replace(full, own, invalid, 1))); err == nil || !strings.Contains(err.Error(), "is another service's DNS name") {
			t.Errorf("API %q: Parse = %v", api, err)
		}
	}
}

// An id in upper-case hex (EKS's OIDC id) and a time as a JSON number of seconds in exponent form ({epoch-s-exp})
// are entries a spec
// may hold.
func TestParseUpperHexAndEpochSeconds(t *testing.T) {
	ok := strings.Replace(full, `"{i1}":{"kind":"hex","n":12}`, `"{i1}":{"kind":"HEX","n":32}`, 1)
	ok = strings.Replace(ok, `"launchTime":"{epoch-ms}"`, `"launchTime":"{epoch-ms}","createdAt":"{epoch-s-exp}"`, 1)
	s, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.IDs["i1"]; got != (ID{Kind: "HEX", N: 32}) {
		t.Errorf("uppercase hex id = %+v", got)
	}
	if got := s.Calls[0].Response.(map[string]any)["createdAt"]; !reflect.DeepEqual(got, Parts{Ref("epoch-s-exp")}) {
		t.Errorf("createdAt = %#v, want compiled epoch-s-exp placeholder", got)
	}
}

// Route 53's ids, capitals and digits mixed, are the id kind upper; a step may name the event a call is logged
// under again (Route 53 Domains' pushDomain), whose first letter may be lower case.
func TestParseUpperIDAndLowerCaseEventName(t *testing.T) {
	ok := strings.Replace(full, `"{i1}":{"kind":"hex","n":12}`, `"{i1}":{"kind":"upper","n":20}`, 1)
	ok = strings.Replace(ok, `{"op":"Read","caller":"user",`, `{"op":"Read","name":"read","caller":"user",`, 1)
	s, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if s.IDs["i1"] != (ID{Kind: "upper", N: 20}) || s.Calls[1].Name != "read" {
		t.Errorf("ids %+v, name %q", s.IDs["i1"], s.Calls[1].Name)
	}
	if _, err := Parse([]byte(strings.Replace(ok, `"name":"read"`, `"name":"Read"`, 1))); err == nil || !strings.Contains(err.Error(), `name "Read" is the operation's own`) {
		t.Errorf("a name that is the operation's: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(ok, `"name":"read"`, `"name":"read-x"`, 1))); err == nil || !strings.Contains(err.Error(), `name "read-x" is no event name`) {
		t.Errorf("a name that is no event name: %v", err)
	}
}

// A role's session may be a placeholder within constant text (EC2 Instance Connect's CreateCustomerENI-<endpoint>,
// VPC Flow Logs' vpc-flow-logging+<account>), on the service and on a step; a record may be an AWS service's own,
// under its own identity (identity service: the type AWSService and invokedBy alone), to another service's API.
func TestParseSessionTemplatesAndAnAWSServiceIdentity(t *testing.T) {
	text := strings.Replace(full, `"role":"Role","session":"{i2}"`, `"role":"Role","session":"Connect-{i2}"`, 1)
	text = strings.Replace(text, `"session":"StateManagerService"`, `"session":"flow+{account}"`, 1)
	text = strings.Replace(text, `{"op":"CreateKey","api":"kms.amazonaws.com","params":"s1"`,
		`{"op":"CreateKey","api":"kms.amazonaws.com","identity":"service","via":"delivery.svc.amazonaws.com","params":"s1"`, 1)
	s, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Services["svc.amazonaws.com"].Session; got != "Connect-{i2}" {
		t.Errorf("service session %q", got)
	}
	a := s.Calls[0].After
	if a[9].Session != "flow+{account}" {
		t.Errorf("step session %q", a[9].Session)
	}
	if k := a[5]; k.Identity != "service" || k.Via != "delivery.svc.amazonaws.com" || k.Api != "kms.amazonaws.com" || k.Service != "" {
		t.Errorf("an AWS service's own identity: %+v", k)
	}
	for v, want := range map[string]string{"Connect-{i2}": "{i2}", "flow+{account}": "{account}", "{caller-session}": "{caller-session}", "Const": ""} {
		if got := SessionRefs.FindString(v); got != want {
			t.Errorf("SessionRefs(%q) = %q, want %q", v, got, want)
		}
	}
}

// A spec of a part of an API (VPC's operations are EC2's) names its own event source as the api of a caller's own
// step whose operation it does not list: the caller reading EC2's subnets in VPC's run. Through a service, or on
// an operation the spec lists, the api is another service's.
func TestParseOwnSourceForAnOperationNotListed(t *testing.T) {
	const own = `{"op":"CreateKey","api":"kms.amazonaws.com","params":"s1","pause":1,"keys":1}`
	const read = `{"op":"DescribeThings","api":"svc.amazonaws.com","params":"s1","pause":1,"keys":1}`
	if strings.Count(full, own) != 1 {
		t.Fatal("the full spec changed")
	}
	s, err := Parse([]byte(strings.Replace(full, own, read, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, listed := s.Operations["DescribeThings"]; listed || s.Calls[0].After[5].Api != "svc.amazonaws.com" {
		t.Fatalf("the caller's read: %+v", s.Calls[0].After[5])
	}
	for name, step := range map[string]string{
		"an operation the spec lists": strings.Replace(read, "DescribeThings", "Read", 1),
		"through a service":           strings.Replace(read, `"params"`, `"via":"x.amazonaws.com","params"`, 1),
		"by a service as itself":      strings.Replace(read, `"params"`, `"identity":"service","via":"x.amazonaws.com","params"`, 1),
	} {
		if _, err := Parse([]byte(strings.Replace(full, own, step, 1))); err == nil || !strings.Contains(err.Error(), "is another service's DNS name") {
			t.Errorf("%s: Parse = %v", name, err)
		}
	}
}
