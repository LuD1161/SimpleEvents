package apispec

import (
	"reflect"
	"strings"
	"testing"
)

// full is a spec with every kind of entry: ids of each kind, a name with a domain, a shape holding numbers, a
// list and a string that goes on after a placeholder, a map keyed by a placeholder, a user among the callers,
// a service acting after a call through its role (under its own path, in a session the run draws), the same
// service as its own event in another Region, a record with resources and with additionalEventData, a failed
// call that logs a response (as KMS does), one that logs the code alone, and a message template.
const full = `{"about":"a","service":"svc","source":"svc.amazonaws.com","model":"svc/2026-01-01",
 "operations":{"APICall":{"readOnly":false,"logged":"yes"},"Read":{"readOnly":true,"logged":"partial"},"Rotate":{"readOnly":false,"logged":"yes"}},
 "names":{"{r1}":{"key":"name","type":"db","what":"team","domain":"example.com"}},
 "ids":{"{i1}":{"kind":"hex","n":12},"{i2}":{"kind":"uuid"},"{i3}":{"kind":"base32","n":20},"{i4}":{"kind":"lower","n":10},"{i5}":{"kind":"digits","n":8}},
 "shapes":{"s1":{"name":"{r1}","n":1.5,"m":2,"list":["{i1}","{r1}y"]},"s2":{"y":"{i2}"},"s3":[{"arn":"arn:aws:svc:{region}:{account}:x/{r1}"}],
           "s4":{"rotation":"ON_DEMAND","context":{"{r1}":"on"}},"s5":{"keyMaterialId":"{i2}"}},
 "keysets":[["eventID"],["eventID","errorCode"]],
 "services":{"svc.amazonaws.com":{"role":"Role","session":"{i2}","path":"mrk.svc.amazonaws.com"}},
 "users":{"user":{"name":"{r1}","id":"{i3}","accessKey":"{i5}"}},
 "calls":[
  {"op":"APICall","caller":"ci","params":"s1","response":"s2","resources":"s3","pause":10,"keys":0,"additional":"s5",
   "after":[{"op":"Read","count":2,"pause":30,"keys":1,"params":null,"response":"s1"},
            {"op":"Rotate","service":"svc.amazonaws.com","event":"AwsServiceEvent","details":"s4","region":"{region2}","pause":5,"keys":0}]},
  {"op":"Read","caller":"user","message":"User {caller} on {action} at {time} {account2}","resources":null,"keys":1},
  {"op":"APICall","caller":"restricted","error":"AccessDenied","response":"s2","keys":1,"after":[{"op":"Sync","service":"svc.amazonaws.com","keys":1}]}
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
		s.Names["r1"] != (Name{Key: "name", Type: "db", What: "team", Domain: "example.com"}) || s.IDs["i1"] != (ID{Kind: "hex", N: 12}) ||
		s.IDs["i2"] != (ID{Kind: "uuid"}) || len(s.Keysets) != 2 ||
		s.Services["svc.amazonaws.com"] != (Service{Role: "Role", Session: "{i2}", Path: "mrk.svc.amazonaws.com"}) {
		t.Fatalf("model, users, names, ids, services or keysets: %+v", s)
	}
	c := s.Calls[0]
	p := c.Params.(map[string]any)
	if p["n"] != float64(1.5) || p["m"] != int64(2) || !reflect.DeepEqual(c.Response.(map[string]any)["y"], Parts{Ref("i2")}) ||
		len(c.Resources.([]any)) != 1 || c.Pause != 10 || c.Message != nil || c.Error != "" || c.Count != 0 || c.Region != "" || c.Event != "" || c.Details != nil ||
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
	// A service event after the call: the service's name, the event type, the shape of its details and its Region.
	svc := c.After[1]
	if svc.Op != "Rotate" || svc.Service != "svc.amazonaws.com" || svc.Event != "AwsServiceEvent" || svc.Region != "{region2}" || svc.Pause != 5 ||
		svc.Caller != "" || svc.Params != nil || svc.Response != nil || svc.Details.(map[string]any)["rotation"] != "ON_DEMAND" {
		t.Errorf("service event: %+v", svc)
	}
	if context, ok := svc.Details.(map[string]any)["context"].(map[string]any); !ok || len(context) != 1 || context["{r1}"] != "on" {
		t.Errorf("a map keyed by a placeholder keeps its key: %v", context)
	}
	if refs := Refs(svc.Details); len(refs) != 1 || refs[0] != Ref("r1") {
		t.Errorf("the refs of the details, the map's key among them: %v", refs)
	}
	if m := s.Calls[1].Message.(Parts); len(m) != 8 || m[1] != Ref("caller") || m[7] != Ref("account2") || s.Calls[1].Params != nil {
		t.Errorf("message: %v", m)
	}
	if d := s.Calls[2]; d.Error != "AccessDenied" || d.Params != nil || !reflect.DeepEqual(d.Response, c.Response) || d.After[0].Service != "svc.amazonaws.com" ||
		d.After[0].Count != 0 || d.After[0].Event != "" || d.After[0].Details != nil {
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
		{"shape id", replace(`"shapes":{"s1":{`, `"shapes":{"x1":{`), `shape id "x1"`},
		{"name no bound", replace(`"s1":{"name":"{r1}"`, `"s1":{"name":"{r7}"`), "r7 names no bound name"},
		{"id no bound", replace(`"y":"{i2}"`, `"y":"{i8}"`), "i8 names no bound id"},
		{"map key no bound", replace(`"context":{"{r1}":"on"}`, `"context":{"{r7}":"on"}`), "shape s4: r7 names no bound name"},
		{"keyset", replace(`"resources":"s3","pause":10,"keys":0`, `"resources":"s3","pause":10,"keys":5`), "keyset 5"},
		{"unknown service", replace(`"service":"svc.amazonaws.com","keys":1}`, `"service":"other.amazonaws.com","keys":1}`), `unknown service "other.amazonaws.com"`},
		{"operation unknown", replace(`"op":"Sync","service":"svc.amazonaws.com","keys":1`, `"op":"Sync","keys":1`), "Sync is not an operation of the spec"},
		{"caller unknown", replace(`"caller":"user"`, `"caller":"nobody"`), `caller "nobody"`},
		{"call without caller", replace(`"op":"APICall","caller":"ci"`, `"op":"APICall","caller":""`), "a call is made by ci, restricted or a user"},
		{"call by a service", replace(`"caller":"restricted","error"`, `"caller":"restricted","service":"svc.amazonaws.com","error"`), "a call is made by ci, restricted or a user"},
		{"user id no bound", replace(`"id":"{i3}"`, `"id":"{i9}"`), "user user: i9 names no bound id"},
		{"region of a step", replace(`"region":"{region2}"`, `"region":"region2"`), `region "region2"`},
		{"event type", replace(`"event":"AwsServiceEvent"`, `"event":"AwsInternal"`), `unknown event type "AwsInternal"`},
		{"details without event", replace(`"event":"AwsServiceEvent",`, ``), "serviceEventDetails only with eventType AwsServiceEvent"},
		{"event without details", replace(`"details":"s4"`, `"details":null`), "serviceEventDetails only with eventType AwsServiceEvent"},
		{"service event without service", replace(`"service":"svc.amazonaws.com","event"`, `"event"`), "a service event names its service"},
		{"role without session", replace(`"role":"Role","session":"{i2}"`, `"role":"Role"`), "service svc.amazonaws.com: no role or session"},
		{"session a name", replace(`"session":"{i2}"`, `"session":"{r1}"`), `session "{r1}" is a name or an id placeholder`},
		{"session no bound id", replace(`"session":"{i2}"`, `"session":"{i9}"`), "service svc.amazonaws.com: i9 names no bound id"},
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
