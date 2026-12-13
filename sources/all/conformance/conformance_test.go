package conformance_test

import (
	"encoding/json"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/conformance"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
	_ "github.com/LuD1161/SimpleEvents/sources/all/conformance"
)

// check returns the conformance check registered for kind.
func check(kind string) func([]byte) []conformance.Violation {
	c, ok := conformance.Lookup(kind)
	if !ok {
		panic("no conformance check registered for " + kind)
	}
	return c.Fn
}

var checks = map[string]func([]byte) []conformance.Violation{
	"github.audit":     check("github.audit"),
	"google.workspace": check("google.workspace"),
	"okta.system_log":  check("okta.system_log"),
	"gcp.audit":        check("gcp.audit"),
}

func baseline(t *testing.T, kind string) map[string]any {
	t.Helper()
	for _, s := range sdk.Sources() {
		if s.Kind() == kind {
			b, err := json.Marshal(s.Baseline(sdktest.Ctx(3), 1793491200).Record)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
	t.Fatalf("no source %s", kind)
	return nil
}

// The checks must be able to fail: a valid baseline passes, and a record with an invented field, or with a
// real field of the wrong type, is rejected. Without this a check that always passes would go unnoticed.
func TestChecksRejectBadRecords(t *testing.T) {
	for kind, check := range checks {
		t.Run(kind, func(t *testing.T) {
			enc := func(m map[string]any) []byte { b, _ := json.Marshal(m); return b }
			if v := check(enc(baseline(t, kind))); len(v) != 0 {
				t.Fatalf("valid baseline rejected: %v", v)
			}
			m := baseline(t, kind)
			m["not_a_real_field"] = "x"
			if len(check(enc(m))) == 0 {
				t.Error("unknown top-level field accepted")
			}
			for k, v := range baseline(t, kind) { // every top-level field swapped to a JSON kind it does not have
				m := baseline(t, kind)
				if _, isObj := v.(map[string]any); isObj {
					m[k] = "x"
				} else {
					m[k] = map[string]any{"x": 1}
				}
				if len(check(enc(m))) == 0 {
					t.Errorf("field %s with the wrong type accepted", k)
				}
			}
			if len(check([]byte("not json"))) == 0 {
				t.Error("non-JSON accepted")
			}
		})
	}
}

// The Okta allow-list is path-aware: the allow-listed names are accepted where documented and rejected elsewhere
// or with the wrong type.
func TestOktaAllowListIsPathAware(t *testing.T) {
	enc := func(m map[string]any) []byte { b, _ := json.Marshal(m); return b }
	m := baseline(t, "okta.system_log")
	m["rootSessionId"] = "x" // allowed only under authenticationContext
	if len(check("okta.system_log")(enc(m))) == 0 {
		t.Error("rootSessionId accepted at the top level")
	}
	for path, mutate := range map[string]func(m map[string]any){
		"device":                              func(m map[string]any) { m["device"] = "x" },
		"actor.detailEntry":                   func(m map[string]any) { m["actor"].(map[string]any)["detailEntry"] = "x" },
		"authenticationContext.rootSessionId": func(m map[string]any) { m["authenticationContext"].(map[string]any)["rootSessionId"] = 5 },
	} {
		m := baseline(t, "okta.system_log")
		mutate(m)
		if len(check("okta.system_log")(enc(m))) == 0 {
			t.Errorf("%s with the wrong type accepted", path)
		}
	}
}

func TestGitHubExtrasMustBeStrings(t *testing.T) {
	m := baseline(t, "github.audit")
	m["actor_ip"] = 5
	b, _ := json.Marshal(m)
	if len(check("github.audit")(b)) == 0 {
		t.Error("non-string actor_ip accepted")
	}
}

// Every record of the opt-in change stories passes its source's vendor-type check (AWS records are checked
// against the corpus in sources/aws, which plants the AWS change stories too).
func TestChangeStoriesConform(t *testing.T) {
	checked := 0
	for _, sc := range sdk.Scenarios() {
		if !sc.OptIn {
			continue
		}
		for _, e := range sdk.GenerateIncident(sdktest.Ctx(5), sc, 1793491200, sc.Name+"-1") {
			check, ok := checks[e.Source]
			if !ok {
				continue
			}
			b, err := json.Marshal(e.Record)
			if err != nil {
				t.Fatal(err)
			}
			if v := check(b); len(v) != 0 {
				t.Errorf("%s: %s record: %v", sc.Name, e.Source, v)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no change-story record checked")
	}
}
