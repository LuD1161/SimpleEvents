package conformance_test

import (
	"encoding/json"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	sdkconf "github.com/LuD1161/SimpleEvents/sdk/conformance"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	_ "github.com/LuD1161/SimpleEvents/sources/okta"
	"github.com/LuD1161/SimpleEvents/sources/okta/conformance"
)

const kind = "okta.system_log"

// records returns the baseline records of the source for a few seeds and times, decoded to plain JSON.
func records(t *testing.T) []map[string]any {
	t.Helper()
	src, ok := sdk.SourceByKind(kind)
	if !ok {
		t.Fatalf("no source registered for %s", kind)
	}
	var out []map[string]any
	for seed := int64(1); seed <= 40; seed++ {
		ev := src.Baseline(sdktest.Ctx(seed), 1793491200+float64(seed)*3607)
		if ev.NoEvent {
			continue
		}
		out = append(out, decode(t, ev.Record))
	}
	if len(out) == 0 {
		t.Fatal("no baseline records")
	}
	return out
}

func decode(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func enc(m map[string]any) []byte { b, _ := json.Marshal(m); return b }

// The check is registered under the source's kind, names the vendor type it decodes into, and is the exported
// function, so the shared harness and this package test the same code.
func TestRegistered(t *testing.T) {
	c, ok := sdkconf.Lookup(kind)
	if !ok || c.Kind != kind || c.Reference == "" || c.Fn == nil {
		t.Fatalf("check for %s not registered properly: %+v", kind, c)
	}
	m := records(t)[0]
	m["not_a_real_field"] = 1
	if len(c.Fn(enc(m))) == 0 || len(conformance.Okta(enc(m))) == 0 {
		t.Fatal("registered check accepts an unknown field")
	}
}

// Generated records pass; an invented field, a real field of the wrong JSON type, and non-JSON input fail. A
// check that always passed would make every conformance figure meaningless.
func TestRejectsBadRecords(t *testing.T) {
	for i, m := range records(t) {
		if v := conformance.Okta(enc(m)); len(v) != 0 {
			t.Fatalf("record %d rejected: %v", i, v)
		}
	}
	// Mutate a record that carries a device object, so flipping each field's JSON type is a genuine wrong type:
	// a token grant (records[0]) has a null device, and null->object is a valid shape for the nullable device field.
	baseIdx := 0
	for i, m := range records(t) {
		if _, ok := m["device"].(map[string]any); ok {
			baseIdx = i
			break
		}
	}
	base := records(t)[baseIdx]
	for k, v := range base {
		m := records(t)[baseIdx]
		if _, isObj := v.(map[string]any); isObj {
			m[k] = "x"
		} else {
			m[k] = map[string]any{"x": 1}
		}
		if len(conformance.Okta(enc(m))) == 0 {
			t.Errorf("field %s with the wrong type accepted", k)
		}
	}
	for _, line := range []string{"not json", "", "[1,2]"} {
		if len(conformance.Okta([]byte(line))) == 0 {
			t.Errorf("%q accepted", line)
		}
	}
}

// The three allow-listed paths accept null and their documented type, and reject anything else; the same names
// elsewhere in the record are unknown fields.
func TestAllowListIsPathAware(t *testing.T) {
	set := map[string]func(m map[string]any, v any){
		"device":                              func(m map[string]any, v any) { m["device"] = v },
		"actor.detailEntry":                   func(m map[string]any, v any) { m["actor"].(map[string]any)["detailEntry"] = v },
		"authenticationContext.rootSessionId": func(m map[string]any, v any) { m["authenticationContext"].(map[string]any)["rootSessionId"] = v },
	}
	good := map[string]any{"device": map[string]any{}, "actor.detailEntry": map[string]any{}, "authenticationContext.rootSessionId": "s"}
	bad := map[string]any{"device": "x", "actor.detailEntry": 5, "authenticationContext.rootSessionId": 5}
	for path, f := range set {
		for _, v := range []any{nil, good[path]} {
			m := records(t)[0]
			f(m, v)
			if got := conformance.Okta(enc(m)); len(got) != 0 {
				t.Errorf("%s = %v rejected: %v", path, v, got)
			}
		}
		m := records(t)[0]
		f(m, bad[path])
		got := conformance.Okta(enc(m))
		if len(got) == 0 || got[0].Check != "extra_type" {
			t.Errorf("%s = %v: %v", path, bad[path], got)
		}
	}
	m := records(t)[0]
	m["rootSessionId"] = "s"
	if len(conformance.Okta(enc(m))) == 0 {
		t.Error("rootSessionId accepted at the top level")
	}
	m = records(t)[0]
	delete(m, "uuid")
	if v := conformance.Okta(enc(m)); len(v) == 0 || v[len(v)-1].Check != "typed_fields" {
		t.Errorf("missing uuid: %v", v)
	}
}
