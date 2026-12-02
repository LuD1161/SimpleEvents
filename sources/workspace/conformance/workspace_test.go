package conformance_test

import (
	"encoding/json"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	sdkconf "github.com/LuD1161/SimpleEvents/sdk/conformance"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	_ "github.com/LuD1161/SimpleEvents/sources/workspace"
	"github.com/LuD1161/SimpleEvents/sources/workspace/conformance"
)

const kind = "google.workspace"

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
	if len(c.Fn(enc(m))) == 0 || len(conformance.Workspace(enc(m))) == 0 {
		t.Fatal("registered check accepts an unknown field")
	}
}

// Generated records pass; an invented field, a real field of the wrong JSON type, and non-JSON input fail. A
// check that always passed would make every conformance figure meaningless.
func TestRejectsBadRecords(t *testing.T) {
	for i, m := range records(t) {
		if v := conformance.Workspace(enc(m)); len(v) != 0 {
			t.Fatalf("record %d rejected: %v", i, v)
		}
	}
	base := records(t)[0]
	for k, v := range base {
		m := records(t)[0]
		if _, isObj := v.(map[string]any); isObj {
			m[k] = "x"
		} else {
			m[k] = map[string]any{"x": 1}
		}
		if len(conformance.Workspace(enc(m))) == 0 {
			t.Errorf("field %s with the wrong type accepted", k)
		}
	}
	for _, line := range []string{"not json", "", "[1,2]"} {
		if len(conformance.Workspace([]byte(line))) == 0 {
			t.Errorf("%q accepted", line)
		}
	}
}

// The typed fields must be present: a record without events, or with a non-positive unique qualifier, fails.
func TestRequiresTypedFields(t *testing.T) {
	for name, mutate := range map[string]func(m map[string]any){
		"no events":            func(m map[string]any) { delete(m, "events") },
		"empty events":         func(m map[string]any) { m["events"] = []any{} },
		"no actor":             func(m map[string]any) { delete(m, "actor") },
		"no id":                func(m map[string]any) { delete(m, "id") },
		"zero uniqueQualifier": func(m map[string]any) { m["id"].(map[string]any)["uniqueQualifier"] = "0" },
	} {
		m := records(t)[0]
		mutate(m)
		v := conformance.Workspace(enc(m))
		if len(v) != 1 || v[0].Check != "typed_fields" {
			t.Errorf("%s: %v", name, v)
		}
	}
}
