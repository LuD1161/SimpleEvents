package conformance_test

import (
	"encoding/json"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	sdkconf "github.com/LuD1161/SimpleEvents/sdk/conformance"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	_ "github.com/LuD1161/SimpleEvents/sources/gcp"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

const kind = "gcp.audit"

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
	if len(c.Fn(enc(m))) == 0 || len(conformance.GCP(enc(m))) == 0 {
		t.Fatal("registered check accepts an unknown field")
	}
}

// Generated records pass; an invented field, a real field of the wrong JSON type, and non-JSON input fail. A
// check that always passed would make every conformance figure meaningless.
func TestRejectsBadRecords(t *testing.T) {
	for i, m := range records(t) {
		if v := conformance.GCP(enc(m)); len(v) != 0 {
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
		if len(conformance.GCP(enc(m))) == 0 {
			t.Errorf("field %s with the wrong type accepted", k)
		}
	}
	for _, line := range []string{"not json", "", "[1,2]"} {
		if len(conformance.GCP([]byte(line))) == 0 {
			t.Errorf("%q accepted", line)
		}
	}
}

// An unknown field nested inside the audit payload is caught too: the payload type is resolved, not skipped.
func TestRejectsNestedUnknownField(t *testing.T) {
	m := records(t)[0]
	pp, ok := m["protoPayload"].(map[string]any)
	if !ok {
		t.Fatal("record has no protoPayload")
	}
	pp["notAField"] = "x"
	v := conformance.GCP(enc(m))
	if len(v) == 0 || v[0].Check != "protojson_strict" {
		t.Fatalf("nested unknown field: %v", v)
	}
}
