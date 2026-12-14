package okta

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	okta "github.com/okta/okta-sdk-golang/v2/okta"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/okta/conformance"
)

// The shape tests: the record structs (record.go) against what the source emits, and against okta-sdk-golang's
// LogEvent, the vendor model (ADR-0003).

// sdkExtras are the paths our structs carry and okta-sdk-golang v2's LogEvent does not, each backed by the current
// okta-management-openapi-spec (see sources/okta/conformance). Nothing else may be missing from the SDK model.
var sdkExtras = []string{"device", "actor.detailEntry", "authenticationContext.rootSessionId"}

// sdkUnused are the SDK model's fields the source never emits (see ADR-0003). A new one fails the test, so the list
// stays the record of what we leave out.
var sdkUnused = []string{"actor.detail"}

// wireKind is the JSON kind a Go type has on the wire: string, number, bool, object, array, null (our null type),
// or any (an interface, which takes every kind). A pointer is the kind it points to; time.Time is a string.
func wireKind(t reflect.Type) string {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == reflect.TypeFor[null]():
		return "null"
	case t == reflect.TypeFor[time.Time](): // marshals as an RFC 3339 string
		return "string"
	case t.Kind() == reflect.Interface:
		return "any"
	case t.Kind() == reflect.Struct, t.Kind() == reflect.Map:
		return "object"
	case t.Kind() == reflect.Slice:
		return "array"
	case t.Kind() == reflect.String:
		return "string"
	case t.Kind() == reflect.Bool:
		return "bool"
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Float64:
		return "number"
	}
	return t.String()
}

// fields are the JSON fields of struct type t (a pointer is followed) by wire name, skipping json:"-".
func fields(t reflect.Type) map[string]reflect.StructField {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	out := map[string]reflect.StructField{}
	if t.Kind() != reflect.Struct {
		return out
	}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || name == "" || !f.IsExported() {
			continue
		}
		out[name] = f
	}
	return out
}

// elem is the struct a field nests (through pointers and slices), or nil when it nests none.
func elem(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct && t != reflect.TypeFor[null]() && t != reflect.TypeFor[time.Time]() {
		return t
	}
	return nil
}

func valueKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "bool"
	case int, int64, float64:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return fmt.Sprintf("%T", v)
}

// checkEmitted walks record value v against struct type t at path: every key is a field with the field's wire kind
// (null only where the field is a pointer or null), and every field of t is present. seen collects the paths seen
// non-null.
func checkEmitted(t *testing.T, path string, v any, st reflect.Type, seen map[string]bool) {
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: %T, want an object", path, v)
	}
	fs := fields(st)
	for k, val := range m {
		f, ok := fs[k]
		p := strings.TrimPrefix(path+"."+k, ".")
		if !ok {
			t.Fatalf("%s: emitted, but no field of %s", p, st.Name())
		}
		got, want := valueKind(val), wireKind(f.Type)
		nullable := f.Type.Kind() == reflect.Pointer || f.Type.Kind() == reflect.Map || want == "null"
		if got == "null" && !nullable {
			t.Fatalf("%s: null, but %s.%s is not a pointer", p, st.Name(), f.Name)
		}
		if got != "null" && got != want {
			t.Fatalf("%s: %s on the wire, %s in %s.%s", p, got, want, st.Name(), f.Name)
		}
		if got != "null" {
			seen[p] = true
		}
		if sub := elem(f.Type); sub != nil && got != "null" {
			if got == "array" {
				for _, x := range val.([]any) {
					checkEmitted(t, p, x, sub, seen)
				}
			} else {
				checkEmitted(t, p, val, sub, seen)
			}
		}
	}
	for k := range fs {
		if _, ok := m[k]; !ok {
			t.Fatalf("%s.%s: a field of %s, missing from the record", path, k, st.Name())
		}
	}
}

// allPaths are the paths of every field of st, nested ones included.
func allPaths(prefix string, st reflect.Type, out map[string]reflect.Type) {
	for k, f := range fields(st) {
		p := strings.TrimPrefix(prefix+"."+k, ".")
		out[p] = f.Type
		if sub := elem(f.Type); sub != nil {
			allPaths(p, sub, out)
		}
	}
}

// shapeEmitted is emitted plus the system-actor path, a run of the default baseline under another seed, and every
// event type a scenario file can render, so every field of every struct is set somewhere.
func shapeEmitted(t *testing.T) []sdk.Ev {
	t.Helper()
	evs := append(emitted(t), gen(sdktest.Ctx(12), 2000)...)
	c := sdktest.Ctx(13)
	evs = append(evs, ev(c, t0, nil, "system.test", "A system action", "system.test", nil, opts{}))
	p, admin := c.World.ActivePeople[0], admins(c.World)[0]
	actions := make([]string, 0, len(fileTypes))
	for a := range fileTypes {
		actions = append(actions, a)
	}
	sort.Strings(actions)
	for i, a := range actions {
		for _, failed := range []bool{false, true} {
			e, err := FileRecord(c, t0+float64(i), sdk.FileCall{Action: a, User: &p, Actor: &admin, Failed: failed,
				Names: map[string]string{"group": "engineering-all", "app": "Slack"}, Scenario: "shape", Incident: "shape-1"})
			if err != nil {
				t.Fatalf("%s: %v", a, err)
			}
			evs = append(evs, e)
		}
	}
	return evs
}

// TestRecordStructsMatchEmitted: every key of every emitted record, at every depth, is a field of its struct with
// the field's JSON kind, every field is in every record, and every field is non-null somewhere (only the null
// fields are always null).
func TestRecordStructsMatchEmitted(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range shapeEmitted(t) {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		checkEmitted(t, "", m, reflect.TypeFor[logEvent](), seen)
	}
	paths := map[string]reflect.Type{}
	allPaths("", reflect.TypeFor[logEvent](), paths)
	for p, typ := range paths {
		if wireKind(typ) != "null" && !seen[p] {
			t.Errorf("%s is never emitted with a value", p)
		}
	}
}

// compatible reports whether a field of wire kind ours decodes into an SDK field of wire kind theirs.
func compatible(ours, theirs string) bool {
	return ours == theirs || ours == "null" || theirs == "any"
}

// TestRecordStructsMatchSDK compares the structs with okta-sdk-golang's LogEvent through their JSON tags: every
// field of ours is a field of the SDK type at the same path with a compatible JSON kind, except the documented
// extras (sdkExtras), and the SDK fields we leave out are exactly sdkUnused.
func TestRecordStructsMatchSDK(t *testing.T) {
	ours, theirs := map[string]reflect.Type{}, map[string]reflect.Type{}
	allPaths("", reflect.TypeFor[logEvent](), ours)
	allPaths("", reflect.TypeFor[okta.LogEvent](), theirs)
	extra := func(p string) bool {
		for _, x := range sdkExtras {
			if p == x || strings.HasPrefix(p, x+".") {
				return true
			}
		}
		return false
	}
	for p, typ := range ours {
		st, ok := theirs[p]
		if extra(p) {
			if ok {
				t.Errorf("%s is listed in sdkExtras, but the SDK model has it now", p)
			}
			continue
		}
		if !ok {
			t.Errorf("%s: a field of ours, not of the SDK's LogEvent", p)
			continue
		}
		if !compatible(wireKind(typ), wireKind(st)) {
			t.Errorf("%s: %s in ours, %s in the SDK", p, wireKind(typ), wireKind(st))
		}
	}
	var unused []string
	for p := range theirs {
		if _, ok := ours[p]; !ok {
			unused = append(unused, p)
		}
	}
	sort.Strings(unused)
	if !slices.Equal(unused, sdkUnused) {
		t.Errorf("SDK fields we do not emit: %v, want %v (update sdkUnused and ADR-0003)", unused, sdkUnused)
	}
}

// TestRecordsDecodeThroughSDK: every emitted record decodes into okta-sdk-golang's LogEvent with unknown fields
// rejected, after the strict check removes the three documented extras (sources/okta/conformance).
func TestRecordsDecodeThroughSDK(t *testing.T) {
	n := 0
	for _, e := range shapeEmitted(t) {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range conformance.Okta(b) {
			t.Fatalf("%s: %s\n%s", v.Check, v.Detail, b)
		}
		n++
	}
	if n < 2000 {
		t.Fatalf("only %d records checked", n)
	}
}
