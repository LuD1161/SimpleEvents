package workspace

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/workspace/conformance"
)

// The shape tests: the record structs (record.go) against what the source emits, and against the Reports API
// Activity type of google.golang.org/api/admin/reports/v1, the vendor model (ADR-0003).

// tagOf is a struct field's wire name and whether it travels as a string (the ",string" option).
func tagOf(f reflect.StructField) (string, bool) {
	name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
	return name, hasOpt(opts, "string")
}

func hasOpt(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}

// wireKind is the JSON kind of a field on the wire: string, number, bool, object or array. A pointer is the kind it
// points to; a ",string" number is a string.
func wireKind(f reflect.StructField) string {
	t := f.Type
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if _, str := tagOf(f); str {
		return "string"
	}
	switch t.Kind() {
	case reflect.Struct, reflect.Map:
		return "object"
	case reflect.Slice:
		return "array"
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "bool"
	case reflect.Int, reflect.Int64, reflect.Float64:
		return "number"
	}
	return t.String()
}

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
		if name, _ := tagOf(f); name != "-" && name != "" && f.IsExported() {
			out[name] = f
		}
	}
	return out
}

// elem is the struct a field nests (through pointers and slices), or nil when it nests none.
func elem(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		return t
	}
	return nil
}

func valueKind(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "bool"
	case float64:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return fmt.Sprintf("%T", v)
}

// checkEmitted walks record value v against struct type st at path: every key is a field with the field's wire
// kind. seen collects the paths emitted.
func checkEmitted(t *testing.T, path string, v any, st reflect.Type, seen map[string]bool) {
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%s: %T, want an object", path, v)
	}
	fs := fields(st)
	for k, val := range m {
		p := strings.TrimPrefix(path+"."+k, ".")
		f, ok := fs[k]
		if !ok {
			t.Fatalf("%s: emitted, but no field of %s", p, st.Name())
		}
		if got, want := valueKind(val), wireKind(f); got != want {
			t.Fatalf("%s: %s on the wire, %s in %s.%s", p, got, want, st.Name(), f.Name)
		}
		seen[p] = true
		sub := elem(f.Type)
		switch {
		case sub == nil:
		case valueKind(val) == "array":
			for _, x := range val.([]any) {
				checkEmitted(t, p, x, sub, seen)
			}
		default:
			checkEmitted(t, p, val, sub, seen)
		}
	}
}

// allPaths are the wire paths of every field of st, nested ones included, with the field.
func allPaths(prefix string, st reflect.Type, out map[string]reflect.StructField) {
	for k, f := range fields(st) {
		p := strings.TrimPrefix(prefix+"."+k, ".")
		out[p] = f
		if sub := elem(f.Type); sub != nil {
			allPaths(p, sub, out)
		}
	}
}

// shapeEmitted is emitted plus every event a scenario file can render.
func shapeEmitted(t *testing.T) []sdk.Ev {
	t.Helper()
	evs := emitted()
	c := sdktest.Ctx(13)
	p, admin := c.World.ActivePeople[0], c.World.ActivePeople[1]
	actions := []string{"login.login_success", "login.login_failure", "admin.CREATE_GROUP", "admin.CHANGE_APPLICATION_SETTING"}
	for name := range fileUserActions {
		actions = append(actions, "admin."+name)
	}
	sort.Strings(actions)
	for i, a := range actions {
		for _, dets := range [][]string{nil, {"shape_detection"}} {
			e, err := FileRecord(c, t0+float64(i), sdk.FileCall{Action: a, User: &p, Actor: &admin, Detections: dets,
				Names: map[string]string{"group": "team-shape"}, Values: map[string]string{"application": "Calendar", "setting": "Sharing"},
				Scenario: "shape", Incident: "shape-1"})
			if err != nil {
				t.Fatalf("%s: %v", a, err)
			}
			evs = append(evs, e)
		}
	}
	return evs
}

// TestRecordStructsMatchEmitted: every key of every emitted record, at every depth, is a field of its struct with
// the field's JSON kind, and every field is emitted somewhere.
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
		checkEmitted(t, "", m, reflect.TypeFor[activity](), seen)
	}
	paths := map[string]reflect.StructField{}
	allPaths("", reflect.TypeFor[activity](), paths)
	for p := range paths {
		if !seen[p] {
			t.Errorf("%s is never emitted", p)
		}
	}
}

// TestRecordStructsMatchSDK compares the structs with the Reports API Activity type through their JSON tags: every
// field of ours is a field of Activity at the same path, with the same JSON kind and the same ",string" option.
// The model's fields we leave out are logged; ADR-0003 lists them.
func TestRecordStructsMatchSDK(t *testing.T) {
	ours, theirs := map[string]reflect.StructField{}, map[string]reflect.StructField{}
	allPaths("", reflect.TypeFor[activity](), ours)
	allPaths("", reflect.TypeFor[reports.Activity](), theirs)
	for p, f := range ours {
		g, ok := theirs[p]
		if !ok {
			t.Errorf("%s: a field of ours, not of Activity", p)
			continue
		}
		if wireKind(f) != wireKind(g) {
			t.Errorf("%s: %s in ours, %s in Activity", p, wireKind(f), wireKind(g))
		}
		if _, s := tagOf(f); s != func() bool { _, s := tagOf(g); return s }() {
			t.Errorf("%s: the ,string option differs from Activity's", p)
		}
	}
	var unused []string
	for p := range theirs {
		i := strings.LastIndexByte(p, '.')
		if _, ok := ours[p]; !ok && (i < 0 || ours[p[:i]].Name != "") { // the outermost field left out only
			unused = append(unused, p)
		}
	}
	sort.Strings(unused)
	t.Logf("Activity fields the source does not emit: %v", unused)
}

// TestRecordsDecodeThroughSDK: every emitted record decodes into Activity with unknown fields rejected at every level
// (sources/workspace/conformance), and the vendor type's own marshalling of the decoded value gives back the same
// bytes, so what we leave out (empty values) is what the vendor's wire form leaves out.
func TestRecordsDecodeThroughSDK(t *testing.T) {
	n := 0
	for _, e := range shapeEmitted(t) {
		want, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range conformance.Workspace(want) {
			t.Fatalf("%s: %s\n%s", v.Check, v.Detail, want)
		}
		var a reports.Activity
		if err := json.Unmarshal(want, &a); err != nil {
			t.Fatal(err)
		}
		for _, ev := range a.Events {
			for _, p := range ev.Parameters {
				if p.Name == "is_suspicious" { // a false bool travels only when forced; the record always sends it
					p.ForceSendFields = []string{"BoolValue"}
				}
			}
		}
		got, _ := json.Marshal(&a)
		if string(got) != string(want) {
			t.Fatalf("round trip through Activity differs:\n%s\n%s", want, got)
		}
		n++
	}
	if n < 1000 {
		t.Fatalf("only %d records checked", n)
	}
}

// Empty values are left out, as the API leaves them out: a parameter, event or activity with nothing set is an
// empty object, never one with empty strings.
func TestEmptyValuesLeftOut(t *testing.T) {
	if m := (&eventParam{Value: new(string)}).record(); len(m) != 0 {
		t.Fatalf("empty parameter %v", m)
	}
	if m := (&activityEvent{}).record(); len(m) != 0 {
		t.Fatalf("empty event %v", m)
	}
	m := (&activity{}).record()
	if len(m) != 2 || len(m["id"].(map[string]any)) != 0 || len(m["actor"].(map[string]any)) != 0 {
		t.Fatalf("empty activity %v", m)
	}
	if got := (&activity{ID: activityID{UniqueQualifier: 42}}).record()["id"].(map[string]any)["uniqueQualifier"]; got != "42" {
		t.Fatalf("uniqueQualifier %v", got)
	}
}
