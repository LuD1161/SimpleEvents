package sdktest_test

import (
	"slices"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

func facts(enums map[string]string, paths ...string) sdktest.Facts {
	f := sdktest.Facts{Paths: map[string]bool{}, Enums: enums}
	for _, p := range paths {
		f.Paths[p] = true
	}
	return f
}

func TestCooccurDiffs(t *testing.T) {
	ok := map[string]string{"outcome": "SUCCESS", "severity": "INFO"}
	fail := map[string]string{"outcome": "FAILURE", "severity": "WARN"}
	real := []sdktest.Facts{
		// "id" is on every record; "a" always comes with "b"; "x" and "y" never come together; SUCCESS goes with
		// INFO and FAILURE with WARN.
		facts(ok, "id", "a", "b", "x", "obj", "obj.k"),
		facts(fail, "id", "y", "obj", "obj.k"),
	}
	cases := []struct {
		name string
		gen  []sdktest.Facts
		want []sdktest.Cooccur
	}{
		{"a generated record like a captured one", []sdktest.Facts{facts(ok, "id", "a", "b", "x", "obj", "obj.k")}, nil},
		{"required path missing, reported once at its shallowest", []sdktest.Facts{
			facts(ok, "a", "b", "x", "obj", "obj.k"), facts(fail, "id", "y")},
			[]sdktest.Cooccur{{Type: "t", Check: "required", B: "id"}, {Type: "t", Check: "required", B: "obj"}}},
		{"implication broken", []sdktest.Facts{facts(ok, "id", "a", "x", "obj", "obj.k"), facts(fail, "id", "b", "y", "obj", "obj.k")},
			// a, b and x always come together in the captured records, and never with y.
			[]sdktest.Cooccur{{Type: "t", Check: "exclusive", A: "b", B: "y"}, {Type: "t", Check: "implies", A: "a", B: "b"},
				{Type: "t", Check: "implies", A: "b", B: "a"}, {Type: "t", Check: "implies", A: "b", B: "x"},
				{Type: "t", Check: "implies", A: "x", B: "b"}}},
		{"exclusive paths together", []sdktest.Facts{facts(ok, "id", "a", "b", "x", "y", "obj", "obj.k")},
			[]sdktest.Cooccur{{Type: "t", Check: "exclusive", A: "a", B: "y"}, {Type: "t", Check: "exclusive", A: "b", B: "y"},
				{Type: "t", Check: "exclusive", A: "x", B: "y"}}},
		{"known values in a combination never captured", []sdktest.Facts{
			facts(map[string]string{"outcome": "SUCCESS", "severity": "WARN"}, "id", "a", "b", "x", "obj", "obj.k")},
			[]sdktest.Cooccur{{Type: "t", Check: "combo", A: "outcome=SUCCESS", B: "severity=WARN"}}},
		{"a value no captured record has is left to the union comparison", []sdktest.Facts{
			facts(map[string]string{"outcome": "SKIPPED", "severity": "INFO"}, "id", "a", "b", "x", "obj", "obj.k")}, nil},
		{"a path one side lacks is left to the union comparison", []sdktest.Facts{
			facts(ok, "id", "a", "b", "x", "obj", "obj.k", "extra")}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := sdktest.CooccurDiffs("t", real, c.gen)
			if !slices.Equal(got, c.want) {
				t.Errorf("got  %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestCooccurDiffsChildOfMissingObject(t *testing.T) {
	// A child is never paired with its own parent, and a child missing under an absent parent is reported at the
	// parent only.
	real := []sdktest.Facts{facts(nil, "p", "p.c", "q"), facts(nil, "p", "p.c")}
	gen := []sdktest.Facts{facts(nil, "q"), facts(nil, "p", "p.c")}
	got := sdktest.CooccurDiffs("t", real, gen)
	want := []sdktest.Cooccur{{Type: "t", Check: "required", B: "p"}}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if s := want[0].String(); s != `{"t", "required", "", "p"},` {
		t.Errorf("String() = %s", s)
	}
}

func TestCooccurDiffsThreeValues(t *testing.T) {
	// Every pair of the three values occurs in some captured record, never all three together: only the triple
	// check sees a generated record with all three.
	e := func(a, b, c string) map[string]string { return map[string]string{"a": a, "b": b, "c": c} }
	real := []sdktest.Facts{facts(e("1", "1", "0"), "id"), facts(e("1", "0", "1"), "id"), facts(e("0", "1", "1"), "id")}
	gen := []sdktest.Facts{facts(e("1", "1", "1"), "id"), facts(e("1", "1", "0"), "id")}
	got := sdktest.CooccurDiffs("t", real, gen)
	want := []sdktest.Cooccur{{Type: "t", Check: "combo3", A: "a=1", B: "b=1", C: "c=1"}}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if s := want[0].String(); s != `{"t", "combo3", "a=1", "b=1", "c=1"},` {
		t.Errorf("String() = %s", s)
	}
}

func TestCooccurDiffsEmpty(t *testing.T) {
	if got := sdktest.CooccurDiffs("t", nil, []sdktest.Facts{facts(nil, "a")}); got != nil {
		t.Errorf("no captured records: got %v, want nothing", got)
	}
}
