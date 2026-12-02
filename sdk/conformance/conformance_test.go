package conformance_test

import (
	"sort"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

// toyRecord stands in for a vendor type.
type toyRecord struct {
	ID    string `json:"id"`
	Count int    `json:"count"`
}

func toyCheck(line []byte) []conformance.Violation {
	var r toyRecord
	if err := conformance.StrictDecode(line, &r); err != nil {
		return []conformance.Violation{{Check: "strict_decode", Detail: conformance.FirstLine(err.Error())}}
	}
	return nil
}

// A registered check is found by its kind, listed in sorted order, and rejects what its vendor type rejects.
func TestRegisterLookupKinds(t *testing.T) {
	for _, k := range []string{"zz.toy", "aa.toy"} {
		conformance.Register(conformance.Check{Kind: k, Reference: "toyRecord", Fn: toyCheck})
	}
	kinds := conformance.Kinds()
	if !sort.StringsAreSorted(kinds) || len(kinds) < 2 {
		t.Fatalf("Kinds = %v", kinds)
	}
	c, ok := conformance.Lookup("zz.toy")
	if !ok || c.Reference != "toyRecord" || c.Kind != "zz.toy" {
		t.Fatalf("Lookup = %+v, %v", c, ok)
	}
	if _, ok := conformance.Lookup("missing.kind"); ok {
		t.Fatal("unregistered kind found")
	}
	if v := c.Fn([]byte(`{"id":"a","count":2}`)); v != nil {
		t.Fatalf("valid record rejected: %v", v)
	}
	for _, bad := range []string{`{"id":"a","extra":1}`, `{"id":5}`, `{"count":"2"}`, `nope`} {
		if v := c.Fn([]byte(bad)); len(v) != 1 || v[0].Check != "strict_decode" || v[0].Detail == "" {
			t.Errorf("%s: %v", bad, v)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("registering a kind twice did not panic")
		}
	}()
	conformance.Register(conformance.Check{Kind: "aa.toy"})
}

// StrictDecode is what turns a vendor type into a spec: unknown fields are an error, at any depth.
func TestStrictDecode(t *testing.T) {
	var v struct {
		A struct {
			B int `json:"b"`
		} `json:"a"`
	}
	if err := conformance.StrictDecode([]byte(`{"a":{"b":1}}`), &v); err != nil || v.A.B != 1 {
		t.Fatalf("valid: %v %+v", err, v)
	}
	if err := conformance.StrictDecode([]byte(`{"a":{"b":1,"c":2}}`), &v); err == nil {
		t.Fatal("nested unknown field accepted")
	}
	if err := conformance.StrictDecode([]byte(`{"a":{"b":"x"}}`), &v); err == nil {
		t.Fatal("wrong type accepted")
	}
}

func TestFirstLine(t *testing.T) {
	for in, want := range map[string]string{"": "", "one": "one", "one\ntwo": "one", "\nx": ""} {
		if got := conformance.FirstLine(in); got != want {
			t.Errorf("FirstLine(%q) = %q, want %q", in, got, want)
		}
	}
}
