package shapes

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func mustDecode(t *testing.T, s string) any {
	t.Helper()
	v, err := DecodeBytes([]byte(s))
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return v
}

func encode(t *testing.T, v any, indent int) string {
	t.Helper()
	var b bytes.Buffer
	if err := Encode(&b, v, indent); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func compact(t *testing.T, v any) string {
	t.Helper()
	return strings.NewReplacer("\n", "", " ", "").Replace(encode(t, v, 1))
}

func TestSkelTypes(t *testing.T) {
	v := mustDecode(t, `{"b":"x","a":1,"f":1.5,"e":1e3,"t":true,"n":null,"o":{"z":[1,2.5,"s"]},"l":[],"m":[{"k":1},{"j":null},{"k":"s"}]}`)
	want := `{"b":"str","a":"int","f":"float","e":"float","t":"bool","n":"null","o":{"z":["float|int|str"]},"l":[],"m":[{"k":"int|str","j":"null"}]}`
	if got := compact(t, Skel(v)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestMerge(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{`"int"`, `"int"`, `"int"`},
		{`"int"`, `"str"`, `"int|str"`},
		{`"str|int"`, `"float"`, `"float|int|str"`},
		{`{"a":"int"}`, `{"a":"str","b":"null"}`, `{"a":"int|str","b":"null"}`},
		{`"null"`, `{"a":"int"}`, `{"a":"int"}`},
		{`{"a":"int"}`, `"null"`, `{"a":"int"}`},
		{`"null"`, `["int"]`, `["int"]`},
		{`["int"]`, `"null"`, `["int"]`},
		{`[]`, `["int"]`, `["int"]`},
		{`["int"]`, `[]`, `["int"]`},
		{`["int"]`, `["str"]`, `["int|str"]`},
		{`{"a":"int"}`, `"str"`, `"object|str"`},
		{`["int"]`, `{"a":"int"}`, `"array|object"`},
		{`"null"`, `"str"`, `"null|str"`},
	}
	for _, c := range cases {
		a, b := mustDecode(t, c.a), mustDecode(t, c.b)
		// Decoded JSON arrays and objects double as skeletons; json.Number never appears in these.
		if got := compact(t, Merge(a, b)); got != c.want {
			t.Errorf("Merge(%s, %s) = %s, want %s", c.a, c.b, got, c.want)
		}
	}
}

func TestMergeDoesNotMutate(t *testing.T) {
	a := mustDecode(t, `{"a":"int"}`)
	_ = Merge(a, mustDecode(t, `{"b":"str"}`))
	if got := compact(t, a); got != `{"a":"int"}` {
		t.Errorf("a changed: %s", got)
	}
}

func TestTypes(t *testing.T) {
	if got := strings.Join(Types("str|int"), ","); got != "int,str" {
		t.Error(got)
	}
	if got := Types(NewObj()); len(got) != 1 || got[0] != "object" {
		t.Error(got)
	}
	if got := Types([]any{}); got[0] != "array" {
		t.Error(got)
	}
	if Types(3) != nil {
		t.Error("unknown kind has no types")
	}
}

func TestObjOrder(t *testing.T) {
	o := NewObj()
	o.Set("b", 1)
	o.Set("a", 2)
	o.Set("b", 3)
	if k := strings.Join(o.Keys(), ""); k != "ba" {
		t.Error(k)
	}
	if v, _ := o.Get("b"); v != 3 || !o.Has("a") || o.Has("c") || o.Len() != 2 {
		t.Error("get/has/len")
	}
	if k := strings.Join(o.Sorted().Keys(), ""); k != "ab" {
		t.Error(k)
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, s := range []string{``, `{`, `{"a":`, `[1,`, `{"a":1} x`, `{"a":1}{}`, `nope`, `[1 2]`, `{"a" 1}`} {
		if _, err := DecodeBytes([]byte(s)); err == nil {
			t.Errorf("decode %q: want error", s)
		}
	}
	v := mustDecode(t, `[1,{"a":[]}]`)
	if _, ok := v.([]any); !ok {
		t.Error("array")
	}
	if n, ok := mustDecode(t, `12`).(json.Number); !ok || n != "12" {
		t.Error("number")
	}
	if _, err := DecodeValue(json.NewDecoder(strings.NewReader(`]`))); err == nil {
		t.Error("stray delimiter")
	}
}

func TestEncodeLayoutMatchesPython(t *testing.T) {
	o := NewObj()
	o.Set("s", "a\"b\\c\n\r\t\b\f\x01/é€😀")
	o.Set("l", []any{"x", []any{}})
	o.Set("e", NewObj())
	o.Set("n", nil)
	o.Set("b", true)
	o.Set("f", 97.0)
	o.Set("g", 0.5)
	o.Set("i", int64(7))
	o.Set("j", json.Number("9"))
	o.Set("m", map[string]int{"z": 1, "a": 2})
	o.Set("ss", []string{"p"})
	want := "{\n \"s\": \"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001/\\u00e9\\u20ac\\ud83d\\ude00\",\n \"l\": [\n  \"x\",\n  []\n ],\n \"e\": {},\n \"n\": null,\n \"b\": true,\n \"f\": 97.0,\n \"g\": 0.5,\n \"i\": 7,\n \"j\": 9,\n \"m\": {\n  \"a\": 2,\n  \"z\": 1\n },\n \"ss\": [\n  \"p\"\n ]\n}"
	if got := encode(t, o, 1); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := encode(t, []any{1}, 2); got != "[\n  1\n]" {
		t.Error(got)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestEncodeErrors(t *testing.T) {
	if err := Encode(&bytes.Buffer{}, struct{}{}, 1); err == nil {
		t.Error("unsupported type")
	}
	if err := Encode(&bytes.Buffer{}, []any{math.NaN()}, 1); err == nil {
		t.Error("NaN")
	}
	o := NewObj()
	o.Set("k", math.Inf(1))
	if err := Encode(&bytes.Buffer{}, o, 1); err == nil {
		t.Error("Inf")
	}
	if err := Encode(failWriter{}, "x", 1); err == nil {
		t.Error("write error")
	}
}

func TestRoundTripDecodeEncode(t *testing.T) {
	src := "{\n \"z\": 1,\n \"a\": [\n  {\n   \"k\": 1.5\n  }\n ]\n}"
	if got := encode(t, mustDecode(t, src), 1); got != src {
		t.Errorf("order not kept:\n%s", got)
	}
}
