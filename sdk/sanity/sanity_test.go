package sanity_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

func rec(t *testing.T, s string) map[string]any {
	t.Helper()
	r, err := sanity.Decode(&sdk.Ev{Record: json.RawMessage(s)})
	if err != nil {
		t.Fatal(err)
	}
	return r.M
}

// The path helpers walk objects and arrays, keep numbers exact, and return zero values for anything absent or of
// another type rather than failing.
func TestPathHelpers(t *testing.T) {
	m := rec(t, `{"a":{"b":"x","n":12345678901234567890,"z":null,"arr":[{"c":"y"},2]},"s":"top"}`)
	for _, c := range []struct {
		path string
		want any
	}{
		{"a.b", "x"}, {"s", "top"}, {"a.arr.0.c", "y"}, {"a.arr.1", json.Number("2")},
		{"a.missing", nil}, {"a.arr.5", nil}, {"a.arr.-1", nil}, {"a.arr.x", nil}, {"s.deeper", nil}, {"a.z", nil},
	} {
		if got := sanity.Get(m, c.path); got != c.want {
			t.Errorf("Get(%s) = %#v, want %#v", c.path, got, c.want)
		}
	}
	if sanity.Str(m, "a.b") != "x" || sanity.Str(m, "a.n") != "" || sanity.Str(m, "nope") != "" {
		t.Error("Str")
	}
	if n, ok := sanity.Num(m, "a.n"); !ok || n.String() != "12345678901234567890" {
		t.Errorf("Num kept %v, %v", n, ok)
	}
	if _, ok := sanity.Num(m, "a.b"); ok {
		t.Error("string read as a number")
	}
	if !sanity.Has(m, "a.z") || !sanity.Has(m, "s") || sanity.Has(m, "a.q") || sanity.Has(m, "s.x") || sanity.Has(m, "q.r") {
		t.Error("Has: null-valued keys are present, missing ones and paths through non-objects are not")
	}
	if sanity.Obj(m, "a") == nil || sanity.Obj(m, "s") != nil || len(sanity.Arr(m, "a.arr")) != 2 || sanity.Arr(m, "a") != nil {
		t.Error("Obj/Arr")
	}
}

func TestDecode(t *testing.T) {
	id := "e-1"
	ev := &sdk.Ev{Record: map[string]any{"k": 1.5, "s": []string{"a"}}, Label: sdk.Label{EventID: &id}}
	r, err := sanity.Decode(ev)
	if err != nil || r.ID != "e-1" || r.Ev != ev {
		t.Fatalf("Decode: %+v %v", r, err)
	}
	if n, ok := sanity.Num(r.M, "k"); !ok || n != "1.5" {
		t.Errorf("number not kept as json.Number: %#v", r.M["k"])
	}
	if r, _ := sanity.Decode(&sdk.Ev{Record: map[string]any{}}); r.ID != "" {
		t.Error("a null event id must decode as empty")
	}
	if _, err := sanity.Decode(&sdk.Ev{Record: make(chan int)}); err == nil {
		t.Error("unencodable record accepted")
	}
	if _, err := sanity.Decode(&sdk.Ev{Record: []any{1}}); err == nil {
		t.Error("a record that is not an object accepted")
	}
}

func TestRFC3339UTC(t *testing.T) {
	good := []struct {
		s    string
		frac int
		want float64
	}{
		{"2026-11-01T00:00:00Z", 0, 1793491200},
		{"2026-11-01T00:00:00.250Z", 3, 1793491200.25},
		{"2026-11-01T00:00:00.123456Z", 6, 1793491200.123456},
		{"2026-11-01T00:00:00.5Z", -1, 1793491200.5},
		{"2026-11-01T00:00:00Z", -1, 1793491200},
	}
	for _, c := range good {
		got, err := sanity.RFC3339UTC(c.s, c.frac)
		if err != nil || !sanity.Near(got, c.want, 1e-6) {
			t.Errorf("RFC3339UTC(%q, %d) = %v, %v", c.s, c.frac, got, err)
		}
	}
	for _, c := range []struct {
		s    string
		frac int
		why  string
	}{
		{"2026-11-01T00:00:00+00:00", -1, "not UTC"},
		{"2026-11-01T00:00:00Z", 3, "fractional digits"},
		{"2026-11-01T00:00:00.12Z", 3, "fractional digits"},
		{"2026-13-01T00:00:00Z", 0, "not RFC 3339"},
		{"yesterdayZ", -1, "not RFC 3339"},
	} {
		if _, err := sanity.RFC3339UTC(c.s, c.frac); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("RFC3339UTC(%q, %d): %v, want %q", c.s, c.frac, err, c.why)
		}
	}
	if sanity.ISOUTC(1793491200.25) != "2026-11-01T00:00:00.250Z" {
		t.Error("ISOUTC")
	}
	if !sanity.Near(10, 10.5, 0.5) || sanity.Near(10, 10.6, 0.5) || !sanity.Near(10.5, 10, 0.5) {
		t.Error("Near is symmetric and inclusive")
	}
}

// UniqueBy reports the second and later uses of a key, skips intended re-deliveries and empty keys.
func TestUniqueBy(t *testing.T) {
	mk := func(id, key string, dup bool) *sanity.Rec {
		return &sanity.Rec{ID: id, M: map[string]any{"k": key}, Ev: &sdk.Ev{Source: "toy.log", Label: sdk.Label{Duplicate: dup}}}
	}
	rs := []*sanity.Rec{mk("1", "a", false), mk("2", "b", false), mk("3", "a", false), mk("4", "a", true), mk("5", "", false), mk("6", "", false), mk("7", "b", false)}
	v := sanity.UniqueBy("toy.unique", rs, func(r *sanity.Rec) string { return sanity.Str(r.M, "k") })
	if len(v) != 2 || v[0].EventID != "3" || v[1].EventID != "7" || v[0].Rule != "toy.unique" || v[0].Source != "toy.log" ||
		!strings.Contains(v[0].Message, `"a" already used by event 1`) {
		t.Fatalf("UniqueBy = %+v", v)
	}
	if s := v[0].String(); s != `toy.unique [toy.log 3]: "a" already used by event 1` {
		t.Errorf("String = %q", s)
	}
	if got := sanity.Errs("", "x", "", "y"); !slices.Equal(got, []string{"x", "y"}) || sanity.Errs("", "") != nil {
		t.Errorf("Errs = %v", got)
	}
}

// NewEnv indexes the world's people by e-mail, case-insensitively, and defaults to the built-in world.
func TestNewEnv(t *testing.T) {
	x := sanity.NewEnv(nil, 1, 2, true)
	if x.World == nil || x.Start != 1 || x.End != 2 || !x.AllowRealValues {
		t.Fatalf("env %+v", x)
	}
	p := sdktest.World().People[0]
	got, ok := x.Person(strings.ToUpper(p.Email()))
	if !ok || got.Handle != p.Handle {
		t.Fatalf("Person(%s) = %v, %v", p.Email(), got, ok)
	}
	if _, ok := x.Person("nobody@example.com"); ok {
		t.Fatal("unknown person found")
	}
	w := sdktest.World()
	if sanity.NewEnv(w, 0, 0, false).World != w {
		t.Fatal("given world not used")
	}
}

// Register keeps each source's rules in its own order, lists sources in kind order, and rejects a second
// registration of the same kind.
func TestRegister(t *testing.T) {
	sanity.Register("zz.toy", func() []sanity.Rule { return []sanity.Rule{{ID: "zz.toy.b"}, {ID: "zz.toy.a"}} })
	sanity.Register("aa.toy", func() []sanity.Rule { return []sanity.Rule{{ID: "aa.toy.x"}} })
	var ids []string
	for _, r := range sanity.Registered() {
		ids = append(ids, r.ID)
	}
	if strings.Join(ids, ",") != "aa.toy.x,zz.toy.b,zz.toy.a" {
		t.Fatalf("Registered = %v", ids)
	}
	if k := sanity.RegisteredKinds(); !slices.Equal(k, []string{"aa.toy", "zz.toy"}) {
		t.Fatalf("RegisteredKinds = %v", k)
	}
	defer func() {
		if recover() == nil {
			t.Error("second registration did not panic")
		}
	}()
	sanity.Register("aa.toy", nil)
}

// ParseARN splits an ARN into its parts, keeping colons inside the resource, and rejects too few parts.
func TestParseARN(t *testing.T) {
	a, err := sanity.ParseARN("arn:aws:lambda:us-east-1:111111111111:function:orders-api:$LATEST")
	if err != nil {
		t.Fatal(err)
	}
	if a.Partition != "aws" || a.Service != "lambda" || a.Region != "us-east-1" || a.Account != "111111111111" ||
		a.Resource != "function:orders-api:$LATEST" {
		t.Fatalf("ParseARN = %+v", a)
	}
	for _, s := range []string{"", "arn:aws:s3", "urn:aws:s3:::b", "arn:aws:iam::111111111111"} {
		if _, err := sanity.ParseARN(s); err == nil {
			t.Errorf("ParseARN(%q) accepted", s)
		}
	}
}

// Each ValidARN rule names what is wrong; an ARN of a service without rules is checked only in outline.
func TestValidARNReasons(t *testing.T) {
	for s, why := range map[string]string{
		"arn:aws-mars:iam::111111111111:role/x":                  "unknown partition",
		"arn:aws::::x":                                           "empty service or resource",
		"arn:aws:iam::111111111111:":                             "empty service or resource",
		"arn:aws:sts:us-east-1:111111111111:assumed-role/a/b":    "global service",
		"arn:aws:sts::1:assumed-role/a/b":                        "account",
		"arn:aws:iam::1:role/x":                                  "account",
		"arn:aws:iam::111111111111:user/":                        "user needs a name",
		"arn:aws:iam::111111111111:saml-provider/":               "saml-provider needs a name",
		"arn:aws:lambda:us-east-1:1:function:x":                  "account",
		"arn:aws:ssm:moon-1:111111111111:parameter/x":            "Region",
		"arn:aws:ec2:us-east-1:1:instance/i-01234567":            "account",
		"arn:aws:ec2:us-east-1:111111111111:volume":              "EC2 resource must be <type>/<id>",
		"arn:aws:kms:moon-1:111111111111:key/x":                  "Region",
		"arn:aws:secretsmanager:moon-1:111111111111:secret:x-ab": "Region",
		"arn:aws:cloudtrail:moon-1:111111111111:trail/x":         "Region",
	} {
		if err := sanity.ValidARN(s); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("ValidARN(%q) = %v, want %q", s, err, why)
		}
	}
	for _, s := range []string{"arn:aws:sqs:us-east-1:111111111111:queue", "arn:aws:ec2:us-east-1:111111111111:volume/vol-1", "arn:aws-cn:s3:::b-1"} {
		if err := sanity.ValidARN(s); err != nil {
			t.Errorf("ValidARN(%q) = %v", s, err)
		}
	}
}
