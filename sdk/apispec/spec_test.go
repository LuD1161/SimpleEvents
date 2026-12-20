package apispec

import (
	"strings"
	"testing"
)

// A string with a placeholder compiles to parts; braces that are not placeholders (a regular expression in an
// error message) stay text.
func TestCompileString(t *testing.T) {
	if got := compileString("arn:aws:rds:{region}:{account}:db:{r2}"); len(got.(Parts)) != 6 {
		t.Fatalf("parts: %v", got)
	}
	if got := compileString("must match [0-9]{12}: ok"); got != "must match [0-9]{12}: ok" {
		t.Fatalf("literal braces changed: %v", got)
	}
	for r, want := range map[string]string{"r12": "r", "i3": "i", "account": "account", "account4": "account", "time-ms": "time-ms", "action": "action"} {
		if got := RefKind(Ref(r)); got != want {
			t.Errorf("RefKind(%s) = %s, want %s", r, got, want)
		}
	}
	if AccountIndex("account7") != 7 || AccountIndex("account") != 0 {
		t.Error("AccountIndex")
	}
}

// Parse fails on a placeholder that names no bound value and on a missing shape.
func TestParseRejects(t *testing.T) {
	base := `{"service":"svc","source":"svc.amazonaws.com","operations":{"APICall":{"readOnly":false,"logged":"yes"}},
	 "names":{"{r1}":{"key":"name"}},"ids":{"i9":{"kind":"hex","n":4}},"shapes":{"s1":{"name":"{r1}","x":"{nope}"},"s2":{"y":"{i9}"}},
	 "keysets":[["eventID"]],"calls":[{"op":"APICall","caller":"ci","params":"s1","keys":0},{"op":"APICall","caller":"ci","params":"s9","keys":0}]}`
	if _, err := Parse([]byte(base)); err == nil || !strings.Contains(err.Error(), "no shape s9") {
		t.Fatalf("missing shape accepted: %v", err)
	}
	ok := strings.Replace(strings.Replace(base, `,"x":"{nope}"`, "", 1), `"params":"s9"`, `"params":null`, 1)
	s, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if len(Refs(s.Calls[0].Params)) != 1 || len(Refs(s.Calls[1].Params)) != 0 {
		t.Error("refs")
	}
}
