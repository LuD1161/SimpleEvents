package apispec

import "testing"

// A string with a placeholder compiles to parts; braces that are not placeholders (a regular expression in an
// error message) stay text.
func TestCompileString(t *testing.T) {
	if got := compileString("arn:aws:rds:{region}:{account}:db:{r2}"); len(got.(Parts)) != 6 {
		t.Fatalf("parts: %v", got)
	}
	if got := compileString("must match [0-9]{12}: ok"); got != "must match [0-9]{12}: ok" {
		t.Fatalf("literal braces changed: %v", got)
	}
	for r, want := range map[string]string{"r12": "r", "i3": "i", "account": "account", "account4": "account", "region": "region", "region2": "region",
		"time-ms": "time-ms", "epoch-ms": "epoch-ms", "action": "action", "epoch-s": "epoch-s", "time-offset": "time-offset", "time-text": "time-text"} {
		if got := RefKind(Ref(r)); got != want {
			t.Errorf("RefKind(%s) = %s, want %s", r, got, want)
		}
	}
	if AccountIndex("account7") != 7 || AccountIndex("account") != 0 {
		t.Error("AccountIndex")
	}
}
