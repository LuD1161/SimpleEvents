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
		"time-ms": "time-ms", "epoch-ms": "epoch-ms", "epoch-s": "epoch-s", "action": "action"} {
		if got := RefKind(Ref(r)); got != want {
			t.Errorf("RefKind(%s) = %s, want %s", r, got, want)
		}
	}
	if AccountIndex("account7") != 7 || AccountIndex("account") != 0 {
		t.Error("AccountIndex")
	}
}

// A spec keeps only addresses no network routes: private, unspecified, documentation and benchmarking ones, in
// IPv4 and IPv6; an address of the internet is found wherever it stands in a string.
func TestRoutableAddress(t *testing.T) {
	for _, s := range []string{"", "10.250.0.0/16", "0.0.0.0/0", "::/0", "192.0.2.53", "198.51.100.7", "203.0.113.10",
		"198.18.0.0/16", "2001:db8:1234:1a00::/56", "fd00::1", "arn:aws:iam::{account}:role/x", "02:{i3}", "v1.2.3",
		"Address 172.31.1.9 is in use", "AWS::S3::Bucket", "ab:cd:ef",
		"9d:1b:2d:05:b6:2e:83:ab:78:62:a0:50:1b:4c:f4:94"} {
		if got := RoutableAddress(s); got != "" {
			t.Errorf("RoutableAddress(%q) = %q, want none", s, got)
		}
	}
	for s, want := range map[string]string{"8.8.0.0/16": "8.8.0.0", "Address 9.9.9.9 is in use.": "9.9.9.9",
		"2600:1f18::/56": "2600:1f18::", "ip 2a05:d018::1 here": "2a05:d018::1"} {
		if got := RoutableAddress(s); got != want {
			t.Errorf("RoutableAddress(%q) = %q, want %q", s, got, want)
		}
	}
}
