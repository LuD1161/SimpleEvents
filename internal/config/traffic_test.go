package config

import (
	"strings"
	"testing"
)

// A share group that does not sum to 1 is an error naming the group, its keys and the sum, at the group's line.
func TestShareGroupsMustSumToOne(t *testing.T) {
	src := edit(t, "      reads: 0.80                  # read-only calls", "      reads: 0.70                  # read-only calls")
	msg := parseErr(t, src, Options{})
	want := "aws.baseline.events: the shares reads + ci_changes + cli_changes + console_logins + autoscaling must sum to 1, got 0.9"
	if !strings.Contains(msg, want) {
		t.Fatalf("got %q, want %q", msg, want)
	}
	if line := lineOf(t, src, "    events:                        # what an event is (sum to 1)\n      reads: 0.70"); !strings.Contains(msg, ":"+itoa(line)+": ") {
		t.Fatalf("the error must point at line %d: %q", line, msg)
	}
	for _, tc := range []struct{ old, new, want string }{
		{"      people: 0.75 ", "      people: 1.75 ", "github.baseline.actors.people: must be within [0, 1], got 1.75"},
		{"      logins: 0.90 ", "      logins: 0.80 ", "workspace.baseline.events: the shares logins + admin_changes must sum to 1, got 0.9"},
		{"    mfa_challenge: 0.10 ", "    mfa_challenge: -0.1 ", "okta.baseline.mfa_challenge: must be within [0, 1]"},
		{"    session_hours: 8 ", "    session_hours: 24 ", "aws.baseline.session_hours: must be within [1, 12]"},
		{"  profile: steady ", "  profile: bursty ", `delivery.profile: "bursty" is not one of steady, spiky, outage`},
		{"  ips_per_person: 2 ", "  ips_per_person: 0 ", "identities.ips_per_person: must be within [1, 16], got 0"},
		{"  aws: 0.5 ", "  aws: 0 ", ""}, // gcp and okta still make a mix
	} {
		_, err := Parse("test.yaml", []byte(edit(t, tc.old, tc.new)), Options{})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.new, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", tc.new, err, tc.want)
		}
	}
	noMix := edit(t, "  aws: 0.5 ", "  aws: 0 ")
	noMix = strings.Replace(noMix, "  gcp: 0.25 ", "  gcp: 0 ", 1)
	noMix = strings.Replace(noMix, "  okta: 0.25 ", "  okta: 0 ", 1)
	if msg := parseErr(t, noMix, Options{}); !strings.Contains(msg, "mix: needs a weight above 0") {
		t.Fatalf("got %q", msg)
	}
}

func TestChoose(t *testing.T) {
	for _, tc := range []struct {
		u    float64
		want int
	}{{0, 0}, {0.49, 0}, {0.5, 2}, {0.99, 2}, {1.5, 2}} {
		if got := Choose(tc.u, 0.5, 0, 0.5); got != tc.want {
			t.Errorf("Choose(%v) = %d, want %d", tc.u, got, tc.want)
		}
	}
}
