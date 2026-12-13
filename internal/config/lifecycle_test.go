package config

import (
	"bytes"
	"strings"
	"testing"
)

func TestLifecycleBlock(t *testing.T) {
	for _, on := range []bool{false, true} {
		b, err := WithLifecycle(DefaultYAML(), on)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Parse("lifecycle", b, Options{})
		if err != nil {
			t.Fatal(err)
		}
		lc := c.Identities.Lifecycle
		if lc == nil || lc.Enabled != on || lc.LookbackDays != 400 {
			t.Fatalf("enabled %v: got %+v", on, lc)
		}
		if got := lc.Credentials.LongLivedKey.RotationsPerMonth(); got != 0.33 {
			t.Errorf("rotations per month %v", got)
		}
	}
	if Default().Identities.Lifecycle != nil {
		t.Error("the built-in default must leave lifecycle out (off)")
	}
	if _, err := WithLifecycle([]byte("version: 1\n"), true); err == nil {
		t.Error("no identities section accepted")
	}
}

func TestLifecycleHiddenFromDocs(t *testing.T) {
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s, []byte("lookback_days")) {
		t.Error("the schema names the hidden lifecycle block")
	}
	if strings.Contains(Reference(), "identities.lifecycle") {
		t.Error("the reference names the hidden lifecycle block")
	}
}

func TestLifecycleValidation(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"lookback": {"lookback_days: 400", "lookback_days: 0", "lookback_days: must be a number > 0"},
		"share":    {"left_active_share: 0.10", "left_active_share: 2", "left_active_share"},
		"range":    {"overlap_hours: {min: 1, max: 72}", "overlap_hours: {min: 9, max: 2}", "overlap_hours.max"},
		"workday":  {"rotate: {per_month: 0.33}", "rotate: {per_workday: 1}", "per_workday is not supported"},
	}
	for name, tc := range cases {
		b, _ := WithLifecycle(DefaultYAML(), true)
		b = bytes.Replace(b, []byte(tc.from), []byte(tc.to), 1)
		_, err := Parse(name, b, Options{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	for unit, want := range map[string]float64{"rotate: {per_day: 1}": 30, "rotate: {per_week: 7}": 30} {
		b, _ := WithLifecycle(DefaultYAML(), true)
		c, err := Parse(unit, bytes.Replace(b, []byte("rotate: {per_month: 0.33}"), []byte(unit), 1), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Identities.Lifecycle.Credentials.LongLivedKey.RotationsPerMonth(); got != want {
			t.Errorf("%s: %v", unit, got)
		}
	}
}
