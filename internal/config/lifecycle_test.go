package config

import (
	"bytes"
	"strings"
	"testing"
)

func TestLifecycleBlock(t *testing.T) {
	lc := Default().Identities.Lifecycle
	if lc == nil || lc.LookbackDays != 400 {
		t.Fatalf("default.yaml lifecycle block: %+v", lc)
	}
	if got := lc.Credentials.LongLivedKey.RotationsPerMonth(); got != 0.33 {
		t.Errorf("rotations per month %v", got)
	}
	if first, again := DefaultLifecycle(), DefaultLifecycle(); first != again || first.LookbackDays != lc.LookbackDays {
		t.Error("DefaultLifecycle is not the parsed default block")
	}
	// Left out of a file, the built-in values apply.
	b := DefaultYAML()
	i := bytes.Index(b, []byte("  # Credential lifecycles"))
	j := bytes.Index(b, []byte("\nmix:"))
	c, err := Parse("no lifecycle", append(append([]byte(nil), b[:i]...), b[j+1:]...), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Identities.Lifecycle != nil || c.Identities.LifecycleSettings() != DefaultLifecycle() {
		t.Error("a file without the block does not get the built-in values")
	}
	if Default().Identities.LifecycleSettings().LookbackDays != 400 {
		t.Error("LifecycleSettings of a file with the block")
	}
}

func TestLifecycleInDocs(t *testing.T) {
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(s, []byte("lookback_days")) {
		t.Error("the schema leaves out the lifecycle block")
	}
	if !strings.Contains(Reference(), "identities.lifecycle") {
		t.Error("the reference leaves out the lifecycle block")
	}
	// The switch is gone: a file that still sets it is refused rather than silently ignored.
	b := bytes.Replace(DefaultYAML(), []byte("    lookback_days: 400"), []byte("    enabled: true\n    lookback_days: 400"), 1)
	if _, err := Parse("old switch", b, Options{}); err == nil || !strings.Contains(err.Error(), "enabled") {
		t.Errorf("identities.lifecycle.enabled accepted: %v", err)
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
		b := DefaultYAML()
		b = bytes.Replace(b, []byte(tc.from), []byte(tc.to), 1)
		_, err := Parse(name, b, Options{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	for unit, want := range map[string]float64{"rotate: {per_day: 1}": 30, "rotate: {per_week: 7}": 30} {
		b := DefaultYAML()
		c, err := Parse(unit, bytes.Replace(b, []byte("rotate: {per_month: 0.33}"), []byte(unit), 1), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Identities.Lifecycle.Credentials.LongLivedKey.RotationsPerMonth(); got != want {
			t.Errorf("%s: %v", unit, got)
		}
	}
}
