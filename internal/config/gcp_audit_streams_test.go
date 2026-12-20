package config

import (
	"strings"
	"testing"
)

// A configuration written before the System Event and Policy Denied streams takes the built-in section.
func TestOldGCPConfigGetsAuditStreams(t *testing.T) {
	t.Parallel()
	c, _, err := Load("testdata/gcp-aed104f.yaml", Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := c.GCP.AuditStreams
	if s == nil || *s.SystemEvent.PerWeek != 0.5 || s.Policy.Perimeter != "prod_perimeter" || len(s.Policy.Calls) != 3 ||
		s.Policy.PerimeterProbe.Attempts.Min != 8 {
		t.Fatalf("audit_streams %+v", s)
	}
	if s == builtinGCPAuditStreams() {
		t.Fatal("the filled section must be a copy, not the shared built-in one")
	}
}

// Call names are checked against the catalogs the gcp source registers, so only where it is linked in (sources/all).
func TestAuditStreamsValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ old, new, want string }{
		{"      perimeter: prod_perimeter", "      perimeter: 9bad-name", "gcp.audit_streams.policy.perimeter"},
		{`      organization_id: "111111111111"`, `      organization_id: "org-1"`, "gcp.audit_streams.policy.organization_id"},
		{`      access_policy: "123456789"`, `      access_policy: "0"`, "gcp.audit_streams.policy.access_policy"},
		{"        constraint: constraints/gcp.restrictServiceUsage", "        constraint: gcp.restrictServiceUsage", "gcp.audit_streams.policy.org_policy_dry_run.constraint"},
		{"      restart_after_seconds: {min: 30, max: 180}", "      restart_after_seconds: {min: 180, max: 30}", "gcp.audit_streams.system_event.restart_after_seconds"},
		{"        attempts: {min: 8, max: 15}", "        attempts: {min: 0, max: 15}", "gcp.audit_streams.policy.perimeter_probe.attempts"},
		{"      per_week: 0.5  # host events per instance per week", "      per_week: -1", "gcp.audit_streams.system_event"},
	} {
		_, err := Parse("t.yaml", []byte(edit(t, tc.old, tc.new)), Options{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.new, err)
		}
	}
}
