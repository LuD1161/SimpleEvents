package config

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// aws.scenarios.posture_drift: the built-in values load, list every change once and pass; a configuration without
// the block falls back to them; and each rule rejects a broken value with its key path.
func TestPostureDriftConfig(t *testing.T) {
	t.Parallel()
	def := Default()
	p := def.AWS.PostureDriftSettings()
	if !slices.Equal(p.Changes, PostureDriftChanges) {
		t.Fatalf("built-in changes %v, want every change in order", p.Changes)
	}
	if msg := validateStruct(def, Options{}); strings.Contains(msg, "posture_drift") {
		t.Fatalf("built-in settings rejected:\n%s", msg)
	}
	older := Default()
	older.AWS.Scenarios.PostureDrift = nil
	if got := older.AWS.PostureDriftSettings(); got.NamePrefix != p.NamePrefix || len(got.Changes) != len(p.Changes) {
		t.Fatalf("a configuration without the block gives %+v", got)
	}
	if got := (AWS{}).PostureDriftSettings(); got.HostCIDR != p.HostCIDR {
		t.Fatalf("a configuration without aws.scenarios gives %+v", got)
	}

	const path = "aws.scenarios.posture_drift"
	cases := []struct {
		name string
		edit func(*PostureDrift)
		want string
	}{
		{"no changes", func(b *PostureDrift) { b.Changes = nil }, path + ".changes: needs at least one change"},
		{"unknown change", func(b *PostureDrift) { b.Changes = []string{"s3_public"} }, `"s3_public" is not a posture_drift change`},
		{"twice", func(b *PostureDrift) { b.Changes = []string{"s3_acls_enabled", "s3_acls_enabled"} }, `"s3_acls_enabled" is listed twice`},
		{"gap", func(b *PostureDrift) { b.GapSeconds = Range{Min: 10, Max: 1} }, path + ".gap_seconds"},
		{"permission set", func(b *PostureDrift) { b.PermissionSet = "ReadOnlyAccess" }, path + ".permission_set: must be AdministratorAccess"},
		{"prefix", func(b *PostureDrift) { b.NamePrefix = "Drift_" }, path + ".name_prefix: must be 3 to 20"},
		{"host not a cidr", func(b *PostureDrift) { b.HostCIDR = "nope" }, path + `.host_cidr: "nope" is not a CIDR range`},
		{"host ipv6", func(b *PostureDrift) { b.HostCIDR = "2001:db8::1/128" }, "only IPv4 ranges"},
		{"host bits", func(b *PostureDrift) { b.WideCIDR = "198.51.100.7/24" }, "has host bits set"},
		{"host width", func(b *PostureDrift) { b.HostCIDR = "203.0.113.0/24" }, path + `.host_cidr: "203.0.113.0/24" must be a /32`},
		{"wide width", func(b *PostureDrift) { b.WideCIDR = "203.0.113.4/32" }, "must be a /1 to /24"},
		{"private", func(b *PostureDrift) { b.WideCIDR = "10.0.0.0/8" }, `"10.0.0.0/8" is not a public range`},
		{"real range", func(b *PostureDrift) { b.WideCIDR = "8.0.0.0/8" }, "outside the RFC 5737 documentation ranges"},
		{"account digits", func(b *PostureDrift) { b.ExternalAccount = "3333" }, `"3333" is not a 12-digit account id`},
		{"account real", func(b *PostureDrift) { b.ExternalAccount = "123412341234" }, "looks like a real account id"},
		{"account own", func(b *PostureDrift) { b.ExternalAccount = def.AWS.Accounts[0].ID }, "is one of aws.accounts"},
		{"https", func(b *PostureDrift) { b.HTTPEndpoint = "https://hooks.example.com/x" }, path + ".http_endpoint: must be an http:// URL"},
		{"real host", func(b *PostureDrift) { b.HTTPEndpoint = "http://hooks.acme.io/x" }, "is not under a reserved example domain"},
		{"runtime", func(b *PostureDrift) { b.DeprecatedRuntime = "Python 3.9" }, "is not a Lambda runtime identifier"},
		{"group", func(b *PostureDrift) { b.IAMGroup = "a/b" }, path + ".iam_group: must be an IAM name"},
		{"audit role", func(b *PostureDrift) { b.AuditRole = "" }, path + ".audit_role: must be an IAM name"},
		{"trail bucket", func(b *PostureDrift) { b.TrailBucket = "bad bucket" }, path + ".trail_bucket: must be a resource name"},
		{"egress public", func(b *PostureDrift) { b.EgressCIDR = "203.0.113.0/24" }, path + ".egress_cidr: must be a private IPv4 range"},
		{"egress port", func(b *PostureDrift) { b.EgressPort = 70000 }, path + ".egress_port: must be a port"},
		{"no features", func(b *PostureDrift) { b.GuardDutyFeaturesOff = []string{} }, path + ".guardduty_features_off: needs at least one feature"},
		{"feature", func(b *PostureDrift) { b.GuardDutyFeaturesOff = []string{"S3_LOGS"} }, `"S3_LOGS" is not a GuardDuty detector feature`},
		{"one alarm", func(b *PostureDrift) { b.Alarms = []string{"a"} }, path + ".alarms: a composite alarm combines at least two alarms"},
		{"alarm name", func(b *PostureDrift) { b.Alarms = []string{"a", "b c"} }, `"b c" is not a resource name`},
		{"instances", func(b *PostureDrift) { b.RetiredInstances = []string{"db", "db"} }, path + ".retired_instances: must name two different"},
		{"days", func(b *PostureDrift) { b.WeakNoncurrentDays = 90 }, path + ".weak_noncurrent_days: must be fewer than noncurrent_days"},
		{"negative days", func(b *PostureDrift) { b.NoncurrentDays = -1 }, path + ".noncurrent_days: days must be at least 1"},
		// One of the pair left out takes the built-in value (noncurrent_days 90, weak_noncurrent_days 1), and the rule
		// compares the filled values.
		{"weak days, noncurrent left out", func(b *PostureDrift) { b.NoncurrentDays, b.WeakNoncurrentDays = 0, 90 },
			path + ".weak_noncurrent_days: must be fewer than noncurrent_days (90), got 90"},
		{"noncurrent days, weak left out", func(b *PostureDrift) { b.NoncurrentDays, b.WeakNoncurrentDays = 1, 0 },
			path + ".weak_noncurrent_days: must be fewer than noncurrent_days (1), got 1"},
	}
	for _, tc := range cases {
		c := Default()
		tc.edit(c.AWS.Scenarios.PostureDrift)
		if msg := validateStruct(c, Options{}); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: want %q in:\n%s", tc.name, tc.want, msg)
		}
	}
	// A block written before the added settings loads, and takes their built-in values.
	old := Default()
	o := old.AWS.Scenarios.PostureDrift
	o.TrailBucket, o.EgressCIDR, o.EgressPort, o.LaunchTemplate, o.ECSCluster, o.ECSService, o.ExternalBucket = "", "", 0, "", "", "", ""
	o.GuardDutyFeaturesOff, o.Alarms, o.RetiredInstances, o.NoncurrentDays, o.WeakNoncurrentDays = nil, nil, nil, 0, 0
	if msg := validateStruct(old, Options{}); strings.Contains(msg, "posture_drift") {
		t.Fatalf("a block without the added settings rejected:\n%s", msg)
	}
	if got := old.AWS.PostureDriftSettings(); !reflect.DeepEqual(got, p) {
		t.Fatalf("a block without the added settings gives\n%+v\nwant\n%+v", got, p)
	}
	// The validator fills from the built-in block it decodes itself; it must equal the one Default() loads.
	if got := defaultPostureDrift(); !reflect.DeepEqual(got, *def.AWS.Scenarios.PostureDrift) {
		t.Fatalf("defaultPostureDrift\n%+v\nwant the built-in block\n%+v", got, *def.AWS.Scenarios.PostureDrift)
	}
	// One of the pair set alone, in a real file: passes when the filled values keep the rule, fails when not.
	for _, tc := range []struct {
		name                  string
		noncurrent, weakLines string // the replacement line for each key, "" to leave the key out
		want                  string
	}{
		{"both left out", "", "", ""},
		{"noncurrent 30, weak left out", "      noncurrent_days: 30\n", "", ""},
		{"weak 7, noncurrent left out", "", "      weak_noncurrent_days: 7\n", ""},
		{"weak 90, noncurrent left out", "", "      weak_noncurrent_days: 90\n", "must be fewer than noncurrent_days (90), got 90"},
		{"noncurrent 1, weak left out", "      noncurrent_days: 1\n", "", "must be fewer than noncurrent_days (1), got 1"},
	} {
		src := postureKeyLine("noncurrent_days").ReplaceAllLiteralString(string(DefaultYAML()), tc.noncurrent)
		src = postureKeyLine("weak_noncurrent_days").ReplaceAllLiteralString(src, tc.weakLines)
		_, err := Parse("t.yaml", []byte(src), Options{})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: rejected: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: want %q, got %v", tc.name, tc.want, err)
		}
	}
	// --allow-real-values lifts the synthetic rules, not the shape rules.
	c := Default()
	b := c.AWS.Scenarios.PostureDrift
	b.WideCIDR, b.ExternalAccount, b.HTTPEndpoint = "8.0.0.0/8", "123412341234", "http://hooks.acme.io/x"
	if msg := validateStruct(c, Options{AllowReal: true}); strings.Contains(msg, "posture_drift") {
		t.Fatalf("real values rejected with --allow-real-values:\n%s", msg)
	}
}

// postureKeyLine matches the line of key in default.yaml's posture_drift block (six spaces in, with its comment).
func postureKeyLine(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^      ` + key + `: [^\n]*\n`)
}
