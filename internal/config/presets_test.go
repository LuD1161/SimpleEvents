package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The preset parses and validates, carries the bulk keys, and the copy in docs/examples is the generated one.
func TestLargeCompanyPreset(t *testing.T) {
	t.Parallel()
	b, err := LargeCompanyYAML()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse("large-company.yaml", b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AWS.GenerateResources) == 0 || c.AWS.WorkloadRoles == 0 || c.AWS.ResourceSkew == 0 {
		t.Errorf("the preset should turn on generate_resources, workload_roles and resource_skew: %+v", c.AWS)
	}
	if c.AWS.Baseline.EKS == nil || c.AWS.Events.MachineNoise == nil || len(c.AWS.Baseline.Captured) == 0 {
		t.Error("the preset should turn on EKS pods, machine noise and captured reads")
	}
	onDisk, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "large-company.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("It is what loads when you pass no --config")) || bytes.Contains(b, []byte("print this file, byte for byte")) || bytes.Contains(b, []byte("nothing from this default")) {
		t.Error("the preset keeps the default's claims about being the built-in configuration")
	}
	if !bytes.Equal(onDisk, b) {
		t.Error("docs/examples/large-company.yaml is stale: run go generate ./...")
	}
	if Default().AWS.GenerateResources != nil || Default().AWS.WorkloadRoles != 0 || Default().AWS.ResourceSkew != 0 {
		t.Error("the default must leave the bulk keys off")
	}
}

// The posture-noise preset parses and validates, carries the posture writes and nothing else of the large company,
// and the copy in docs/examples is the generated one.
func TestPostureNoisePreset(t *testing.T) {
	t.Parallel()
	b, err := PostureNoiseYAML()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse("posture-noise.yaml", b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	pw := c.AWS.Events.PostureWrites
	if pw == nil || len(pw.Calls) == 0 {
		t.Fatal("the preset should turn on aws.events.posture_writes")
	}
	if c.AWS.GenerateResources != nil || c.AWS.Events.MachineNoise != nil || Default().AWS.Events.PostureWrites != nil {
		t.Error("the preset should change only the posture writes, and the default leave them off")
	}
	onDisk, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "posture-noise.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, b) {
		t.Error("docs/examples/posture-noise.yaml is stale: run go generate ./...")
	}
}

// Validation of aws.events.posture_writes against registered catalogs: an unknown call, a malformed or unmet
// where, a negative weight, a duplicate, and no weight above 0 are errors.
func TestValidatePostureWrites(t *testing.T) {
	RegisterCatalog("aws.events.posture_writes", []string{"kms:EnableKeyRotation", "s3:PutBucketVersioning"})
	RegisterCatalog(PostureStepsCatalog, []string{"kms:EnableKeyRotation\x00rotationPeriodInDays=90", "s3:PutBucketVersioning\x00VersioningConfiguration.Status=Enabled"})
	defer func() {
		RegisterCatalog("aws.events.posture_writes", nil)
		RegisterCatalog(PostureStepsCatalog, nil)
	}()
	perDay := 4.0
	for _, tc := range []struct {
		name  string
		calls []AWSPostureWrite
		want  []string
	}{
		{"valid", []AWSPostureWrite{{Call: "kms:EnableKeyRotation", Weight: 1, Where: []string{"rotationPeriodInDays=90"}}, {Call: "s3:PutBucketVersioning", Weight: 0}}, nil},
		{"none", nil, []string{"aws.events.posture_writes.calls: needs at least one call"}},
		{"unknown", []AWSPostureWrite{{Call: "kms:EnableKeyRotatio", Weight: 1}}, []string{`"kms:EnableKeyRotatio" is not a captured successful write of a CI caller (did you mean "kms:EnableKeyRotation"?)`}},
		{"unmet", []AWSPostureWrite{{Call: "s3:PutBucketVersioning", Weight: 1, Where: []string{"VersioningConfiguration.Status=Suspended"}}}, []string{"calls[0].where: no captured s3:PutBucketVersioning meets VersioningConfiguration.Status=Suspended"}},
		{"malformed", []AWSPostureWrite{{Call: "s3:PutBucketVersioning", Weight: 1, Where: []string{"Status"}}}, []string{`calls[0].where[0]: must be path=value, got "Status"`}},
		{"weights", []AWSPostureWrite{{Call: "s3:PutBucketVersioning", Weight: -1}, {Call: "s3:PutBucketVersioning", Weight: -1}}, []string{"calls[0].weight: must be a number >= 0, got -1", `calls[1]: duplicate "s3:PutBucketVersioning" with the same where`, "aws.events.posture_writes.calls: needs at least one weight above 0"}},
	} {
		c := Default()
		c.AWS.Events.PostureWrites = &AWSPostureWrites{Rate: Rate{PerDay: &perDay}, Calls: tc.calls}
		msg := validateStruct(c, Options{})
		if tc.want == nil && msg != "" {
			t.Errorf("%s: want valid, got:\n%s", tc.name, msg)
		}
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
}

func TestLargeCompanyNeedsAnchor(t *testing.T) {
	saved := defaultYAML
	defer func() { defaultYAML = saved }()
	defaultYAML = []byte("# header\n#   - Unknown keys are errors.\nversion: 1\n")
	if _, err := LargeCompanyYAML(); err == nil || !strings.Contains(err.Error(), "0 times") {
		t.Errorf("want a missing-anchor error, got %v", err)
	}
	defaultYAML = []byte("version: 1\n")
	if _, err := LargeCompanyYAML(); err == nil || !strings.Contains(err.Error(), "Unknown keys are errors") {
		t.Errorf("want a missing-header error, got %v", err)
	}
}

func TestValidateGeneratedKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(c *Config)
		want []string
	}{
		{"same type in two accounts is fine", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "prod", Type: "instance", Count: 2}, {Account: "staging", Type: "instance", Count: 2}}
		}, nil},
		{"account", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "dev", Type: "iam_role", Count: 1}}
		}, []string{`aws.generate_resources[0].account: "dev" is not an env in aws.accounts`}},
		{"type", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "prod", Type: "bucket", Count: 1}}
		}, []string{`aws.generate_resources[0].type: "bucket" is not one of iam_role, instance, security_group`}},
		{"count", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "prod", Type: "instance", Count: 0}}
		}, []string{"aws.generate_resources[0].count: must be within [1, 10000], got 0"}},
		{"share", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "prod", Type: "instance", Count: 3, ManagedShare: 1.5}}
		}, []string{"aws.generate_resources[0].managed_share: must be within [0, 1], got 1.5"}},
		{"repeated pair", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "prod", Type: "instance", Count: 2}, {Account: "prod", Type: "instance", Count: 3}}
		}, []string{`aws.generate_resources[1]: repeats account "prod" and type "instance" of aws.generate_resources[0]`}},
		{"role name clash", func(c *Config) {
			c.AWS.GenerateResources = []AWSGenerated{{Account: "prod", Type: "iam_role", Count: 2}}
			c.AWS.Resources[0].IAMRoles = append(c.AWS.Resources[0].IAMRoles, AWSResource{Name: "billing-api-role"})
		}, []string{`aws.resources[0].iam_roles[3].name: "billing-api-role" is also a name aws.generate_resources gives a generated role in prod`}},
		{"workload roles", func(c *Config) { c.AWS.WorkloadRoles = 1001 }, []string{"aws.workload_roles: must be within [0, 1000], got 1001"}},
		{"skew", func(c *Config) { c.AWS.ResourceSkew = -1 }, []string{"aws.resource_skew: must be within [0, 4], got -1"}},
	} {
		c := Default()
		tc.edit(c)
		msg := validateStruct(c, Options{})
		if tc.want == nil && msg != "" {
			t.Errorf("%s: want valid, got:\n%s", tc.name, msg)
		}
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
}

// aws.baseline.eks.hour_multipliers is off unless given, and a file that gives it loads it as written.
func TestEKSHourMultipliersKey(t *testing.T) {
	t.Parallel()
	b, err := LargeCompanyYAML()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse("large-company.yaml", b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.AWS.Baseline.EKS.HourMultipliers != nil {
		t.Fatalf("hour_multipliers should be off by default, got %+v", c.AWS.Baseline.EKS.HourMultipliers)
	}
	const anchor = "      run_share: 0.05"
	if strings.Count(string(b), anchor) != 1 {
		t.Fatalf("the preset should set run_share once with %q", anchor)
	}
	edited := strings.Replace(string(b), anchor, "      hour_multipliers: [{hour: 0, multiplier: 8}, {hour: 13, multiplier: 0.5}]\n"+anchor, 1)
	c, err = Parse("peak.yaml", []byte(edited), Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []HourMultiplier{{Hour: 0, Multiplier: 8}, {Hour: 13, Multiplier: 0.5}}
	if got := c.AWS.Baseline.EKS.HourMultipliers; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("hour_multipliers %+v, want %+v", got, want)
	}
}
