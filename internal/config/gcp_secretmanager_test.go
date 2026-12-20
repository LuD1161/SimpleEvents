package config

import (
	"strings"
	"testing"
)

// Each edit of gcp.secret_manager breaks one rule; the error names the key path and the problem.
func TestGCPSecretManagerValidation(t *testing.T) {
	t.Parallel()
	const access = "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
	for _, tc := range []struct {
		name string
		edit func(s *GCPSecretManager, c *Config)
		want []string
	}{
		{"secret project and name", func(s *GCPSecretManager, _ *Config) {
			s.Secrets[0].Project, s.Secrets[1].Name = "qa", "bad name!"
		}, []string{`gcp.secret_manager.secrets[0].project: "qa" is not an env in gcp.projects`,
			`gcp.secret_manager.secrets[1].name: "bad name!" is not a secret id`}},
		{"duplicate secret", func(s *GCPSecretManager, _ *Config) { s.Secrets[1].Name = s.Secrets[0].Name },
			[]string{`gcp.secret_manager.secrets[1].name: duplicate secret "db-password" in project prod`}},
		{"a project without secrets", func(s *GCPSecretManager, _ *Config) {
			var keep []GCPSecret
			for _, x := range s.Secrets {
				if x.Project == "prod" {
					keep = append(keep, x)
				}
			}
			s.Secrets = keep
		}, []string{"gcp.secret_manager.secrets: needs a secret in project staging"}},
		{"readers", func(s *GCPSecretManager, _ *Config) { s.Readers.People = 0.5 }, []string{"gcp.secret_manager.readers"}},
		{"no accessors", func(s *GCPSecretManager, _ *Config) { s.Accessors = nil },
			[]string{"gcp.secret_manager.accessors: needs at least one service account"}},
		{"unknown accessor", func(s *GCPSecretManager, _ *Config) { s.Accessors = []string{"nobody-here"} },
			[]string{`gcp.secret_manager.accessors[0]: "nobody-here" is not a service_accounts entry of project prod`}},
		{"short accessor", func(s *GCPSecretManager, _ *Config) { s.Accessors = []string{"etl"} },
			[]string{`gcp.secret_manager.accessors[0]: "etl" is not a service account name`}},
		{"rotation", func(s *GCPSecretManager, _ *Config) {
			s.Rotation.Rate, s.Rotation.Rotator, s.Rotation.GapSeconds = Rate{}, "X", Range{Min: 5, Max: 1}
		}, []string{"gcp.secret_manager.rotation: needs exactly one of", `gcp.secret_manager.rotation.rotator: "X" is not a service account name`,
			"gcp.secret_manager.rotation.gap_seconds.max: must be >= min"}},
		{"grant and temp secret", func(s *GCPSecretManager, _ *Config) {
			s.AccessGrant.Rate, s.TempSecret.KeepSeconds = Rate{}, Range{Min: -1, Max: 1}
		}, []string{"gcp.secret_manager.access_grant: needs exactly one of", "gcp.secret_manager.temp_secret.keep_seconds.min: must be >= 0"}},
		{"startup and bulk sizes", func(s *GCPSecretManager, _ *Config) {
			s.StartupReads.Secrets, s.BulkAccess.Secrets = IntRange{Min: 0, Max: 2}, IntRange{Min: 1, Max: 99}
		}, []string{"gcp.secret_manager.startup_reads.secrets.min: must be within [1, 100], got 0",
			"gcp.secret_manager.bulk_access.secrets.max: must be at most the prod project's"}},
		{"reads without the section", func(_ *GCPSecretManager, c *Config) { c.GCP.SecretManager = nil },
			[]string{"gcp.baseline.reads: " + access + " needs a gcp.secret_manager section"}},
	} {
		c := Default()
		tc.edit(c.GCP.SecretManager, c)
		msg := validateStruct(c, Options{})
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
}

// Without the section and without the read weight, the configuration is valid: Secret Manager is optional.
func TestGCPSecretManagerOptional(t *testing.T) {
	t.Parallel()
	c := Default()
	c.GCP.SecretManager = nil
	var reads []Weighted
	for _, r := range c.GCP.Baseline.Reads {
		if !strings.Contains(r.Call, "secretmanager") {
			reads = append(reads, r)
		}
	}
	c.GCP.Baseline.Reads = reads
	if msg := validateStruct(c, Options{}); msg != "" {
		t.Fatalf("a configuration without gcp.secret_manager should validate: %s", msg)
	}
}

// TestOldGCPConfigLoads: a custom configuration written before the gcp source knew Secret Manager (default.yaml of
// aed104f, edited) still loads. Its gcp.gcloud_commands gets the built-in entries of the methods it leaves out and
// keeps its own; it has no gcp.secret_manager section, so the source emits no Secret Manager entries.
func TestOldGCPConfigLoads(t *testing.T) {
	t.Parallel()
	c, _, err := Load("testdata/gcp-aed104f.yaml", Options{})
	if err != nil {
		t.Fatalf("an aed104f-era configuration must load: %v", err)
	}
	if c.GCP.SecretManager != nil || c.GCP.Baseline.ProdShare != 0.6 {
		t.Fatalf("secret_manager %v, prod_share %v", c.GCP.SecretManager, c.GCP.Baseline.ProdShare)
	}
	got := map[string]string{}
	for _, x := range c.GCP.GCloudCommands {
		if _, dup := got[x.Method]; dup {
			t.Fatalf("method %s twice", x.Method)
		}
		got[x.Method] = x.Command
	}
	if got["storage.objects.get"] != "gcloud.storage.objects.describe" {
		t.Errorf("the file's own entry must win: %q", got["storage.objects.get"])
	}
	for _, d := range builtinGCloudCommands() {
		if d.Method == "storage.objects.get" {
			continue
		}
		if got[d.Method] != d.Command {
			t.Errorf("%s: command %q, want the built-in %q", d.Method, got[d.Method], d.Command)
		}
	}
	if got["google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"] != "gcloud.secrets.versions.access" {
		t.Error("the Secret Manager methods must get their built-in commands")
	}
	fillGCloudCommands(&Config{}) // no gcp section: nothing to fill
}
