package config

import (
	"strings"
	"testing"
)

// Each edit of gcp.kms breaks one rule; the error names the key path and the problem.
func TestGCPKMSValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(k *GCPKMS, c *Config)
		want []string
	}{
		{"key ring", func(k *GCPKMS, _ *Config) {
			k.KeyRings[0].Project, k.KeyRings[0].Location, k.KeyRings[1].Name = "qa", "mars-1", "bad ring!"
		}, []string{`gcp.kms.key_rings[0].project: "qa" is not an env`, `gcp.kms.key_rings[0].location: "mars-1" is neither global`,
			`gcp.kms.key_rings[1].name: "bad ring!" is not a key ring id`}},
		{"duplicate ring", func(k *GCPKMS, _ *Config) { k.KeyRings = append(k.KeyRings, k.KeyRings[0]) },
			[]string{"duplicate key ring"}},
		{"keys", func(k *GCPKMS, _ *Config) {
			k.Keys[0].KeyRing, k.Keys[1].Name, k.Keys[3] = "nope", "bad key!", k.Keys[2]
		}, []string{`gcp.kms.keys[0].key_ring: "nope" is not a key_rings entry`, `gcp.kms.keys[1].name: "bad key!" is not a crypto key id`,
			"gcp.kms.keys[3].name: duplicate key"}},
		{"a project without keys", func(k *GCPKMS, _ *Config) { k.Keys = k.Keys[:4] }, []string{"gcp.kms.keys: needs a key in project staging"}},
		{"users", func(k *GCPKMS, _ *Config) { k.Users = []string{"etl", "nobody-here"} },
			[]string{`gcp.kms.users[0]: "etl" is not a service account name`, `gcp.kms.users[1]: "nobody-here" is not a service_accounts entry`}},
		{"no users", func(k *GCPKMS, _ *Config) { k.Users = nil }, []string{"gcp.kms.users: needs at least one"}},
		{"durations and sizes", func(k *GCPKMS, _ *Config) {
			k.DestroyScheduledDays, k.Versions = 0.5, IntRange{Min: 1, Max: 3}
		}, []string{"gcp.kms.destroy_scheduled_days: must be within [1, 120]", "gcp.kms.versions.min: must be >= 2",
			"gcp.kms.retire.restore_after_hours.max: must be within destroy_scheduled_days"}},
		{"rates and shares", func(k *GCPKMS, _ *Config) {
			k.Rotation.Rate, k.Retire.RestoreShare, k.NewKey.NewRingShare, k.Destruction.ManagedShare = Rate{}, 2, -1, 3
			k.KeyGrant.Rate, k.Retire.Rate, k.NewKey.Rate = Rate{}, Rate{}, Rate{}
		}, []string{"gcp.kms.rotation: needs exactly one of", "gcp.kms.retire.restore_share", "gcp.kms.new_key.new_ring_share",
			"gcp.kms.destruction.managed_share", "gcp.kms.key_grant: needs", "gcp.kms.retire: needs", "gcp.kms.new_key: needs"}},
		{"reads without the section", func(_ *GCPKMS, c *Config) { c.GCP.KMS = nil },
			[]string{"gcp.baseline.reads: Encrypt needs a gcp.kms section", "gcp.baseline.reads: Decrypt needs a gcp.kms section"}},
	} {
		c := Default()
		tc.edit(c.GCP.KMS, c)
		msg := validateStruct(c, Options{})
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
}

// Without the section and the Encrypt and Decrypt weights, the configuration is valid: Cloud KMS is optional.
func TestGCPKMSOptional(t *testing.T) {
	t.Parallel()
	c := Default()
	c.GCP.KMS = nil
	var reads []Weighted
	for _, r := range c.GCP.Baseline.Reads {
		if r.Call != "Encrypt" && r.Call != "Decrypt" {
			reads = append(reads, r)
		}
	}
	c.GCP.Baseline.Reads = reads
	if msg := validateStruct(c, Options{}); msg != "" {
		t.Fatalf("a configuration without gcp.kms should validate: %s", msg)
	}
}
