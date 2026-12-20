package config

import (
	"fmt"
	"regexp"
	"slices"
)

// GCPKMS shapes Cloud KMS traffic in the gcp source: which key rings and keys exist, who encrypts and decrypts with
// them, the planned key writes and the benign version retirement that resembles the planted
// gcp_kms_key_destruction_scheduled. Left out, the gcp source emits no Cloud KMS entries (and gcp.baseline.reads may
// not name Encrypt or Decrypt).
type GCPKMS struct {
	KeyRings             []GCPKeyRing     `yaml:"key_rings" req:"1" doc:"The Cloud KMS key rings."`
	Keys                 []GCPCryptoKey   `yaml:"keys" req:"1" doc:"The symmetric encryption keys (purpose ENCRYPT_DECRYPT). Each project in gcp.projects needs at least one."`
	Users                []string         `yaml:"users" req:"1" doc:"Service accounts workloads encrypt and decrypt as: service_accounts entries (the part before @<project>.iam.gserviceaccount.com) of every project that has keys."`
	DestroyScheduledDays float64          `yaml:"destroy_scheduled_days" req:"1" doc:"How long a version stays scheduled for destruction (CryptoKey.destroy_scheduled_duration), in days: 1 to 120. The API's default is 30."`
	Versions             IntRange         `yaml:"versions" req:"1" doc:"Versions a configured key already has when the window opens (the newest is primary, the rest enabled), 2 to 100."`
	Rotation             GCPKMSRotation   `yaml:"rotation" req:"1" doc:"Terraform in CI rotates a managed key: CreateCryptoKeyVersion, then UpdateCryptoKeyPrimaryVersion to the new version."`
	Retire               GCPKMSRetire     `yaml:"retire" req:"1" doc:"Benign lookalike of gcp_kms_key_destruction_scheduled: Terraform in CI schedules the destruction of an old version that is no longer primary (DestroyCryptoKeyVersion). Now and then a person restores it with gcloud."`
	KeyGrant             Planned          `yaml:"key_grant" req:"1" doc:"Terraform in CI grants a workload's service account roles/cloudkms.cryptoKeyEncrypterDecrypter on a managed key (SetIamPolicy)."`
	NewKey               GCPKMSNewKey     `yaml:"new_key" req:"1" doc:"Terraform in CI creates a key (CreateCryptoKey), now and then in a new key ring it creates first (CreateKeyRing)."`
	Destruction          GCPKMSScenarioOp `yaml:"destruction" req:"1" doc:"The planted gcp_kms_key_destruction_scheduled: a person, from the console, schedules the destruction of a prod key's primary version."`
}

// GCPKeyRing is one key ring.
type GCPKeyRing struct {
	Project   string `yaml:"project" req:"1" doc:"Env of the project the key ring lives in."`
	Location  string `yaml:"location" req:"1" doc:"global, or one of gcp.regions."`
	Name      string `yaml:"name" req:"1" doc:"Key ring id: 1 to 63 letters, digits, dashes and underscores."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the key ring is not managed in Terraform."`
}

// GCPCryptoKey is one crypto key.
type GCPCryptoKey struct {
	Project   string `yaml:"project" req:"1" doc:"Env of the project the key lives in."`
	KeyRing   string `yaml:"key_ring" req:"1" doc:"The key_rings entry of the same project the key belongs to."`
	Name      string `yaml:"name" req:"1" doc:"Crypto key id: 1 to 63 letters, digits, dashes and underscores."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the key is not managed in Terraform."`
}

// GCPKMSRotation shapes the key rotation by Terraform in CI.
type GCPKMSRotation struct {
	Rate       `yaml:",inline"`
	GapSeconds Range `yaml:"gap_seconds" req:"1" doc:"Seconds from creating the new version to making it primary."`
}

// GCPKMSRetire shapes the planned destruction of an old version, and the occasional restore.
type GCPKMSRetire struct {
	Rate              `yaml:",inline"`
	RestoreShare      float64 `yaml:"restore_share" req:"1" doc:"Share of retirements a person later undoes with gcloud (RestoreCryptoKeyVersion), within [0, 1]."`
	RestoreAfterHours Range   `yaml:"restore_after_hours" req:"1" doc:"Hours from scheduling the destruction to restoring the version; at most destroy_scheduled_days."`
}

// GCPKMSNewKey shapes the creation of a new key.
type GCPKMSNewKey struct {
	Rate         `yaml:",inline"`
	NewRingShare float64 `yaml:"new_ring_share" req:"1" doc:"Share of new keys that go into a new key ring, created first; the rest go into a configured key ring of the project. Within [0, 1]."`
	GapSeconds   Range   `yaml:"gap_seconds" req:"1" doc:"Seconds from creating the key ring to creating the key."`
}

// GCPKMSScenarioOp is the planted destruction.
type GCPKMSScenarioOp struct {
	ManagedShare float64 `yaml:"managed_share" req:"1" doc:"Share of planted destructions on a Terraform-managed key (then also unplanned_change_managed_resource), within [0, 1]; the rest hit a key outside Terraform when the prod project has one."`
}

// kmsIDRe is a key ring or crypto key id: CreateKeyRingRequest.key_ring_id and CreateCryptoKeyRequest.crypto_key_id
// "must ... match the regular expression [a-zA-Z0-9_-]{1,63}".
// https://cloud.google.com/kms/docs/reference/rpc/google.cloud.kms.v1#createkeyringrequest
var kmsIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)

// kmsDestroyDays is the documented range of a key's scheduled-for-destruction duration: "The minimum duration is 24
// hours for all keys, except for import-only keys ... The maximum duration is 120 days."
// https://cloud.google.com/kms/docs/create-key
var kmsDestroyDays = [2]float64{1, 120}

// gcpKMS validates gcp.kms, and that gcp.baseline.reads names Encrypt or Decrypt only with it.
func (v *validator) gcpKMS(g *GCP) {
	s := g.KMS
	if s == nil {
		for _, r := range g.Baseline.Reads {
			if (r.Call == "Encrypt" || r.Call == "Decrypt") && r.Weight > 0 {
				v.addf("gcp.baseline.reads", "%s needs a gcp.kms section", r.Call)
			}
		}
		return
	}
	p := "gcp.kms"
	projEnvs := map[string]bool{}
	for _, x := range g.Projects {
		projEnvs[x.Env] = true
	}
	rings := map[string]bool{}
	for i, x := range s.KeyRings {
		path := fmt.Sprintf("%s.key_rings[%d]", p, i)
		if !projEnvs[x.Project] {
			v.addf(path+".project", "%q is not an env in gcp.projects", x.Project)
		}
		if x.Location != "global" && !slices.Contains(g.Regions, x.Location) {
			v.addf(path+".location", "%q is neither global nor one of gcp.regions", x.Location)
		}
		if !kmsIDRe.MatchString(x.Name) {
			v.addf(path+".name", "%q is not a key ring id (1 to 63 letters, digits, dashes and underscores)", x.Name)
		}
		if rings[x.Project+"/"+x.Name] {
			v.addf(path+".name", "duplicate key ring %q in project %s", x.Name, x.Project)
		}
		rings[x.Project+"/"+x.Name] = true
	}
	perEnv := map[string]int{}
	keys := map[string]bool{}
	for i, x := range s.Keys {
		path := fmt.Sprintf("%s.keys[%d]", p, i)
		if !rings[x.Project+"/"+x.KeyRing] {
			v.addf(path+".key_ring", "%q is not a key_rings entry of project %s", x.KeyRing, x.Project)
		}
		if !kmsIDRe.MatchString(x.Name) {
			v.addf(path+".name", "%q is not a crypto key id (1 to 63 letters, digits, dashes and underscores)", x.Name)
		}
		k := x.Project + "/" + x.KeyRing + "/" + x.Name
		if keys[k] {
			v.addf(path+".name", "duplicate key %q in key ring %s of project %s", x.Name, x.KeyRing, x.Project)
		}
		keys[k] = true
		perEnv[x.Project]++
	}
	for _, x := range g.Projects {
		if perEnv[x.Env] == 0 {
			v.addf(p+".keys", "needs a key in project %s", x.Env)
		}
	}
	if len(s.Users) == 0 {
		v.addf(p+".users", "needs at least one service account")
	}
	for i, a := range s.Users {
		if !saNameRe.MatchString(a) {
			v.addf(fmt.Sprintf("%s.users[%d]", p, i), "%q is not a service account name (6 to 30 lowercase letters, digits and dashes)", a)
		}
		for _, r := range g.Resources {
			if perEnv[r.Project] > 0 && !slices.ContainsFunc(r.ServiceAccounts, func(sa GCPResource) bool { return sa.Name == a }) {
				v.addf(fmt.Sprintf("%s.users[%d]", p, i), "%q is not a service_accounts entry of project %s", a, r.Project)
			}
		}
	}
	if d := s.DestroyScheduledDays; bad(d) || d < kmsDestroyDays[0] || d > kmsDestroyDays[1] {
		v.addf(p+".destroy_scheduled_days", "must be within [%v, %v] days, got %v", kmsDestroyDays[0], kmsDestroyDays[1], d)
	}
	v.irng(p+".versions", s.Versions, 100)
	if s.Versions.Min < 2 {
		v.addf(p+".versions.min", "must be >= 2 (a primary and an older version), got %d", s.Versions.Min)
	}
	v.rate(p+".rotation", s.Rotation.Rate)
	v.rng(p+".rotation.gap_seconds", s.Rotation.GapSeconds, 0)
	v.rate(p+".retire", s.Retire.Rate)
	v.shares(p+".retire", false, share{"restore_share", s.Retire.RestoreShare})
	v.rng(p+".retire.restore_after_hours", s.Retire.RestoreAfterHours, 0)
	if h := s.Retire.RestoreAfterHours.Max; h > s.DestroyScheduledDays*24 {
		v.addf(p+".retire.restore_after_hours.max", "must be within destroy_scheduled_days (%v hours), got %v", s.DestroyScheduledDays*24, h)
	}
	v.rate(p+".key_grant", s.KeyGrant.Rate)
	v.rate(p+".new_key", s.NewKey.Rate)
	v.shares(p+".new_key", false, share{"new_ring_share", s.NewKey.NewRingShare})
	v.rng(p+".new_key.gap_seconds", s.NewKey.GapSeconds, 0)
	v.shares(p+".destruction", false, share{"managed_share", s.Destruction.ManagedShare})
}
