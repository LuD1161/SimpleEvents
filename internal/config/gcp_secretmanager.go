package config

import (
	"fmt"
	"regexp"
	"slices"
)

// GCPSecretManager shapes Secret Manager traffic in the gcp source: which secrets exist, who reads them, the
// planned writes and the benign burst that resembles the planted gcp_secrets_bulk_access. Left out, the gcp
// source emits no Secret Manager entries (and gcp.baseline.reads may not name AccessSecretVersion).
type GCPSecretManager struct {
	Secrets      []GCPSecret         `yaml:"secrets" req:"1" doc:"The Secret Manager secrets. Each project in gcp.projects needs at least one."`
	Readers      GCPSecretReaders    `yaml:"readers" req:"1" doc:"Who makes a routine AccessSecretVersion read (its share of reads is the AccessSecretVersion weight in gcp.baseline.reads). Shares that must sum to 1."`
	Accessors    []string            `yaml:"accessors" req:"1" doc:"Service accounts workloads read secrets as: service_accounts entries (the part before @<project>.iam.gserviceaccount.com) of every project that has secrets."`
	Rotation     GCPSecretRotation   `yaml:"rotation" req:"1" doc:"A scheduled job, as its own service account, adds a new version to a secret (AddSecretVersion), then destroys the version before it (DestroySecretVersion)."`
	AccessGrant  Planned             `yaml:"access_grant" req:"1" doc:"Terraform in CI grants a workload's service account roles/secretmanager.secretAccessor on a managed secret (SetIamPolicy)."`
	TempSecret   GCPTempSecret       `yaml:"temp_secret" req:"1" doc:"An engineer creates a temporary secret tmp-<hex> with gcloud (CreateSecret, then AddSecretVersion) and deletes it again (DeleteSecret)."`
	StartupReads GCPSecretStartup    `yaml:"startup_reads" req:"1" doc:"Benign lookalike of gcp_secrets_bulk_access: a workload's service account reads several secrets within a second or two as it starts. The planted attack is a person reading from a network in networks.unfamiliar."`
	BulkAccess   GCPSecretBulkAccess `yaml:"bulk_access" req:"1" doc:"The script of the planted gcp_secrets_bulk_access scenario: one ListSecrets, then this many AccessSecretVersion reads of distinct prod secrets."`
}

// GCPSecret is one Secret Manager secret.
type GCPSecret struct {
	Project   string `yaml:"project" req:"1" doc:"Env of the project the secret lives in."`
	Name      string `yaml:"name" req:"1" doc:"Secret id: 1 to 255 letters, digits, dashes and underscores."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the secret is not managed in Terraform."`
}

// GCPSecretReaders are the shares of each kind of caller of a routine secret read.
type GCPSecretReaders struct {
	Workloads float64 `yaml:"workloads" req:"1" doc:"Workloads, as one of the accessors service accounts."`
	People    float64 `yaml:"people" req:"1" doc:"People with gcloud (gcloud secrets versions access), from their usual address."`
}

// GCPSecretRotation shapes the scheduled secret rotation.
type GCPSecretRotation struct {
	Rate       `yaml:",inline"`
	Rotator    string `yaml:"rotator" req:"1" doc:"Name of the service account the rotation job runs as (the part before @<project>.iam.gserviceaccount.com)."`
	GapSeconds Range  `yaml:"gap_seconds" req:"1" doc:"Seconds from adding the new version to destroying the version before it."`
}

// GCPTempSecret shapes the temporary secret an engineer creates and deletes.
type GCPTempSecret struct {
	Rate            `yaml:",inline"`
	AddAfterSeconds Range `yaml:"add_after_seconds" req:"1" doc:"Seconds from CreateSecret to the AddSecretVersion that stores its first value."`
	KeepSeconds     Range `yaml:"keep_seconds" req:"1" doc:"Seconds from storing the value to deleting the secret."`
}

// GCPSecretStartup shapes the startup read burst lookalike.
type GCPSecretStartup struct {
	Rate       `yaml:",inline"`
	Secrets    IntRange `yaml:"secrets" req:"1" doc:"Secrets one start reads, 1 to 100; capped by the secrets of the project."`
	GapSeconds Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two reads of one start."`
}

// GCPSecretBulkAccess is the script of the planted bulk secret read.
type GCPSecretBulkAccess struct {
	Secrets    IntRange `yaml:"secrets" req:"1" doc:"Distinct prod secrets the attacker reads, 1 to 100; at most the prod project's secrets."`
	GapSeconds Range    `yaml:"gap_seconds" req:"1" doc:"Seconds from ListSecrets to the first read, and between two reads."`
}

// secretIDRe is a Secret Manager secret id (Secret.name's last segment; CreateSecretRequest.secret_id): "up to 255
// characters", letters, numerals, hyphens and underscores.
// https://cloud.google.com/secret-manager/docs/reference/rpc/google.cloud.secretmanager.v1#createsecretrequest
var secretIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// gcpSecretManager validates gcp.secret_manager, and that gcp.baseline.reads names AccessSecretVersion only with it.
func (v *validator) gcpSecretManager(g *GCP) {
	const access = "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"
	s := g.SecretManager
	if s == nil {
		for _, r := range g.Baseline.Reads {
			if r.Call == access && r.Weight > 0 {
				v.addf("gcp.baseline.reads", "%s needs a gcp.secret_manager section", access)
			}
		}
		return
	}
	p := "gcp.secret_manager"
	projEnvs := map[string]bool{}
	for _, x := range g.Projects {
		projEnvs[x.Env] = true
	}
	perEnv := map[string]int{}
	seen := map[string]bool{}
	for i, x := range s.Secrets {
		path := fmt.Sprintf("%s.secrets[%d]", p, i)
		if !projEnvs[x.Project] {
			v.addf(path+".project", "%q is not an env in gcp.projects", x.Project)
		}
		if !secretIDRe.MatchString(x.Name) {
			v.addf(path+".name", "%q is not a secret id (1 to 255 letters, digits, dashes and underscores)", x.Name)
		}
		if seen[x.Project+"/"+x.Name] {
			v.addf(path+".name", "duplicate secret %q in project %s", x.Name, x.Project)
		}
		seen[x.Project+"/"+x.Name] = true
		perEnv[x.Project]++
	}
	for _, x := range g.Projects {
		if perEnv[x.Env] == 0 {
			v.addf(p+".secrets", "needs a secret in project %s", x.Env)
		}
	}
	v.shares(p+".readers", true, share{"workloads", s.Readers.Workloads}, share{"people", s.Readers.People})
	if len(s.Accessors) == 0 {
		v.addf(p+".accessors", "needs at least one service account")
	}
	for i, a := range s.Accessors {
		if !saNameRe.MatchString(a) {
			v.addf(fmt.Sprintf("%s.accessors[%d]", p, i), "%q is not a service account name (6 to 30 lowercase letters, digits and dashes)", a)
		}
		for _, r := range g.Resources {
			if perEnv[r.Project] > 0 && !slices.ContainsFunc(r.ServiceAccounts, func(sa GCPResource) bool { return sa.Name == a }) {
				v.addf(fmt.Sprintf("%s.accessors[%d]", p, i), "%q is not a service_accounts entry of project %s", a, r.Project)
			}
		}
	}
	v.rate(p+".rotation", s.Rotation.Rate)
	v.rng(p+".rotation.gap_seconds", s.Rotation.GapSeconds, 0)
	if !saNameRe.MatchString(s.Rotation.Rotator) {
		v.addf(p+".rotation.rotator", "%q is not a service account name (6 to 30 lowercase letters, digits and dashes)", s.Rotation.Rotator)
	}
	v.rate(p+".access_grant", s.AccessGrant.Rate)
	v.rate(p+".temp_secret", s.TempSecret.Rate)
	v.rng(p+".temp_secret.add_after_seconds", s.TempSecret.AddAfterSeconds, 0)
	v.rng(p+".temp_secret.keep_seconds", s.TempSecret.KeepSeconds, 0)
	v.rate(p+".startup_reads", s.StartupReads.Rate)
	v.irng(p+".startup_reads.secrets", s.StartupReads.Secrets, 100)
	v.rng(p+".startup_reads.gap_seconds", s.StartupReads.GapSeconds, 0)
	v.irng(p+".bulk_access.secrets", s.BulkAccess.Secrets, 100)
	v.rng(p+".bulk_access.gap_seconds", s.BulkAccess.GapSeconds, 0)
	if n := perEnv["prod"]; s.BulkAccess.Secrets.Max > n {
		v.addf(p+".bulk_access.secrets.max", "must be at most the prod project's %d secrets, got %d", n, s.BulkAccess.Secrets.Max)
	}
}
