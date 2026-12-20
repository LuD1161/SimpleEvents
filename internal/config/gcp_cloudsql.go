package config

import (
	"fmt"
	"net/netip"
	"regexp"
)

// Cloud SQL: the instances each project holds (GCPProjectRes.SQLInstances) and how the gcp source changes them
// (GCP.CloudSQL). Kept in its own file so the other GCP sections stay as they are.

// GCPSQLInstance is a Cloud SQL instance (google_sql_database_instance).
type GCPSQLInstance struct {
	Name            string `yaml:"name" req:"1" doc:"Instance id: lowercase letters, digits and hyphens, starting with a letter."`
	Region          string `yaml:"region" req:"1" doc:"Region of the instance: one of gcp.regions."`
	DatabaseVersion string `yaml:"database_version" req:"1" doc:"DatabaseInstance.databaseVersion, for example POSTGRES_15 or MYSQL_8_0."`
	Terraform       string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the instance is not managed in Terraform."`
}

// GCPCloudSQL shapes how the gcp source changes Cloud SQL instances.
type GCPCloudSQL struct {
	Tiers            []string          `yaml:"tiers" req:"1" doc:"Machine tiers (settings.tier) a deploy or hand change moves an instance between. At least two when gcp.writes.repeat_identical is false."`
	BackupStartTimes []string          `yaml:"backup_start_times" req:"1" doc:"Daily backup windows (settings.backupConfiguration.startTime, HH:MM in UTC) a deploy or hand change moves an instance between. At least two when gcp.writes.repeat_identical is false."`
	OfficeNetworks   []GCPSQLNetwork   `yaml:"office_networks" req:"1" doc:"Office ranges the office_network lookalike adds to or removes from an instance's authorized networks: documentation (RFC 5737) prefixes, never 0.0.0.0/0."`
	OfficeNetwork    Planned           `yaml:"office_network" req:"1" doc:"Benign lookalike of gcp_cloudsql_open_to_world: Terraform in CI adds an office range to a managed instance's authorized networks (cloudsql.instances.update), or removes it again."`
	Backups          Planned           `yaml:"backups" req:"1" doc:"A person takes an on-demand backup of an instance with gcloud (cloudsql.backupRuns.create)."`
	TempUser         GCPSQLTempUser    `yaml:"temp_user" req:"1" doc:"An engineer creates a temporary database user with gcloud (cloudsql.users.create) and deletes it again (cloudsql.users.delete)."`
	Ephemeral        GCPSQLEphemeral   `yaml:"ephemeral" req:"1" doc:"Terraform in CI creates a short-lived preview instance with an application user, and destroys both again."`
	OpenToWorld      GCPSQLOpenToWorld `yaml:"open_to_world" req:"1" doc:"The script of the planted gcp_cloudsql_open_to_world scenario."`
}

// GCPSQLNetwork is one authorized network (AclEntry) of an instance.
type GCPSQLNetwork struct {
	Name string `yaml:"name" req:"1" doc:"AclEntry.name, a label for the entry."`
	CIDR string `yaml:"cidr" req:"1" doc:"AclEntry.value, a documentation (RFC 5737) prefix."`
}

// GCPSQLTempUser shapes the temporary database user an engineer creates and deletes.
type GCPSQLTempUser struct {
	Rate        `yaml:",inline"`
	KeepSeconds Range `yaml:"keep_seconds" req:"1" doc:"Seconds from creating the user to deleting it."`
}

// GCPSQLEphemeral shapes the preview instance CI creates and destroys.
type GCPSQLEphemeral struct {
	Rate            `yaml:",inline"`
	KeepHours       Range  `yaml:"keep_hours" req:"1" doc:"Hours from creating the instance to destroying it."`
	GapSeconds      Range  `yaml:"gap_seconds" req:"1" doc:"Seconds between two writes of one apply or destroy (instance, then user; then user, then instance)."`
	DatabaseVersion string `yaml:"database_version" req:"1" doc:"databaseVersion of the preview instance."`
	User            string `yaml:"user" req:"1" doc:"Name of the application user Terraform creates on it (google_sql_user)."`
}

// GCPSQLOpenToWorld is the script of the planted scenario.
type GCPSQLOpenToWorld struct {
	Console float64 `yaml:"console" req:"1" doc:"Share of incidents made from the Cloud Console; the rest use gcloud sql instances patch."`
}

var (
	// sqlInstanceRe is a Cloud SQL instance id: "lowercase letters, numbers, and hyphens; start with a letter",
	// at most 98 characters with the project id (https://cloud.google.com/sql/docs/mysql/create-instance). We
	// keep to an RFC 1035 label, a subset.
	sqlInstanceRe = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// sqlVersionRe is a databaseVersion enum value (SqlDatabaseVersion: MYSQL_8_0, POSTGRES_15, SQLSERVER_2019_STANDARD, ...).
	sqlVersionRe = regexp.MustCompile(`^(MYSQL_[0-9]+_[0-9]+(_[0-9]+)?|POSTGRES_[0-9]+|SQLSERVER_[0-9]{4}_[A-Z]+)$`)
	// sqlTierRe is a machine tier name (db-custom-<cpus>-<MiB>, db-n1-standard-2, db-f1-micro, ...).
	sqlTierRe = regexp.MustCompile(`^db-[a-z0-9-]+$`)
	// sqlStartRe is BackupConfiguration.startTime: "HH:MM".
	sqlStartRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	// sqlUserRe is a database user name we accept: lowercase letters, digits and underscores.
	sqlUserRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// validateGCPCloudSQL checks gcp.cloud_sql and the sql_instances of every project.
func (v *validator) validateGCPCloudSQL() {
	g := v.c.GCP
	has := false
	for i, r := range g.Resources {
		path := fmt.Sprintf("gcp.resources[%d].sql_instances", i)
		unique(v, path, r.SQLInstances, func(x GCPSQLInstance) string { return x.Name })
		for j, in := range r.SQLInstances {
			p := fmt.Sprintf("%s[%d]", path, j)
			if !sqlInstanceRe.MatchString(in.Name) {
				v.addf(p+".name", "%q is not a Cloud SQL instance id (lowercase letters, digits and hyphens, starting with a letter)", in.Name)
			}
			if !contains(g.Regions, in.Region) {
				v.addf(p+".region", "%q is not one of gcp.regions", in.Region)
			}
			if !sqlVersionRe.MatchString(in.DatabaseVersion) {
				v.addf(p+".database_version", "%q is not a Cloud SQL databaseVersion", in.DatabaseVersion)
			}
		}
		has = has || len(r.SQLInstances) > 0
	}
	s := g.CloudSQL
	if s == nil {
		if has {
			v.addf("gcp.cloud_sql", "needed: gcp.resources lists sql_instances")
		}
		return
	}
	p := "gcp.cloud_sql"
	two := func(key string, n int) {
		if n == 0 {
			v.addf(p+"."+key, "needs at least one value")
		} else if n < 2 && !g.Writes.RepeatIdentical {
			v.addf(p+"."+key, "needs at least two values: with gcp.writes.repeat_identical false a write moves an instance to another one")
		}
	}
	two("tiers", len(s.Tiers))
	for i, t := range s.Tiers {
		if !sqlTierRe.MatchString(t) {
			v.addf(fmt.Sprintf("%s.tiers[%d]", p, i), "%q is not a Cloud SQL machine tier (db-...)", t)
		}
	}
	two("backup_start_times", len(s.BackupStartTimes))
	for i, t := range s.BackupStartTimes {
		if !sqlStartRe.MatchString(t) {
			v.addf(fmt.Sprintf("%s.backup_start_times[%d]", p, i), "%q is not HH:MM", t)
		}
	}
	if len(s.OfficeNetworks) == 0 {
		v.addf(p+".office_networks", "needs at least one range")
	}
	unique(v, p+".office_networks", s.OfficeNetworks, func(x GCPSQLNetwork) string { return x.CIDR })
	for i, n := range s.OfficeNetworks {
		np := fmt.Sprintf("%s.office_networks[%d]", p, i)
		if n.Name == "" {
			v.addf(np+".name", "needs a name")
		}
		if pr, err := netip.ParsePrefix(n.CIDR); err != nil || pr.Bits() == 0 || gcpPrefix(n.CIDR, true) != nil || pr.Addr().IsPrivate() {
			v.addf(np+".cidr", "%q is not a documentation (RFC 5737) prefix", n.CIDR)
		}
	}
	v.rate(p+".office_network", s.OfficeNetwork.Rate)
	v.rate(p+".backups", s.Backups.Rate)
	v.rate(p+".temp_user", s.TempUser.Rate)
	v.rng(p+".temp_user.keep_seconds", s.TempUser.KeepSeconds, 0)
	e := s.Ephemeral
	v.rate(p+".ephemeral", e.Rate)
	v.rng(p+".ephemeral.keep_hours", e.KeepHours, 0)
	v.rng(p+".ephemeral.gap_seconds", e.GapSeconds, 0)
	if !sqlVersionRe.MatchString(e.DatabaseVersion) {
		v.addf(p+".ephemeral.database_version", "%q is not a Cloud SQL databaseVersion", e.DatabaseVersion)
	}
	if !sqlUserRe.MatchString(e.User) {
		v.addf(p+".ephemeral.user", "%q is not a database user name (lowercase letters, digits and underscores)", e.User)
	}
	if c := s.OpenToWorld.Console; bad(c) || c < 0 || c > 1 {
		v.addf(p+".open_to_world.console", "must be within [0, 1], got %v", c)
	}
}
