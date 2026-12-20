package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// GCPBigQuery shapes BigQuery traffic in the gcp source: the datasets and tables, the routine jobs, the planned
// dataset and table writes, the benign lookalikes and the scripts of the two planted BigQuery scenarios. Left
// out, the gcp source emits no BigQuery entries (and gcp.baseline.reads may not name InsertJob).
type GCPBigQuery struct {
	Location         string             `yaml:"location" req:"1" doc:"The location jobs run in: resource.labels.location of a job entry (monitored resource bigquery_project), for example US or EU."`
	Datasets         []GCPBQDataset     `yaml:"datasets" req:"1" doc:"The BigQuery datasets. Each project in gcp.projects needs at least one dataset with a table."`
	Jobs             GCPBQJobs          `yaml:"jobs" req:"1" doc:"Routine jobs (query and extract), Data Access entries. How many there are is the InsertJob weight in gcp.baseline.reads."`
	ExportBucket     string             `yaml:"export_bucket" req:"1" doc:"The company's own export bucket: a buckets entry of the prod project in gcp.resources. Routine extract jobs and the scheduled export lookalike write here."`
	DatasetUpdate    Planned            `yaml:"dataset_update" req:"1" doc:"Terraform in CI updates the labels of a Terraform-managed dataset (PatchDataset)."`
	AccessGrant      GCPBQAccessGrant   `yaml:"access_grant" req:"1" doc:"Terraform in CI grants a team's Google group roles/bigquery.dataViewer on a managed dataset or one of its tables (SetIamPolicy)."`
	EphemeralDataset GCPBQEphemeral     `yaml:"ephemeral_dataset" req:"1" doc:"Terraform in CI creates a short-lived dataset with its tables (InsertDataset, InsertTable) and later destroys them (DeleteTable, DeleteDataset)."`
	PartnerShare     GCPBQPartnerShare  `yaml:"partner_share" req:"1" doc:"Benign lookalike of gcp_bigquery_dataset_public: a person shares a dataset with a partner group from the console (UpdateDataset, an access entry added), and later removes the entry again. The planted attack adds allAuthenticatedUsers or allUsers."`
	ScheduledExport  GCPBQExport        `yaml:"scheduled_export" req:"1" doc:"Benign lookalike of gcp_bigquery_extract_external: the scheduled-query service account exports a large prod table to export_bucket. The planted attack exports to a bucket outside the company."`
	PublicDataset    GCPBQPublicDataset `yaml:"public_dataset" req:"1" doc:"The script of the planted gcp_bigquery_dataset_public scenario."`
	ExfilExtract     GCPBQExfil         `yaml:"exfil_extract" req:"1" doc:"The script of the planted gcp_bigquery_extract_external scenario."`
}

// GCPBQDataset is one BigQuery dataset and the tables in it.
type GCPBQDataset struct {
	Project   string   `yaml:"project" req:"1" doc:"Env of the project the dataset lives in."`
	Name      string   `yaml:"name" req:"1" doc:"Dataset id: 1 to 1024 letters, digits and underscores."`
	Tables    []string `yaml:"tables" req:"1" doc:"Table ids in the dataset: 1 to 1024 letters, digits and underscores."`
	Terraform string   `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the dataset and its tables are not managed in Terraform."`
}

// GCPBQJobs shapes the routine jobs.
type GCPBQJobs struct {
	Callers      GCPBQCallers `yaml:"callers" req:"1" doc:"Who runs a routine job. Shares that must sum to 1."`
	Scheduler    string       `yaml:"scheduler" req:"1" doc:"Service account scheduled queries and scheduled exports run as (the part before @<project>.iam.gserviceaccount.com)."`
	ExtractShare float64      `yaml:"extract_share" req:"1" doc:"Share of routine jobs that are extract jobs to export_bucket; the rest are queries."`
	QueryBytes   Range        `yaml:"query_bytes" req:"1" doc:"Bytes a routine query processes (jobStats.queryStats.totalProcessedBytes)."`
	ExtractBytes Range        `yaml:"extract_bytes" req:"1" doc:"Bytes a routine extract job reads (jobStats.extractStats.totalInputBytes)."`
	RunSeconds   Range        `yaml:"run_seconds" req:"1" doc:"Seconds from a job's creation to its completion (jobStats.createTime to endTime). Every job entry is the completion entry, written at endTime."`
}

// GCPBQCallers are the shares of each kind of caller of a routine job.
type GCPBQCallers struct {
	Scheduled float64 `yaml:"scheduled" req:"1" doc:"Scheduled queries, as the jobs.scheduler service account."`
	People    float64 `yaml:"people" req:"1" doc:"Analysts in the BigQuery console, from their usual address."`
}

// GCPBQAccessGrant shapes the Terraform grant of a dataset or table to a team group.
type GCPBQAccessGrant struct {
	Rate       `yaml:",inline"`
	Groups     []string `yaml:"groups" req:"1" doc:"Google groups of the company granted read access: the part before @<company.domain>."`
	TableShare float64  `yaml:"table_share" req:"1" doc:"Share of grants on one table of the dataset (google_bigquery_table_iam_member) rather than on the dataset (google_bigquery_dataset_iam_member)."`
}

// GCPBQEphemeral shapes the short-lived dataset Terraform creates and destroys.
type GCPBQEphemeral struct {
	Rate       `yaml:",inline"`
	Prefix     string   `yaml:"prefix" req:"1" doc:"Dataset ids start with this prefix, then six hex digits."`
	Tables     []string `yaml:"tables" req:"1" doc:"Tables Terraform creates in the dataset, in this order (and deletes in reverse order)."`
	KeepHours  Range    `yaml:"keep_hours" req:"1" doc:"Hours from the apply to the destroy."`
	GapSeconds Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two entries of one apply or one destroy."`
}

// GCPBQPartnerShare shapes the partner-share lookalike.
type GCPBQPartnerShare struct {
	Rate      `yaml:",inline"`
	Dataset   string `yaml:"dataset" req:"1" doc:"The prod dataset shared with the partner. Leave it out of Terraform: a console change to a managed dataset would be drift."`
	Group     string `yaml:"group" req:"1" doc:"The partner's Google group (access entry groupByEmail), a full address under a reserved example domain."`
	KeepHours Range  `yaml:"keep_hours" req:"1" doc:"Hours from adding the access entry to removing it."`
}

// GCPBQExport shapes a large extract job.
type GCPBQExport struct {
	Rate  `yaml:",inline"`
	Bytes Range `yaml:"bytes" req:"1" doc:"Bytes the extract reads (jobStats.extractStats.totalInputBytes)."`
}

// GCPBQPublicDataset is the script of the planted public-dataset scenario.
type GCPBQPublicDataset struct {
	AllUsersShare float64 `yaml:"all_users_share" req:"1" doc:"Share of incidents that add allUsers (access entry iamMember); the rest add allAuthenticatedUsers (access entry specialGroup)."`
}

// GCPBQExfil is the script of the planted extract to an outside bucket.
type GCPBQExfil struct {
	Bucket string `yaml:"bucket" req:"1" doc:"The outside bucket the attacker exports to: a bucket of a project outside the company, never a gcp.resources bucket."`
	Bytes  Range  `yaml:"bytes" req:"1" doc:"Bytes the extract reads (jobStats.extractStats.totalInputBytes)."`
}

var (
	// bqIDRe is a dataset or table id as this configuration accepts it: "letters (uppercase or lowercase), numbers,
	// and underscores", up to 1,024 characters (https://cloud.google.com/bigquery/docs/datasets#dataset-naming).
	// Table ids may hold more characters; the configuration keeps to the dataset alphabet.
	bqIDRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	// bqLocationRe is a BigQuery location: a multi-region (US, EU) or a region (us-central1).
	bqLocationRe = regexp.MustCompile(`^(US|EU|[a-z]+-[a-z]+[0-9])$`)
	// gcsBucketRe is a Cloud Storage bucket name: 3 to 63 lowercase letters, digits, dashes, underscores and dots,
	// starting and ending with a letter or digit (https://cloud.google.com/storage/docs/buckets#naming).
	gcsBucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)
	bqPrefixRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	bqGroupRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

// gcpBigQuery validates gcp.bigquery, and that gcp.baseline.reads names InsertJob only with it.
func (v *validator) gcpBigQuery(g *GCP) {
	const insertJob = "google.cloud.bigquery.v2.JobService.InsertJob"
	b := g.BigQuery
	if b == nil {
		for _, r := range g.Baseline.Reads {
			if r.Call == insertJob && r.Weight > 0 {
				v.addf("gcp.baseline.reads", "%s needs a gcp.bigquery section", insertJob)
			}
		}
		return
	}
	p := "gcp.bigquery"
	if !bqLocationRe.MatchString(b.Location) {
		v.addf(p+".location", "%q is not a BigQuery location (US, EU or a region such as us-central1)", b.Location)
	}
	projEnvs := map[string]bool{}
	for _, x := range g.Projects {
		projEnvs[x.Env] = true
	}
	perEnv := map[string]int{}
	seen := map[string]GCPBQDataset{}
	for i, d := range b.Datasets {
		path := fmt.Sprintf("%s.datasets[%d]", p, i)
		if !projEnvs[d.Project] {
			v.addf(path+".project", "%q is not an env in gcp.projects", d.Project)
		}
		if !bqID(d.Name) {
			v.addf(path+".name", "%q is not a dataset id (1 to 1024 letters, digits and underscores)", d.Name)
		}
		if _, dup := seen[d.Project+"/"+d.Name]; dup {
			v.addf(path+".name", "duplicate dataset %q in project %s", d.Name, d.Project)
		}
		seen[d.Project+"/"+d.Name] = d
		if len(d.Tables) == 0 {
			v.addf(path+".tables", "needs at least one table")
		}
		for j, t := range d.Tables {
			if !bqID(t) {
				v.addf(fmt.Sprintf("%s.tables[%d]", path, j), "%q is not a table id (1 to 1024 letters, digits and underscores)", t)
			}
			if slices.Index(d.Tables, t) != j {
				v.addf(fmt.Sprintf("%s.tables[%d]", path, j), "duplicate table %q", t)
			}
		}
		if len(d.Tables) > 0 {
			perEnv[d.Project]++
		}
	}
	for _, x := range g.Projects {
		if perEnv[x.Env] == 0 {
			v.addf(p+".datasets", "needs a dataset with a table in project %s", x.Env)
		}
	}
	j := b.Jobs
	v.shares(p+".jobs.callers", true, share{"scheduled", j.Callers.Scheduled}, share{"people", j.Callers.People})
	if !saNameRe.MatchString(j.Scheduler) {
		v.addf(p+".jobs.scheduler", "%q is not a service account name (6 to 30 lowercase letters, digits and dashes)", j.Scheduler)
	}
	v.shares(p+".jobs", false, share{"extract_share", j.ExtractShare})
	v.bytes(p+".jobs.query_bytes", j.QueryBytes)
	v.bytes(p+".jobs.extract_bytes", j.ExtractBytes)
	v.rng(p+".jobs.run_seconds", j.RunSeconds, 0)
	ownBuckets := map[string]bool{}
	for _, r := range g.Resources {
		for _, bk := range r.Buckets {
			ownBuckets[bk.Name] = r.Project == "prod" || ownBuckets[bk.Name]
		}
	}
	if !ownBuckets[b.ExportBucket] {
		v.addf(p+".export_bucket", "%q is not a buckets entry of the prod project in gcp.resources", b.ExportBucket)
	}
	v.rate(p+".dataset_update", b.DatasetUpdate.Rate)
	a := b.AccessGrant
	v.rate(p+".access_grant", a.Rate)
	if len(a.Groups) == 0 {
		v.addf(p+".access_grant.groups", "needs at least one group")
	}
	for i, gr := range a.Groups {
		if !bqGroupRe.MatchString(gr) {
			v.addf(fmt.Sprintf("%s.access_grant.groups[%d]", p, i), "%q is not the local part of a group address", gr)
		}
	}
	v.shares(p+".access_grant", false, share{"table_share", a.TableShare})
	e := b.EphemeralDataset
	v.rate(p+".ephemeral_dataset", e.Rate)
	if !bqPrefixRe.MatchString(e.Prefix) {
		v.addf(p+".ephemeral_dataset.prefix", "%q is not the start of a dataset id (a letter or underscore, then letters, digits and underscores, up to 64)", e.Prefix)
	}
	if len(e.Tables) == 0 {
		v.addf(p+".ephemeral_dataset.tables", "needs at least one table")
	}
	for i, t := range e.Tables {
		if !bqID(t) || slices.Index(e.Tables, t) != i {
			v.addf(fmt.Sprintf("%s.ephemeral_dataset.tables[%d]", p, i), "%q is not a table id, or a duplicate", t)
		}
	}
	v.rng(p+".ephemeral_dataset.keep_hours", e.KeepHours, 0)
	v.rng(p+".ephemeral_dataset.gap_seconds", e.GapSeconds, 0)
	ps := b.PartnerShare
	v.rate(p+".partner_share", ps.Rate)
	if d, ok := seen["prod/"+ps.Dataset]; !ok {
		v.addf(p+".partner_share.dataset", "%q is not a dataset of the prod project", ps.Dataset)
	} else if d.Terraform != "" {
		v.addf(p+".partner_share.dataset", "%q is managed in Terraform: a console share of it would be drift, not a benign lookalike", ps.Dataset)
	}
	if local, dom, ok := strings.Cut(ps.Group, "@"); !ok || local == "" || !hostRe.MatchString(dom) {
		v.addf(p+".partner_share.group", "%q is not an email address", ps.Group)
	} else {
		v.synthetic(p+".partner_share.group", SyntheticDomain(dom), "%q is not under a reserved example domain", ps.Group)
	}
	v.rng(p+".partner_share.keep_hours", ps.KeepHours, 0)
	v.rate(p+".scheduled_export", b.ScheduledExport.Rate)
	v.bytes(p+".scheduled_export.bytes", b.ScheduledExport.Bytes)
	v.shares(p+".public_dataset", false, share{"all_users_share", b.PublicDataset.AllUsersShare})
	x := b.ExfilExtract
	switch {
	case !gcsBucketRe.MatchString(x.Bucket):
		v.addf(p+".exfil_extract.bucket", "%q is not a Cloud Storage bucket name", x.Bucket)
	case slices.ContainsFunc(g.Resources, func(r GCPProjectRes) bool {
		return slices.ContainsFunc(r.Buckets, func(bk GCPBucket) bool { return bk.Name == x.Bucket })
	}):
		v.addf(p+".exfil_extract.bucket", "%q is a gcp.resources bucket: the attack exports outside the company", x.Bucket)
	}
	v.bytes(p+".exfil_extract.bytes", x.Bytes)
}

// bytes checks a byte-count range: at least 1 byte, min <= max.
func (v *validator) bytes(path string, r Range) {
	v.rng(path, r, 0)
	if r.Min < 1 {
		v.addf(path+".min", "must be at least 1 byte, got %v", r.Min)
	}
}

// bqID: a dataset id, and the table ids the configuration uses: 1 to 1024 letters, digits and underscores
// (https://cloud.google.com/bigquery/docs/datasets#dataset-naming).
func bqID(s string) bool { return len(s) <= 1024 && bqIDRe.MatchString(s) }
