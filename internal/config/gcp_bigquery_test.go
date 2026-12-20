package config

import (
	"strings"
	"testing"
)

// Each edit of gcp.bigquery breaks one rule; the error names the key path and the problem.
func TestGCPBigQueryValidation(t *testing.T) {
	t.Parallel()
	const insertJob = "google.cloud.bigquery.v2.JobService.InsertJob"
	for _, tc := range []struct {
		name string
		edit func(b *GCPBigQuery, c *Config)
		want []string
	}{
		{"location", func(b *GCPBigQuery, _ *Config) { b.Location = "mars" }, []string{`gcp.bigquery.location: "mars" is not a BigQuery location`}},
		{"dataset project, name, tables", func(b *GCPBigQuery, _ *Config) {
			b.Datasets[0].Project, b.Datasets[1].Name, b.Datasets[2].Tables = "qa", "bad-name", []string{"t", "t", "no-dash"}
		}, []string{`gcp.bigquery.datasets[0].project: "qa" is not an env`, `gcp.bigquery.datasets[1].name: "bad-name" is not a dataset id`,
			`gcp.bigquery.datasets[2].tables[1]: duplicate table "t"`, `gcp.bigquery.datasets[2].tables[2]: "no-dash" is not a table id`}},
		{"duplicate and empty dataset", func(b *GCPBigQuery, _ *Config) {
			b.Datasets[1].Name, b.Datasets[3].Tables = b.Datasets[0].Name, nil
		}, []string{`gcp.bigquery.datasets[1].name: duplicate dataset "analytics" in project prod`, "gcp.bigquery.datasets[3].tables: needs at least one table"}},
		{"long dataset id", func(b *GCPBigQuery, _ *Config) { b.Datasets[0].Name = strings.Repeat("a", 1025) },
			[]string{"gcp.bigquery.datasets[0].name"}},
		{"a project without datasets", func(b *GCPBigQuery, _ *Config) {
			var keep []GCPBQDataset
			for _, d := range b.Datasets {
				if d.Project == "prod" {
					keep = append(keep, d)
				}
			}
			b.Datasets = keep
		}, []string{"gcp.bigquery.datasets: needs a dataset with a table in project staging"}},
		{"jobs", func(b *GCPBigQuery, _ *Config) {
			b.Jobs.Callers.People, b.Jobs.Scheduler, b.Jobs.ExtractShare, b.Jobs.QueryBytes = 0.9, "X", 2, Range{Min: 0, Max: 1}
		}, []string{"gcp.bigquery.jobs.callers", `gcp.bigquery.jobs.scheduler: "X" is not a service account name`,
			"gcp.bigquery.jobs.extract_share", "gcp.bigquery.jobs.query_bytes.min: must be at least 1 byte"}},
		{"export bucket", func(b *GCPBigQuery, _ *Config) { b.ExportBucket = "nobody-bucket" },
			[]string{`gcp.bigquery.export_bucket: "nobody-bucket" is not a buckets entry of the prod project`}},
		{"grants and ephemeral", func(b *GCPBigQuery, _ *Config) {
			b.AccessGrant.Groups, b.EphemeralDataset.Prefix, b.EphemeralDataset.Tables = []string{"Bad Group"}, "9x", []string{"a", "a"}
		}, []string{`gcp.bigquery.access_grant.groups[0]: "Bad Group"`, `gcp.bigquery.ephemeral_dataset.prefix: "9x"`,
			`gcp.bigquery.ephemeral_dataset.tables[1]: "a" is not a table id, or a duplicate`}},
		{"no groups, no tables", func(b *GCPBigQuery, _ *Config) { b.AccessGrant.Groups, b.EphemeralDataset.Tables = nil, nil },
			[]string{"gcp.bigquery.access_grant.groups: needs at least one group", "gcp.bigquery.ephemeral_dataset.tables: needs at least one table"}},
		{"partner dataset managed", func(b *GCPBigQuery, _ *Config) { b.PartnerShare.Dataset = "analytics" },
			[]string{`gcp.bigquery.partner_share.dataset: "analytics" is managed in Terraform`}},
		{"partner dataset unknown, group", func(b *GCPBigQuery, _ *Config) { b.PartnerShare.Dataset, b.PartnerShare.Group = "nope", "partners" },
			[]string{`gcp.bigquery.partner_share.dataset: "nope" is not a dataset of the prod project`, `gcp.bigquery.partner_share.group: "partners" is not an email address`}},
		{"partner group real domain", func(b *GCPBigQuery, _ *Config) { b.PartnerShare.Group = "partners@contoso.org" },
			[]string{"gcp.bigquery.partner_share.group"}},
		{"exfil bucket", func(b *GCPBigQuery, _ *Config) { b.ExfilExtract.Bucket = "A" }, []string{`gcp.bigquery.exfil_extract.bucket: "A" is not a Cloud Storage bucket name`}},
		{"exfil bucket is ours", func(b *GCPBigQuery, _ *Config) { b.ExfilExtract.Bucket = b.ExportBucket },
			[]string{"gcp.bigquery.exfil_extract.bucket: \"example-prod-exports\" is a gcp.resources bucket"}},
		{"reads without the section", func(_ *GCPBigQuery, c *Config) { c.GCP.BigQuery = nil },
			[]string{"gcp.baseline.reads: " + insertJob + " needs a gcp.bigquery section"}},
	} {
		c := Default()
		tc.edit(c.GCP.BigQuery, c)
		msg := validateStruct(c, Options{})
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
	if msg := validateStruct(Default(), Options{}); msg != "" {
		t.Fatalf("default: %s", msg)
	}
}
