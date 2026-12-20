package gcp

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// citeBQ is the BigQuery audit logs reference: methods, log streams, resource types and the BigQueryAuditMetadata
// mapping ("BigQueryAuditMetadata format").
const citeBQ = "https://cloud.google.com/bigquery/docs/reference/auditlogs"

// The resourceName of a BigQuery entry: the dataset, the table, or the job (projects/<p>/jobs/<id>). Dataset ids
// are letters, digits and underscores; job ids also take dashes.
var (
	bqDatasetRe = regexp.MustCompile(`^projects/([^/]+)/datasets/[A-Za-z0-9_]+$`)
	bqTableRe   = regexp.MustCompile(`^projects/([^/]+)/datasets/[A-Za-z0-9_]+/tables/[^/]+$`)
	bqJobRe     = regexp.MustCompile(`^projects/([^/]+)/jobs/[A-Za-z0-9_-]+$`)
	bqPolicyRe  = regexp.MustCompile(`^projects/([^/]+)/datasets/[A-Za-z0-9_]+(/tables/[^/]+)?$`)
)

// bqEvents is the metadata event each BigQuery method carries, and the field naming its resource.
var bqEvents = map[string][]struct{ event, name string }{
	bqInsertDataset: {{"datasetCreation", "dataset.datasetName"}},
	bqPatchDataset:  {{"datasetChange", "dataset.datasetName"}},
	bqUpdateDataset: {{"datasetChange", "dataset.datasetName"}},
	bqDeleteDataset: {{"datasetDeletion", ""}},
	bqInsertTable:   {{"tableCreation", "table.tableName"}},
	bqDeleteTable:   {{"tableDeletion", ""}},
	bqSetIam:        {{"datasetChange", "dataset.datasetName"}, {"tableChange", "table.tableName"}},
	bqInsertJob:     {{"jobChange", "job.jobName"}, {"jobInsertion", "job.jobName"}},
}

// bqRules are the BigQuery value rules.
func bqRules() []sanity.Rule {
	return []sanity.Rule{{
		ID: "gcp.bigquery_metadata", Source: Kind, Citation: citeBQ,
		Description: "A bigquery.googleapis.com entry carries its event in protoPayload.metadata typed google.cloud.audit.BigQueryAuditMetadata, not in serviceData; the event is the one its method writes (datasetCreation for InsertDataset, jobChange or jobInsertion for InsertJob, datasetChange or tableChange with reason SET_IAM_POLICY for SetIamPolicy) and names the entry's resourceName; resource.labels.dataset_id is the dataset in resourceName (bigquery_dataset), and a job entry carries resource.labels.location (bigquery_project).",
		Event: func(x *sanity.Env, r *sanity.Rec) []string {
			if sanity.Str(r.M, "protoPayload.serviceName") != bqService {
				return nil
			}
			var out []string
			if t := sanity.Str(r.M, "protoPayload.metadata.@type"); t != bqMetaType {
				out = append(out, fmt.Sprintf("metadata @type %q, want %s", t, bqMetaType))
			}
			if sanity.Has(r.M, "protoPayload.serviceData") {
				out = append(out, "a BigQueryAuditMetadata entry carries no serviceData")
			}
			m, rn := sanity.Str(r.M, "protoPayload.methodName"), sanity.Str(r.M, "protoPayload.resourceName")
			found := false
			for _, ev := range bqEvents[m] {
				if !sanity.Has(r.M, "protoPayload.metadata."+ev.event) {
					continue
				}
				found = true
				if ev.name != "" {
					if n := sanity.Str(r.M, "protoPayload.metadata."+ev.event+"."+ev.name); n != rn {
						out = append(out, fmt.Sprintf("%s.%s %q is not resourceName %q", ev.event, ev.name, n, rn))
					}
				}
				if m == bqSetIam && sanity.Str(r.M, "protoPayload.metadata."+ev.event+".reason") != "SET_IAM_POLICY" {
					out = append(out, "SetIamPolicy without reason SET_IAM_POLICY")
				}
			}
			if !found {
				out = append(out, fmt.Sprintf("%s carries none of its metadata events", m))
			}
			switch sanity.Str(r.M, "resource.type") {
			case bqDatasetRType:
				if parts := strings.Split(rn, "/"); len(parts) < 4 || sanity.Str(r.M, "resource.labels.dataset_id") != parts[3] {
					out = append(out, fmt.Sprintf("resource.labels.dataset_id %q is not the dataset of %q", sanity.Str(r.M, "resource.labels.dataset_id"), rn))
				}
			case bqProjectRType:
				if sanity.Str(r.M, "resource.labels.location") == "" {
					out = append(out, "bigquery_project entry without resource.labels.location")
				}
			}
			return out
		},
	}}
}
