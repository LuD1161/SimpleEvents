package gcp

// BigQuery audit entries: dataset, table and policy writes (Admin Activity), jobs (Data Access), the baseline that
// makes them, two benign lookalikes and two planted exfiltration scenarios.
//
// Record shapes, and what each rests on:
//   - Methods, their permissions and their log: the method table of
//     https://cloud.google.com/bigquery/docs/reference/auditlogs (serviceName bigquery.googleapis.com;
//     DatasetService.InsertDataset, PatchDataset, UpdateDataset, DeleteDataset, TableService.InsertTable,
//     DeleteTable and google.iam.v1.IAMPolicy.SetIamPolicy are ADMIN_WRITE, Admin Activity; JobService.InsertJob is
//     a Data Access entry, and BigQuery writes Data Access entries by default).
//   - The format: the newer BigQueryAuditMetadata, not the legacy AuditData. Its event sits in
//     protoPayload.metadata with "@type" type.googleapis.com/google.cloud.audit.BigQueryAuditMetadata (the filter
//     Google's own pages use: https://cloud.google.com/bigquery/docs/reference/auditlogs/migration and
//     https://cloud.google.com/bigquery/docs/audit-data-access), serviceData is empty, resource.type is
//     bigquery_dataset (labels project_id, dataset_id) for datasets and tables and bigquery_project (labels
//     project_id, location) for jobs, and resourceName is the dataset, table or job URI (the reference page above,
//     "BigQueryAuditMetadata format"; labels: https://cloud.google.com/logging/docs/api/v2/resource-list).
//   - Every metadata field and enum value: the BigQueryAuditMetadata reference,
//     https://cloud.google.com/bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata
//     (DatasetCreation/Change/Deletion with reasons CREATE, UPDATE, SET_IAM_POLICY, DELETE; TableCreation reason
//     TABLE_INSERT_REQUEST; TableChange reason SET_IAM_POLICY; TableDeletion reason TABLE_DELETE_REQUEST;
//     JobChange before RUNNING, after DONE; JobConfig type QUERY or EXPORT; AccessChange action ADD or REMOVE with
//     access.role READER and one of groupByEmail, specialGroup allAuthenticatedUsers or iamMember).
//   - The Go type: the metadata is built with Google's own google.cloud.audit.BigQueryAuditMetadata
//     (google.golang.org/genproto/googleapis/cloud/audit) and marshalled with protojson. That type predates three
//     fields the reference documents: DatasetChange.bindingDeltas, DatasetChange.accessChanges and
//     TableChange.bindingDeltas, and the TableChange reason SET_IAM_POLICY. Those are added to the marshalled JSON in the reference's form (bqExtra);
//     the conformance check validates them with a strict local struct and everything else with the vendor type.
//
// Not documented, so our reading (docs/decisions.md, GCP BigQuery): which REST verb each client sends (Terraform
// PATCH, the console UPDATE for a share), that these entries carry no request or response, and the job id forms
// (scheduled_query_<id> for scheduled queries, bquxjob_<hex>_<hex> for the console). Each job is one entry, its
// completion (JobChange to DONE, at endTime, as an InsertJob entry); a real job also writes a JobInsertion entry
// and a TableDataRead entry per table read. A dataset's acl lists only the dataViewer members this run added.

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strings"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData: the vendor BigQueryAuditMetadata types its acl with this package
	attributepb "google.golang.org/genproto/googleapis/rpc/context/attribute_context"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

const (
	bqService  = "bigquery.googleapis.com"
	bqPrefix   = "google.cloud.bigquery.v2."
	bqMetaType = "type.googleapis.com/google.cloud.audit.BigQueryAuditMetadata"
	bqViewer   = "roles/bigquery.dataViewer"
	// bqDatasetRType and bqProjectRType are the monitored resources of dataset and table entries, and of jobs.
	bqDatasetRType = "bigquery_dataset"
	bqProjectRType = "bigquery_project"
)

// The methods.
const (
	bqInsertDataset = bqPrefix + "DatasetService.InsertDataset"
	bqPatchDataset  = bqPrefix + "DatasetService.PatchDataset"
	bqUpdateDataset = bqPrefix + "DatasetService.UpdateDataset"
	bqDeleteDataset = bqPrefix + "DatasetService.DeleteDataset"
	bqInsertTable   = bqPrefix + "TableService.InsertTable"
	bqDeleteTable   = bqPrefix + "TableService.DeleteTable"
	bqInsertJob     = bqPrefix + "JobService.InsertJob"
	bqSetIam        = "google.iam.v1.IAMPolicy.SetIamPolicy"
)

// bqRead is the baseline read row of InsertJob: gcp.baseline.reads weighs it with the other reads; Baseline hands
// its slot to bqBaselineJob.
var bqRead = read{bqService, bqInsertJob, "bigquery.jobs.create", bqProjectRType}

// bqDS is one dataset, resolved to its project id.
type bqDS struct {
	project, name string
	tables        []string
	managed       bool
}

func (d bqDS) rn() string                { return "projects/" + d.project + "/datasets/" + d.name }
func (d bqDS) table(t string) string     { return d.rn() + "/tables/" + t }
func (d bqDS) sql(t string) string       { return "`" + d.project + "." + d.name + "." + t + "`" }
func (d bqDS) labels() map[string]string { return map[string]string{"dataset_id": d.name} }

// bqDatasetsIn are the configured datasets of project, in configuration order.
func bqDatasetsIn(w *sdk.World, project string) []bqDS {
	bq := w.GCP.BigQuery
	if bq == nil {
		return nil
	}
	env := ""
	for _, p := range w.GCP.Projects {
		if p.ID == project {
			env = p.Env
		}
	}
	var out []bqDS
	for _, d := range bq.Datasets {
		if d.Project == env && len(d.Tables) > 0 {
			out = append(out, bqDS{project, d.Name, d.Tables, d.Terraform != ""})
		}
	}
	return out
}

func bqManaged(w *sdk.World, project string) []bqDS {
	return slices.DeleteFunc(bqDatasetsIn(w, project), func(d bqDS) bool { return !d.managed })
}

// bqState is what the run knows about one dataset or table: the dataViewer members it added (grants and access
// entries), so a write always changes something and a dataset's acl after a change is the run's own.
type bqState struct{ members []string }

func bqStateOf(c *sdk.Ctx, rn string) *bqState {
	m, ok := c.Sessions["gcp.bigquery"].(map[string]*bqState)
	if !ok {
		m = map[string]*bqState{}
		c.Sessions["gcp.bigquery"] = m
	}
	s, ok := m[rn]
	if !ok {
		s = &bqState{}
		m[rn] = s
	}
	return s
}

// ---------------------------------------------------------------- records

// bqMeta marshals a BigQueryAuditMetadata event with the vendor's marshaller (the "@type" comes from the Any) and
// lets extra add the documented fields the vendor type lacks.
func bqMeta(md *auditpb.BigQueryAuditMetadata, extra func(m map[string]any)) *structpb.Struct {
	raw, err := protoJSON.Marshal(mustAny(md))
	if err != nil {
		panic("gcp: protojson " + err.Error())
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		panic("gcp: json " + err.Error())
	}
	if extra != nil {
		extra(m)
	}
	return mustStruct(m)
}

// bqEntry is one BigQuery entry. Each entry's authorizationInfo names the permissions the event needs
// ("protoPayload.authorizationInfo only includes information relevant to the specific event").
func bqEntry(c *sdk.Ctx, ts float64, a actor, project, method, rn, rtype string, labels map[string]string,
	authz []*auditpb.AuthorizationInfo, write, managed bool, md *structpb.Struct, scenario, inc string, dets []string) sdk.Ev {
	return emit(c, ts, a, call{project: project, service: bqService, method: method, resourceName: rn, rtype: rtype,
		labels: labels, authz: authz, write: write, managed: managed, metadata: md, scenario: scenario, incident: inc,
		detections: dets})
}

func bqAuthz(rn, permission string) *auditpb.AuthorizationInfo {
	return &auditpb.AuthorizationInfo{Resource: rn, Permission: permission, Granted: true,
		ResourceAttributes: &attributepb.AttributeContext_Resource{}}
}

// bqACL is a dataset's access control list as BigQueryAcl carries it: the dataViewer members the run added.
func bqACL(members []string) *auditpb.BigQueryAuditMetadata_BigQueryAcl {
	if len(members) == 0 {
		return nil
	}
	return &auditpb.BigQueryAuditMetadata_BigQueryAcl{Policy: &iampb.Policy{Bindings: []*iampb.Binding{ //nolint:staticcheck // see the import
		{Role: bqViewer, Members: slices.Clone(members)}}}}
}

func datasetInsert(c *sdk.Ctx, ts float64, a actor, d bqDS) sdk.Ev {
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_DatasetCreation_{
		DatasetCreation: &auditpb.BigQueryAuditMetadata_DatasetCreation{
			Dataset: &auditpb.BigQueryAuditMetadata_Dataset{DatasetName: d.rn(),
				DatasetInfo: &auditpb.BigQueryAuditMetadata_EntityInfo{Labels: map[string]string{"managed-by": "terraform"}},
				CreateTime:  timestamppb.New(sdk.FromEpoch(ts)), UpdateTime: timestamppb.New(sdk.FromEpoch(ts))},
			Reason: auditpb.BigQueryAuditMetadata_DatasetCreation_CREATE}}}, nil)
	return bqEntry(c, ts, a, d.project, bqInsertDataset, d.rn(), bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz("projects/"+d.project, "bigquery.datasets.create")}, true, d.managed, md, "baseline", "", nil)
}

func datasetDelete(c *sdk.Ctx, ts float64, a actor, d bqDS) sdk.Ev {
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_DatasetDeletion_{
		DatasetDeletion: &auditpb.BigQueryAuditMetadata_DatasetDeletion{Reason: auditpb.BigQueryAuditMetadata_DatasetDeletion_DELETE}}}, nil)
	return bqEntry(c, ts, a, d.project, bqDeleteDataset, d.rn(), bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz(d.rn(), "bigquery.datasets.delete")}, true, d.managed, md, "baseline", "", nil)
}

// datasetPatch is Terraform's label update of d (PatchDataset, reason UPDATE): the dataset after the change.
func datasetPatch(c *sdk.Ctx, ts float64, a actor, d bqDS) sdk.Ev {
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_DatasetChange_{
		DatasetChange: &auditpb.BigQueryAuditMetadata_DatasetChange{
			Dataset: &auditpb.BigQueryAuditMetadata_Dataset{DatasetName: d.rn(),
				DatasetInfo: &auditpb.BigQueryAuditMetadata_EntityInfo{Labels: map[string]string{"managed-by": "terraform", "git-commit": c.Hex(7)}},
				UpdateTime:  timestamppb.New(sdk.FromEpoch(ts)), Acl: bqACL(bqStateOf(c, d.rn()).members)},
			Reason: auditpb.BigQueryAuditMetadata_DatasetChange_UPDATE}}}, nil)
	return bqEntry(c, ts, a, d.project, bqPatchDataset, d.rn(), bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz(d.rn(), "bigquery.datasets.update")}, true, d.managed, md, "baseline", "", nil)
}

// bqAccess is one dataset access entry (AccessChange.access, role READER): its member key and value.
type bqAccess struct {
	key, value string // groupByEmail, specialGroup or iamMember, and its value
}

// member is the IAM member the entry maps to ("Maps to IAM policy member group:GROUP"; special groups and other
// members keep their name).
func (x bqAccess) member() string {
	if x.key == "groupByEmail" {
		return "group:" + x.value
	}
	return x.value
}

// datasetAccess is a console share change of d (UpdateDataset, reason UPDATE): one access entry added or removed,
// in accessChanges, with the dataset's acl after the change.
func datasetAccess(c *sdk.Ctx, ts float64, a actor, d bqDS, x bqAccess, add bool, scenario, inc string, dets []string) sdk.Ev {
	st := bqStateOf(c, d.rn())
	action := "ADD"
	if add {
		st.members = append(st.members, x.member())
	} else {
		action = "REMOVE"
		st.members = slices.DeleteFunc(st.members, func(m string) bool { return m == x.member() })
	}
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_DatasetChange_{
		DatasetChange: &auditpb.BigQueryAuditMetadata_DatasetChange{
			Dataset: &auditpb.BigQueryAuditMetadata_Dataset{DatasetName: d.rn(), UpdateTime: timestamppb.New(sdk.FromEpoch(ts)),
				Acl: bqACL(st.members)},
			Reason: auditpb.BigQueryAuditMetadata_DatasetChange_UPDATE}}},
		func(m map[string]any) {
			bqExtra(m, "datasetChange", "accessChanges", map[string]any{"action": action, "access": map[string]any{"role": "READER", x.key: x.value}})
		})
	return bqEntry(c, ts, a, d.project, bqUpdateDataset, d.rn(), bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz(d.rn(), "bigquery.datasets.update")}, true, d.managed, md, scenario, inc, dets)
}

// bqExtra appends item to the list key of the event ev in a marshalled metadata m: the documented fields the
// vendor type lacks (DatasetChange.accessChanges and bindingDeltas, TableChange.bindingDeltas).
func bqExtra(m map[string]any, ev, key string, item map[string]any) {
	e, ok := m[ev].(map[string]any)
	if !ok {
		panic("gcp: bigquery metadata has no " + ev)
	}
	l, _ := e[key].([]any)
	e[key] = append(l, item)
}

// bqGrant is Terraform's SetIamPolicy adding member as dataViewer on the dataset d, or on its table t when t is
// set, or removing it (add false): DatasetChange or TableChange with reason SET_IAM_POLICY and the binding in
// bindingDeltas.
func bqGrant(c *sdk.Ctx, ts float64, a actor, d bqDS, t, member string, add bool) sdk.Ev {
	rn, perm, ev := d.rn(), "bigquery.datasets.update", "datasetChange"
	if t != "" {
		rn, perm, ev = d.table(t), "bigquery.tables.setIamPolicy", "tableChange"
	}
	st := bqStateOf(c, rn)
	action := "ADD"
	if add {
		st.members = append(st.members, member)
	} else {
		action = "REMOVE"
		st.members = slices.DeleteFunc(st.members, func(m string) bool { return m == member })
	}
	md := &auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_DatasetChange_{
		DatasetChange: &auditpb.BigQueryAuditMetadata_DatasetChange{
			Dataset: &auditpb.BigQueryAuditMetadata_Dataset{DatasetName: rn, UpdateTime: timestamppb.New(sdk.FromEpoch(ts)), Acl: bqACL(st.members)},
			Reason:  auditpb.BigQueryAuditMetadata_DatasetChange_SET_IAM_POLICY}}}
	if t != "" {
		md = &auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_TableChange_{
			TableChange: &auditpb.BigQueryAuditMetadata_TableChange{
				Table: &auditpb.BigQueryAuditMetadata_Table{TableName: rn, UpdateTime: timestamppb.New(sdk.FromEpoch(ts))}}}}
	}
	meta := bqMeta(md, func(m map[string]any) {
		bqExtra(m, ev, "bindingDeltas", map[string]any{"action": action, "role": bqViewer, "member": member})
		if t != "" {
			// TableChange.Reason SET_IAM_POLICY is documented and not in the vendor enum (see the header).
			m[ev].(map[string]any)["reason"] = "SET_IAM_POLICY"
		}
	})
	return bqEntry(c, ts, a, d.project, bqSetIam, rn, bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz(rn, perm)}, true, d.managed, meta, "baseline", "", nil)
}

// bqSchema is the schemaJson of a table Terraform creates: an id, a time and a payload column.
const bqSchema = `{"fields":[{"name":"id","type":"STRING","mode":"REQUIRED"},{"name":"event_time","type":"TIMESTAMP"},{"name":"payload","type":"JSON"}]}`

func tableInsert(c *sdk.Ctx, ts float64, a actor, d bqDS, t string) sdk.Ev {
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_TableCreation_{
		TableCreation: &auditpb.BigQueryAuditMetadata_TableCreation{
			Table: &auditpb.BigQueryAuditMetadata_Table{TableName: d.table(t), SchemaJson: bqSchema,
				CreateTime: timestamppb.New(sdk.FromEpoch(ts)), UpdateTime: timestamppb.New(sdk.FromEpoch(ts))},
			Reason: auditpb.BigQueryAuditMetadata_TableCreation_TABLE_INSERT_REQUEST}}}, nil)
	return bqEntry(c, ts, a, d.project, bqInsertTable, d.table(t), bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz(d.rn(), "bigquery.tables.create")}, true, d.managed, md, "baseline", "", nil)
}

func tableDelete(c *sdk.Ctx, ts float64, a actor, d bqDS, t string) sdk.Ev {
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_TableDeletion_{
		TableDeletion: &auditpb.BigQueryAuditMetadata_TableDeletion{Reason: auditpb.BigQueryAuditMetadata_TableDeletion_TABLE_DELETE_REQUEST}}}, nil)
	return bqEntry(c, ts, a, d.project, bqDeleteTable, d.table(t), bqDatasetRType, d.labels(),
		[]*auditpb.AuthorizationInfo{bqAuthz(d.table(t), "bigquery.tables.delete")}, true, d.managed, md, "baseline", "", nil)
}

// ---------------------------------------------------------------- jobs

// bqJobID is a job id: bquxjob_<hex>_<hex> for the console, scheduled_query_<uuid> otherwise.
func bqJobID(c *sdk.Ctx, a actor) string {
	if a.console {
		return "bquxjob_" + c.Hex(7) + "_" + c.Hex(11)
	}
	return "scheduled_query_" + c.Hex(8) + "-0000-" + c.Hex(4) + "-" + c.Hex(4) + "-" + c.Hex(12)
}

// bqJob is the completion entry of one job (JobChange RUNNING to DONE) at ts, the job's endTime: an InsertJob
// Data Access entry on bigquery_project. src is the table the job reads.
func bqJob(c *sdk.Ctx, ts float64, a actor, d bqDS, src string, cfg *auditpb.BigQueryAuditMetadata_JobConfig,
	stats *auditpb.BigQueryAuditMetadata_JobStats, runSeconds float64, scenario, inc string) sdk.Ev {
	rn := "projects/" + d.project + "/jobs/" + bqJobID(c, a)
	stats.CreateTime = timestamppb.New(sdk.FromEpoch(ts - runSeconds))
	stats.StartTime = stats.CreateTime
	stats.EndTime = timestamppb.New(sdk.FromEpoch(ts))
	md := bqMeta(&auditpb.BigQueryAuditMetadata{Event: &auditpb.BigQueryAuditMetadata_JobChange_{
		JobChange: &auditpb.BigQueryAuditMetadata_JobChange{Before: auditpb.BigQueryAuditMetadata_RUNNING, After: auditpb.BigQueryAuditMetadata_DONE,
			Job: &auditpb.BigQueryAuditMetadata_Job{JobName: rn, JobConfig: cfg,
				JobStatus: &auditpb.BigQueryAuditMetadata_JobStatus{JobState: auditpb.BigQueryAuditMetadata_DONE}, JobStats: stats}}}}, nil)
	authz := []*auditpb.AuthorizationInfo{bqAuthz("projects/"+d.project, "bigquery.jobs.create"), bqAuthz(src, "bigquery.tables.getData")}
	return bqEntry(c, ts, a, d.project, bqInsertJob, rn, bqProjectRType, map[string]string{"location": c.World.GCP.BigQuery.Location},
		authz, false, false, md, scenario, inc, nil)
}

// bqQueryJob is a SELECT over table t of d, into an anonymous result table.
func bqQueryJob(c *sdk.Ctx, ts float64, a actor, d bqDS, t, scenario, inc string) sdk.Ev {
	j := c.World.GCP.BigQuery.Jobs
	run := cadence.Gap(c, j.RunSeconds)
	processed := int64(cadence.Gap(c, j.QueryBytes))
	const mib, minBilled = 1 << 20, 10 << 20 // on-demand billing rounds up to 1 MiB, at least 10 MiB per table read
	billed := max((processed+mib-1)/mib*mib, minBilled)
	q := sdk.Pick(c, []string{
		"SELECT * FROM %s WHERE DATE(event_time) = CURRENT_DATE()",
		"SELECT COUNT(*) AS n FROM %s",
		"SELECT id, event_time FROM %s ORDER BY event_time DESC LIMIT 1000",
	})
	cfg := &auditpb.BigQueryAuditMetadata_JobConfig{Type: auditpb.BigQueryAuditMetadata_JobConfig_QUERY,
		Config: &auditpb.BigQueryAuditMetadata_JobConfig_QueryConfig{QueryConfig: &auditpb.BigQueryAuditMetadata_JobConfig_Query{
			Query:             strings.Replace(q, "%s", d.sql(t), 1),
			DestinationTable:  "projects/" + d.project + "/datasets/_" + c.Hex(40) + "/tables/anon" + c.Hex(40),
			CreateDisposition: auditpb.BigQueryAuditMetadata_CREATE_IF_NEEDED, WriteDisposition: auditpb.BigQueryAuditMetadata_WRITE_TRUNCATE,
			Priority:      auditpb.BigQueryAuditMetadata_JobConfig_Query_QUERY_INTERACTIVE,
			StatementType: auditpb.BigQueryAuditMetadata_SELECT}}}
	stats := &auditpb.BigQueryAuditMetadata_JobStats{TotalSlotMs: processed/mib + int64(run*1000),
		Extended: &auditpb.BigQueryAuditMetadata_JobStats_QueryStats{QueryStats: &auditpb.BigQueryAuditMetadata_JobStats_Query{
			TotalProcessedBytes: processed, TotalBilledBytes: billed, BillingTier: 1, ReferencedTables: []string{d.table(t)},
			OutputRowCount: processed / (64 << 10)}}}
	return bqJob(c, ts, a, d, d.table(t), cfg, stats, run, scenario, inc)
}

// bqExtractJob exports table t of d to bucket: an EXPORT job with one wildcard URI (BigQuery requires one for more
// than 1 GB), reading size bytes.
func bqExtractJob(c *sdk.Ctx, ts float64, a actor, d bqDS, t, bucket string, size int64, scenario, inc string) sdk.Ev {
	run := cadence.Gap(c, c.World.GCP.BigQuery.Jobs.RunSeconds)
	uri := "gs://" + bucket + "/bigquery/" + d.name + "/" + t + "/" + sdk.ISO(ts, false)[:10] + "/part-*.avro"
	cfg := &auditpb.BigQueryAuditMetadata_JobConfig{Type: auditpb.BigQueryAuditMetadata_JobConfig_EXPORT,
		Config: &auditpb.BigQueryAuditMetadata_JobConfig_ExtractConfig{ExtractConfig: &auditpb.BigQueryAuditMetadata_JobConfig_Extract{
			DestinationUris: []string{uri},
			Source:          &auditpb.BigQueryAuditMetadata_JobConfig_Extract_SourceTable{SourceTable: d.table(t)}}}}
	stats := &auditpb.BigQueryAuditMetadata_JobStats{TotalSlotMs: size/(1<<20) + int64(run*1000),
		Extended: &auditpb.BigQueryAuditMetadata_JobStats_ExtractStats{ExtractStats: &auditpb.BigQueryAuditMetadata_JobStats_Extract{TotalInputBytes: size}}}
	return bqJob(c, ts, a, d, d.table(t), cfg, stats, run, scenario, inc)
}

// ---------------------------------------------------------------- baseline

// bqBaselineJob is a routine job in project: a scheduled query, or an analyst's query in the console
// (gcp.bigquery.jobs.callers); now and then, in prod, an extract to the company's own export bucket.
func bqBaselineJob(c *sdk.Ctx, ts float64, project string) sdk.Ev {
	bq := c.World.GCP.BigQuery
	j := bq.Jobs
	d := sdk.Pick(c, bqDatasetsIn(c.World, project))
	t := sdk.Pick(c, d.tables)
	a := workloadActor(project, j.Scheduler)
	if sdk.Choose(c, j.Callers.Scheduled, j.Callers.People) == 1 {
		p := sdk.PersonAt(c, ts)
		a = personActor(p, true, sdk.HomeIP(c, p, ts))
	}
	if project == prod(c) && c.Float() < j.ExtractShare {
		return bqExtractJob(c, ts, a, d, t, bq.ExportBucket, int64(cadence.Gap(c, j.ExtractBytes)), "baseline", "")
	}
	return bqQueryJob(c, ts, a, d, t, "baseline", "")
}

// bqSpecs are the planned BigQuery sequences (gcp.bigquery), none without the section.
func bqSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	bq := w.GCP.BigQuery
	if bq == nil {
		return nil
	}
	return []cadence.Spec{
		{Kind: "bigquery.dataset_update", Rate: bq.DatasetUpdate.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if len(bqManaged(w, project)) == 0 {
				return nil // Terraform manages no dataset in the project
			}
			return &cadence.Seq{Next: func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
				return datasetPatch(c, ts, ciActor(c, project, nil), sdk.Pick(c, bqManaged(c.World, project))), 0, true
			}}
		}},
		{Kind: "bigquery.access_grant", Rate: bq.AccessGrant.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if len(bqManaged(w, project)) == 0 {
				return nil
			}
			return &cadence.Seq{Next: bqAccessGrant(project)}
		}},
		{Kind: "bigquery.ephemeral_dataset", Rate: bq.EphemeralDataset.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: bqEphemeral(pickProject(r), 3600*between(r, bq.EphemeralDataset.KeepHours))}
		}},
		{Kind: "lookalikes.bq_partner_share", Rate: bq.PartnerShare.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("bq_partner_share", bqPartnerShare(w.GCPProd, 3600*between(r, bq.PartnerShare.KeepHours)))}
		}},
		{Kind: "lookalikes.bq_scheduled_export", Rate: bq.ScheduledExport.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("bq_scheduled_export", bqScheduledExport(w.GCPProd))}
		}},
	}
}

// bqAccessGrant is Terraform in CI granting a team group dataViewer on a managed dataset of project, or on one of
// its tables (gcp.bigquery.access_grant.table_share). With gcp.writes.repeat_identical false it grants a group
// the resource does not have yet, and once every group has access it revokes one instead.
func bqAccessGrant(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		g := c.World.GCP.BigQuery.AccessGrant
		d := sdk.Pick(c, bqManaged(c.World, project))
		t, rn := "", d.rn()
		if c.Float() < g.TableShare {
			t = sdk.Pick(c, d.tables)
			rn = d.table(t)
		}
		domain := c.World.ActivePeople[0].Domain
		var all, fresh []string
		for _, gr := range g.Groups {
			m := "group:" + gr + "@" + domain
			all = append(all, m)
			if !slices.Contains(bqStateOf(c, rn).members, m) {
				fresh = append(fresh, m)
			}
		}
		a := ciActor(c, project, nil)
		switch {
		case c.World.GCP.Writes.RepeatIdentical:
			return bqGrant(c, ts, a, d, t, sdk.Pick(c, all), true), 0, true
		case len(fresh) == 0:
			return bqGrant(c, ts, a, d, t, sdk.Pick(c, all), false), 0, true
		}
		return bqGrant(c, ts, a, d, t, sdk.Pick(c, fresh), true), 0, true
	}
}

// bqEphemeral is a short-lived dataset Terraform in CI creates in project and destroys again: the apply (after the
// token exchange, as every CI run) creates the dataset and its tables; the destroy, keep_hours later, deletes the
// tables in reverse order, then the dataset. keep (seconds) is drawn when the sequence is planned, so how many
// destroys fall inside the window does not depend on -n.
func bqEphemeral(project string, keep float64) cadence.Next {
	var a actor
	var rp sdk.CIRepo
	var d bqDS
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		e := c.World.GCP.BigQuery.EphemeralDataset
		step++
		if step == 1 {
			d = bqDS{project, e.Prefix + c.Hex(6), slices.Clone(e.Tables), true}
		}
		n := len(d.tables)
		gap := cadence.Gap(c, e.GapSeconds)
		switch {
		case step == 1 || step == n+4: // each pipeline run starts with the token exchange (changes.go, deploy)
			rp = sdk.Pick(c, c.World.CIRepos)
			a = ciActor(c, project, &rp)
			return exchangeToken(c, ts, a, project, rp, "baseline", ""), gap, false
		case step == 2 || step == n+5:
			return accessToken(c, ts, federatedActor(a, wifPrincipal(c, project, rp)), deploySA(project), "baseline", ""), gap, false
		case step == 3:
			return datasetInsert(c, ts, a, d), gap, false
		case step == n+3:
			return tableInsert(c, ts, a, d, d.tables[n-1]), keep, false
		case step < n+3:
			return tableInsert(c, ts, a, d, d.tables[step-4]), gap, false
		case step <= 2*n+5:
			return tableDelete(c, ts, a, d, d.tables[2*n+5-step]), gap, false
		}
		return datasetDelete(c, ts, a, d), 0, true
	}
}

// bqPartnerShare is the lookalike of gcp_bigquery_dataset_public: a person shares the partner dataset with the
// partner's group from the console (an access entry added), and keep_hours later a person removes it. The
// attack adds allAuthenticatedUsers or allUsers instead. keep (seconds) is drawn when the sequence is planned.
func bqPartnerShare(project string, keep float64) cadence.Next {
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		ps := c.World.GCP.BigQuery.PartnerShare
		var d bqDS
		for _, x := range bqDatasetsIn(c.World, project) {
			if x.name == ps.Dataset {
				d = x
			}
		}
		x := bqAccess{"groupByEmail", ps.Group}
		// Add when the group has no entry, remove when it has one: a write always changes the acl, even when two
		// shares overlap.
		add := !slices.Contains(bqStateOf(c, d.rn()).members, x.member())
		p := sdk.PersonAt(c, ts)
		e := datasetAccess(c, ts, personActor(p, true, sdk.HomeIP(c, p, ts)), d, x, add, "baseline", "", nil)
		step++
		if step == 1 {
			return e, keep, false
		}
		return e, 0, true
	}
}

// bqScheduledExport is the lookalike of gcp_bigquery_extract_external: the scheduler's service account exports a
// large prod table to the company's own export bucket.
func bqScheduledExport(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		bq := c.World.GCP.BigQuery
		d := sdk.Pick(c, bqDatasetsIn(c.World, project))
		return bqExtractJob(c, ts, workloadActor(project, bq.Jobs.Scheduler), d, sdk.Pick(c, d.tables), bq.ExportBucket,
			int64(cadence.Gap(c, bq.ScheduledExport.Bytes)), "baseline", ""), 0, true
	}
}

// ---------------------------------------------------------------- scenarios

const (
	scBQPublic  = "gcp_bigquery_dataset_public"
	scBQExtract = "gcp_bigquery_extract_external"
)

// bqScenarios are the planted BigQuery scenarios; without gcp.bigquery they plant nothing.
func bqScenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: scBQPublic, Source: Kind, Summary: "A person shares a prod BigQuery dataset with allAuthenticatedUsers or allUsers from the console (UpdateDataset, an access entry added). When the dataset is Terraform-managed, the change is also unplanned.",
			Detections: []string{"gcp_bigquery_dataset_public"}, Attack: "T1537", MaxSpan: sdk.Span(0), Gen: genBQPublic, Class: sdk.ClassAttack},
		{Name: scBQExtract, Source: Kind, Summary: "A person, from an unfamiliar network, exports a large prod BigQuery table to a Cloud Storage bucket outside the company (an extract job, a Data Access entry).",
			Detections: []string{"gcp_bigquery_extract_external"}, Attack: "T1537", MaxSpan: sdk.Span(0), Gen: genBQExtract, Class: sdk.ClassAttack},
	}
}

// bqTarget is the prod dataset a scenario acts on, among those keep accepts: a Terraform-managed one when there is
// one, so a change is also unplanned drift.
func bqTarget(c *sdk.Ctx, keep func(bqDS) bool) (bqDS, bool) {
	drop := func(d bqDS) bool { return !keep(d) }
	ds := slices.DeleteFunc(bqManaged(c.World, prod(c)), drop)
	if len(ds) == 0 {
		ds = slices.DeleteFunc(bqDatasetsIn(c.World, prod(c)), drop)
	}
	if len(ds) == 0 {
		return bqDS{}, false
	}
	return sdk.Pick(c, ds), true
}

// genBQPublic: a person adds allAuthenticatedUsers (specialGroup) or allUsers (iamMember) to a prod dataset from
// the console.
func genBQPublic(c *sdk.Ctx, sl sdk.Slot, _ sdk.Handles) []sdk.Ev {
	if c.World.GCP == nil || c.World.GCP.BigQuery == nil {
		return nil
	}
	x := bqAccess{"specialGroup", "allAuthenticatedUsers"}
	if c.Float() < c.World.GCP.BigQuery.PublicDataset.AllUsersShare {
		x = bqAccess{"iamMember", "allUsers"}
	}
	// A dataset that already has the entry is skipped: a second share would change nothing.
	d, ok := bqTarget(c, func(d bqDS) bool { return !slices.Contains(bqStateOf(c, d.rn()).members, x.member()) })
	if !ok {
		return nil
	}
	dets := []string{"gcp_bigquery_dataset_public"}
	if d.managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, sl.At), true)
	return []sdk.Ev{datasetAccess(c, sl.At, a, d, x, true, scBQPublic, sl.Incident, dets)}
}

// genBQExtract: a person on an unfamiliar network exports a large prod table to a bucket of another project. The
// entry is a read (no write, no timeline truth); the detection is on the read by design: the read is the attack.
func genBQExtract(c *sdk.Ctx, sl sdk.Slot, _ sdk.Handles) []sdk.Ev {
	if c.World.GCP == nil || c.World.GCP.BigQuery == nil {
		return nil
	}
	d, ok := bqTarget(c, func(bqDS) bool { return true })
	if !ok {
		return nil
	}
	x := c.World.GCP.BigQuery.ExfilExtract
	a := personActor(sdk.PickPresent(c, c.World.ActivePeople, sl.At), true, c.IPIn(c.World.Net.Unfamiliar))
	e := bqExtractJob(c, sl.At, a, d, sdk.Pick(c, d.tables), x.Bucket, int64(cadence.Gap(c, x.Bytes)), scBQExtract, sl.Incident)
	e.Label.Detections = []string{"gcp_bigquery_extract_external"}
	return []sdk.Ev{e}
}

// ---------------------------------------------------------------- truth

// bqPaths are the changed paths a BigQuery write states in its metadata: bindings (bindingDeltas) and access
// (accessChanges), each with its op; the labels of a dataset's creation or label update; a new table's schema.
func bqPaths(x call) []sdk.ChangePath {
	f := x.metadata.GetFields()
	var out []sdk.ChangePath
	for _, ev := range []string{"datasetChange", "tableChange"} {
		e := f[ev].GetStructValue()
		if e == nil {
			continue
		}
		for _, k := range []struct{ key, path string }{{"bindingDeltas", "bindings"}, {"accessChanges", "access"}} {
			for _, v := range e.GetFields()[k.key].GetListValue().GetValues() {
				out = append(out, sdk.ChangePath{Path: k.path, Op: deltaOp(v.GetStructValue().GetFields()["action"].GetStringValue() == "REMOVE"), Known: true})
			}
		}
		if len(out) == 0 && e.GetFields()["dataset"].GetStructValue().GetFields()["datasetInfo"].GetStructValue().GetFields()["labels"] != nil {
			out = append(out, sdk.ChangePath{Path: "labels", Known: true})
		}
	}
	if f["tableCreation"] != nil {
		out = append(out, sdk.ChangePath{Path: "schema", Known: true})
	}
	if f["datasetCreation"] != nil {
		out = append(out, sdk.ChangePath{Path: "labels", Known: true})
	}
	return out
}

// ---------------------------------------------------------------- catalog

const bqNote = " A BigQueryAuditMetadata entry: the event is in `protoPayload.metadata`."

// bqEventRows are the BigQuery rows of docs/events.md.
var bqEventRows = []sdk.EventRow{
	{ID: bqInsertJob, Doc: sdk.EventDoc{
		When:       "Baseline: scheduled queries as the scheduler service account and analysts' console queries (`gcp.bigquery.jobs`), a few extract jobs to the company's export bucket, and the scheduled large export lookalike (`gcp.bigquery.scheduled_export`). The `gcp_bigquery_extract_external` scenario: an extract to a bucket outside the company. A **Data Access** entry, which BigQuery writes by default; each job here is its completion entry (`metadata.jobChange`, `after` DONE) with `jobConfig` and `jobStats`." + bqNote,
		UI:         "BigQuery Studio → run a query, or table → Export → Export to GCS.",
		Transitive: "An extract writes the table's rows to the `destinationUris` bucket: whoever can read that bucket now has the data, outside BigQuery's own access control.",
	}},
	{ID: bqInsertDataset, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates a short-lived dataset (`gcp.bigquery.ephemeral_dataset`). Admin Activity entry (always on); `metadata.datasetCreation`, reason CREATE." + bqNote,
		UI:         "BigQuery Studio → project → Create dataset.",
		Transitive: "Who can read the new dataset follows the project's roles until access is granted on the dataset itself.",
	}},
	{ID: bqPatchDataset, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI updates a managed dataset's labels (`gcp.bigquery.dataset_update`). Admin Activity entry (always on); `metadata.datasetChange`, reason UPDATE." + bqNote,
		UI:         "BigQuery Studio → dataset → Edit details.",
		Transitive: "None beyond the dataset's own metadata.",
	}},
	{ID: bqUpdateDataset, Doc: sdk.EventDoc{
		When:       "The `gcp_bigquery_dataset_public` scenario: an access entry for allAuthenticatedUsers or allUsers. Baseline lookalike: a person shares the partner dataset with the partner's group and later removes the entry (`gcp.bigquery.partner_share`). Admin Activity entry (always on); the added or removed entry is in `metadata.datasetChange.accessChanges`." + bqNote,
		UI:         "BigQuery Studio → dataset → Sharing → Permissions → Add principal.",
		Transitive: "Every table and view in the dataset is readable by the new member at once: with allAuthenticatedUsers, by anyone signed in to a Google account.",
	}},
	{ID: bqDeleteDataset, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI destroys the short-lived dataset after its tables. Admin Activity entry (always on); `metadata.datasetDeletion`, reason DELETE." + bqNote,
		UI:         "BigQuery Studio → dataset → Delete.",
		Transitive: "A dataset deleted with its contents writes no entry per table (the BigQuery audit logs reference).",
	}},
	{ID: bqInsertTable, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates the tables of the short-lived dataset. Admin Activity entry (always on); `metadata.tableCreation`, reason TABLE_INSERT_REQUEST, with the schema." + bqNote,
		UI:         "BigQuery Studio → dataset → Create table.",
		Transitive: "The table inherits the dataset's access.",
	}},
	{ID: bqDeleteTable, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI deletes the short-lived dataset's tables. Admin Activity entry (always on); `metadata.tableDeletion`, reason TABLE_DELETE_REQUEST." + bqNote,
		UI:         "BigQuery Studio → table → Delete.",
		Transitive: "Views over the table start failing.",
	}},
	{ID: bqSetIam, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI grants a team group `roles/bigquery.dataViewer` on a managed dataset or table (`gcp.bigquery.access_grant`). Admin Activity entry (always on); `metadata.datasetChange` or `tableChange`, reason SET_IAM_POLICY, the binding in `bindingDeltas`." + bqNote,
		UI:         "BigQuery Studio → dataset or table → Share → Manage permissions.",
		Transitive: "The member can read the dataset's or table's data at once.",
	}},
}

// between is a value of x drawn with the planner's r, uniform in [min, max].
func between(r *rand.Rand, x cfg.Range) float64 { return x.Min + r.Float64()*(x.Max-x.Min) }
