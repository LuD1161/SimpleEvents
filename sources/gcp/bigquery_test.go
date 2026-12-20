package gcp

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// ownReaders: Secret Manager and BigQuery entries follow their own readers and rates (secretmanager_test.go,
// bigquery_test.go), not the shared read mix, deploys and hand changes.
func ownReaders(p map[string]any) bool {
	return p["serviceName"] == secretService || p["serviceName"] == bqService || p["serviceName"] == kmsService
}

// bqEntries is eight weeks of baseline and both BigQuery scenarios, BigQuery entries only.
func bqEntries(t *testing.T, w *sdk.World) []sdk.Ev {
	t.Helper()
	c := sdk.NewCtx(41, w)
	evs := weeks(c, 20000, 240)
	for _, name := range []string{scBQPublic, scBQExtract} {
		sc, _ := sdk.ScenarioByName(name)
		evs = append(evs, sdk.GenerateIncident(c, sc, ts0, name+"-1")...)
	}
	var out []sdk.Ev
	for _, e := range evs {
		if payload(t, e)["serviceName"] == bqService {
			out = append(out, e)
		}
	}
	return out
}

// Every BigQuery entry has the documented shape: its method's log, monitored resource and permission, the
// BigQueryAuditMetadata event its method writes, no request or response, a timeline truth row for each write and
// none for a job; the vendor-typed check and the BigQuery sanity rule accept it.
func TestBigQueryRecordShapes(t *testing.T) {
	t.Parallel()
	want := map[string]struct{ perm, log, rtype, event string }{
		bqInsertJob:     {"bigquery.jobs.create", "data_access", bqProjectRType, "jobChange"},
		bqInsertDataset: {"bigquery.datasets.create", "activity", bqDatasetRType, "datasetCreation"},
		bqPatchDataset:  {"bigquery.datasets.update", "activity", bqDatasetRType, "datasetChange"},
		bqUpdateDataset: {"bigquery.datasets.update", "activity", bqDatasetRType, "datasetChange"},
		bqDeleteDataset: {"bigquery.datasets.delete", "activity", bqDatasetRType, "datasetDeletion"},
		bqInsertTable:   {"bigquery.tables.create", "activity", bqDatasetRType, "tableCreation"},
		bqDeleteTable:   {"bigquery.tables.delete", "activity", bqDatasetRType, "tableDeletion"},
		bqSetIam:        {"", "activity", bqDatasetRType, ""},
	}
	rule := gcpRuleMap(t)["gcp.bigquery_metadata"]
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400*400, false)
	seen := map[string]int{}
	extracts := 0
	for _, e := range bqEntries(t, worldWith(nil)) {
		p := payload(t, e)
		rec := e.Record.(map[string]any)
		m := p["methodName"].(string)
		w, ok := want[m]
		if !ok {
			t.Fatalf("unexpected method %s", m)
		}
		seen[m]++
		if get(rec, "resource.type") != w.rtype || !strings.HasSuffix(rec["logName"].(string), "%2F"+w.log) ||
			get(p, "metadata.@type") != bqMetaType || p["request"] != nil || p["response"] != nil || p["serviceData"] != nil {
			t.Fatalf("%s: %v %v %v", m, rec["logName"], get(rec, "resource"), p)
		}
		if w.perm != "" && get(p, "authorizationInfo.0.permission") != w.perm {
			t.Fatalf("%s: permission %v", m, get(p, "authorizationInfo.0.permission"))
		}
		if w.event != "" && get(p, "metadata."+w.event) == nil {
			t.Fatalf("%s: no metadata.%s", m, w.event)
		}
		write := m != bqInsertJob
		if *e.Label.Write != write || (write && len(e.Changes) != 1) || (!write && len(e.Changes) != 0) {
			t.Fatalf("%s: write %v, %d truth rows", m, *e.Label.Write, len(e.Changes))
		}
		if write {
			ch := e.Changes[0]
			if ch.SourceAction != m || ch.Subject != p["resourceName"] || ch.Action != methodChanges[m].action {
				t.Fatalf("%s truth: %+v", m, ch)
			}
			if ch.Action == "update" && (len(ch.Paths) == 0 || !ch.Paths[0].Known) {
				t.Fatalf("%s truth paths: %+v", m, ch.Paths)
			}
			if methodChanges[m].parent && (len(ch.Related) != 1 || strings.Contains(ch.Related[0], "/tables/")) {
				t.Fatalf("%s: a table's truth row names its dataset: %+v", m, ch.Related)
			}
		} else {
			if get(p, "metadata.jobChange.after") != "DONE" || get(p, "authorizationInfo.1.permission") != "bigquery.tables.getData" ||
				get(rec, "resource.labels.location") != "US" {
				t.Fatalf("job: %v", p)
			}
			if get(p, "metadata.jobChange.job.jobConfig.type") == "EXPORT" {
				extracts++
			}
		}
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range conformance.GCP(b) {
			t.Fatalf("%s: %s\n%s", v.Check, v.Detail, b)
		}
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		if msgs := rule.Event(x, r); len(msgs) != 0 {
			t.Fatalf("%s: %v", m, msgs)
		}
	}
	for m := range want {
		if seen[m] == 0 {
			t.Errorf("%s never emitted", m)
		}
	}
	if extracts == 0 || extracts*5 > seen[bqInsertJob] {
		t.Errorf("%d extracts of %d jobs", extracts, seen[bqInsertJob])
	}
}

// The planned writes keep each dataset's story straight: a short-lived dataset is created, gets its tables, loses
// them in reverse order and is deleted; a grant never repeats a member; the partner share adds, then removes.
func TestBigQueryPlannedWrites(t *testing.T) {
	t.Parallel()
	w := worldWith(nil)
	steps := map[string][]string{}
	members := map[string][]string{}
	partner := 0
	for _, e := range bqEntries(t, w) {
		p := payload(t, e)
		rn, m := p["resourceName"].(string), p["methodName"].(string)
		l := e.Label
		if m == bqInsertJob {
			dest, _ := get(p, "metadata.jobChange.job.jobConfig.extractConfig.destinationUris.0").(string)
			if dest != "" && l.Scenario == "baseline" && !strings.HasPrefix(dest, "gs://"+w.GCP.BigQuery.ExportBucket+"/") {
				t.Fatalf("baseline extract to %s", dest)
			}
			continue
		}
		if l.Scenario != "baseline" {
			continue
		}
		ds := rn
		if i := strings.Index(rn, "/tables/"); i > 0 {
			ds = rn[:i]
		}
		if strings.Contains(ds, "/datasets/"+w.GCP.BigQuery.EphemeralDataset.Prefix) {
			steps[ds] = append(steps[ds], m[strings.LastIndexByte(m, '.')+1:])
		}
		switch m {
		case bqSetIam:
			delta, _ := get(p, "metadata.datasetChange.bindingDeltas.0").(map[string]any)
			if delta == nil {
				delta = get(p, "metadata.tableChange.bindingDeltas.0").(map[string]any)
			}
			mem := delta["member"].(string)
			if has := slices.Contains(members[rn], mem); has == (delta["action"] == "ADD") {
				t.Fatalf("%v of %s on %s changes nothing", delta["action"], mem, rn)
			}
			if delta["action"] == "ADD" {
				members[rn] = append(members[rn], mem)
			} else {
				members[rn] = slices.DeleteFunc(members[rn], func(m string) bool { return m == mem })
			}
			if l.Attribution.Kind != "repo" || !*l.PlannedInCode {
				t.Fatalf("grant label %+v", l)
			}
		case bqUpdateDataset:
			partner++
			if l.Lookalike != "bq_partner_share" || get(p, "metadata.datasetChange.accessChanges.0.access.groupByEmail") != w.GCP.BigQuery.PartnerShare.Group ||
				!l.Clickops || *l.PlannedInCode {
				t.Fatalf("partner share %v %+v", p, l)
			}
		}
	}
	want := []string{"InsertDataset", "InsertTable", "InsertTable", "DeleteTable", "DeleteTable", "DeleteDataset"}
	full := 0
	for ds, s := range steps {
		if len(s) == len(want) {
			full++
			if !slices.Equal(s, want) {
				t.Fatalf("%s: %v", ds, s)
			}
		}
	}
	if full == 0 || partner == 0 || len(members) == 0 {
		t.Fatalf("ephemeral %d, partner %d, grants %d", full, partner, len(members))
	}
}

// TestBigQueryScenarioRecords pins both scenarios: who acts, on what, and the labels.
func TestBigQueryScenarioRecords(t *testing.T) {
	t.Parallel()
	w := worldWith(nil)
	c := sdk.NewCtx(12, w)
	pub, _ := sdk.ScenarioByName(scBQPublic)
	ext, _ := sdk.ScenarioByName(scBQExtract)
	for i := range 4 {
		evs := sdk.GenerateIncident(c, pub, ts0, scBQPublic+"-1")
		p, l := payload(t, evs[0]), evs[0].Label
		ac := get(p, "metadata.datasetChange.accessChanges.0").(map[string]any)
		member := get(ac, "access.specialGroup")
		if member == nil {
			member = get(ac, "access.iamMember")
		}
		if len(evs) != 1 || p["methodName"] != bqUpdateDataset || ac["action"] != "ADD" ||
			(member != "allAuthenticatedUsers" && member != "allUsers") || !l.Clickops || *l.PlannedInCode ||
			l.Detections[0] != "gcp_bigquery_dataset_public" || !slices.Contains(l.Detections, "unplanned_change_managed_resource") ||
			len(evs[0].Changes) != 1 || evs[0].Changes[0].Paths[0].Path != "access" || evs[0].Changes[0].Paths[0].Op != "add" {
			t.Fatalf("public %d: %v %+v %+v", i, p, l, evs[0].Changes)
		}
		evs = sdk.GenerateIncident(c, ext, ts0, scBQExtract+"-1")
		p, l = payload(t, evs[0]), evs[0].Label
		ip, err := netip.ParseAddr(get(p, "requestMetadata.callerIp").(string))
		dest := get(p, "metadata.jobChange.job.jobConfig.extractConfig.destinationUris.0").(string)
		size, _ := get(p, "metadata.jobChange.job.jobStats.extractStats.totalInputBytes").(string)
		if len(evs) != 1 || err != nil || !w.Net.Unfamiliar.Contains(ip) || *l.Write || len(evs[0].Changes) != 0 ||
			!strings.HasPrefix(dest, "gs://"+w.GCP.BigQuery.ExfilExtract.Bucket+"/") || size == "" ||
			!slices.Equal(l.Detections, []string{"gcp_bigquery_extract_external"}) || l.Attribution.Kind != "person" {
			t.Fatalf("extract %d: %v %+v", i, p, l)
		}
	}
	if pub.Attack != "T1537" || ext.Attack != "T1537" || pub.Class != sdk.ClassAttack {
		t.Fatalf("scenario metadata %+v %+v", pub, ext)
	}
}

// Without gcp.bigquery the source emits no BigQuery entry and the scenarios plant nothing.
func TestBigQueryOptional(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) {
		c.GCP.BigQuery = nil
		c.GCP.Baseline.Reads = slices.DeleteFunc(c.GCP.Baseline.Reads, func(r cfg.Weighted) bool { return r.Call == bqInsertJob })
	})
	if n := len(bqEntries(t, w)); n != 0 {
		t.Fatalf("%d BigQuery entries without the section", n)
	}
}

// The BigQuery sanity rule and the conformance check reject the mistakes they exist for.
func TestBigQueryChecksReject(t *testing.T) {
	t.Parallel()
	rule := gcpRuleMap(t)["gcp.bigquery_metadata"]
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400*400, false)
	recs := map[string]map[string]any{}
	for _, e := range bqEntries(t, worldWith(nil)) {
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		k := get(r.M, "protoPayload.methodName").(string)
		if get(r.M, "protoPayload.metadata.datasetChange.accessChanges") != nil {
			k = "access"
		}
		recs[k] = r.M
	}
	clone := func(m map[string]any) map[string]any {
		b, _ := json.Marshal(m)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	meta := func(m map[string]any) map[string]any { return get(m, "protoPayload.metadata").(map[string]any) }
	for i, b := range []struct {
		key  string
		edit func(m map[string]any)
	}{
		{bqInsertDataset, func(m map[string]any) {
			meta(m)["@type"] = "type.googleapis.com/google.cloud.bigquery.logging.v1.AuditData"
		}},
		{bqInsertDataset, func(m map[string]any) {
			m["resource"].(map[string]any)["labels"].(map[string]any)["dataset_id"] = "other"
		}},
		{bqInsertTable, func(m map[string]any) {
			get(m, "protoPayload.metadata.tableCreation.table").(map[string]any)["tableName"] = "projects/p/datasets/d/tables/t"
		}},
		{bqInsertJob, func(m map[string]any) { delete(m["resource"].(map[string]any)["labels"].(map[string]any), "location") }},
		{bqDeleteTable, func(m map[string]any) {
			meta(m)["datasetDeletion"] = meta(m)["tableDeletion"]
			delete(meta(m), "tableDeletion")
		}},
		{bqInsertJob, func(m map[string]any) { m["protoPayload"].(map[string]any)["serviceData"] = map[string]any{} }},
	} {
		m := clone(recs[b.key])
		b.edit(m)
		if msgs := rule.Event(x, &sanity.Rec{M: m}); len(msgs) == 0 {
			t.Errorf("rule case %d (%s): bad record accepted", i, b.key)
		}
	}
	for i, edit := range []func(m map[string]any){
		func(m map[string]any) { get(m, "access").(map[string]any)["role"] = 7 },
		func(m map[string]any) { m["action"] = "GRANT" },
		func(m map[string]any) { m["unknown"] = true },
		func(m map[string]any) { get(m, "access").(map[string]any)["userByEmail"] = "a@example.com" },
	} {
		m := clone(recs["access"])
		edit(get(m, "protoPayload.metadata.datasetChange.accessChanges.0").(map[string]any))
		b, _ := json.Marshal(m)
		if len(conformance.GCP(b)) == 0 {
			t.Errorf("conformance case %d: bad accessChanges accepted", i)
		}
	}
	m := clone(recs[bqInsertJob])
	get(m, "protoPayload.metadata.jobChange.job").(map[string]any)["jobColor"] = "blue"
	if b, _ := json.Marshal(m); len(conformance.GCP(b)) == 0 {
		t.Error("conformance: unknown job field accepted")
	}
}
