package conformance_test

import (
	"encoding/json"
	"testing"

	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// auditLine is a minimal LogEntry with an AuditLog payload holding pp's fields, built from synthetic values only.
func auditLine(t *testing.T, pp map[string]any) []byte {
	t.Helper()
	p := map[string]any{"@type": "type.googleapis.com/google.cloud.audit.AuditLog"}
	for k, v := range pp {
		p[k] = v
	}
	b, err := json.Marshal(map[string]any{
		"logName":      "projects/example-prod-111111/logs/cloudaudit.googleapis.com%2Factivity",
		"timestamp":    "2026-11-01T10:00:00Z",
		"protoPayload": p,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestServerlessRequest: the Cloud Run Service, the Cloud Functions Function and either API's SetIamPolicy policy
// are decoded strictly; an invented field in any of them is reported, and the well-formed bodies pass.
func TestServerlessRequest(t *testing.T) {
	policy := map[string]any{"bindings": []any{map[string]any{"role": "roles/run.invoker", "members": []any{"user:dev@example.com"}}}}
	cases := []struct {
		name, service, key string
		good               map[string]any
	}{
		{"run service", "run.googleapis.com", "service", map[string]any{"name": "projects/example-prod-111111/locations/us-central1/services/api", "ingress": "INGRESS_TRAFFIC_ALL"}},
		{"run policy", "run.googleapis.com", "policy", policy},
		{"functions function", "cloudfunctions.googleapis.com", "function", map[string]any{"name": "projects/example-prod-111111/locations/us-central1/functions/hook", "environment": "GEN_2"}},
		{"functions policy", "cloudfunctions.googleapis.com", "policy", policy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok := auditLine(t, map[string]any{"serviceName": c.service, "request": map[string]any{c.key: c.good}})
			if v := conformance.GCP(ok); len(v) != 0 {
				t.Fatalf("well-formed %s rejected: %v", c.key, v)
			}
			bad := map[string]any{"notAField": true}
			for k, v := range c.good {
				bad[k] = v
			}
			v := conformance.GCP(auditLine(t, map[string]any{"serviceName": c.service, "request": map[string]any{c.key: bad}}))
			if len(v) != 1 || v[0].Check != "request_body" {
				t.Fatalf("unknown field in %s: %v", c.key, v)
			}
		})
	}
	// A key that belongs to the other API is not checked against this one's types.
	if v := conformance.GCP(auditLine(t, map[string]any{"serviceName": "run.googleapis.com", "request": map[string]any{"function": map[string]any{"x": 1}}})); len(v) != 0 {
		t.Fatalf("Cloud Run entry checked a function key: %v", v)
	}
}

// bqLine is a BigQuery entry whose metadata is md plus the BigQueryAuditMetadata @type.
func bqLine(t *testing.T, md map[string]any) []byte {
	t.Helper()
	m := map[string]any{"@type": "type.googleapis.com/google.cloud.audit.BigQueryAuditMetadata"}
	for k, v := range md {
		m[k] = v
	}
	return auditLine(t, map[string]any{"serviceName": "bigquery.googleapis.com", "metadata": m})
}

// TestBigQueryMetadata: the documented fields the vendor type lacks are checked against the local structs, the
// rest against BigQueryAuditMetadata, and records without BigQuery metadata pass untouched.
func TestBigQueryMetadata(t *testing.T) {
	delta := func(action string) map[string]any {
		return map[string]any{"action": action, "role": "roles/bigquery.dataViewer", "member": "user:dev@example.com"}
	}
	access := func(action string, members map[string]any) map[string]any {
		a := map[string]any{"role": "READER"}
		for k, v := range members {
			a[k] = v
		}
		return map[string]any{"action": action, "access": a}
	}
	pass := map[string]map[string]any{
		"dataset binding delta": {"datasetChange": map[string]any{"bindingDeltas": []any{delta("ADD")}}},
		"table binding delta":   {"tableChange": map[string]any{"bindingDeltas": []any{delta("REMOVE")}, "reason": "SET_IAM_POLICY"}},
		"access change":         {"datasetChange": map[string]any{"accessChanges": []any{access("ADD", map[string]any{"userByEmail": "dev@example.com"})}}},
		"access change view":    {"datasetChange": map[string]any{"accessChanges": []any{access("REMOVE", map[string]any{"view": map[string]any{"tableId": "v"}})}}},
		"dataset change only":   {"datasetChange": map[string]any{"reason": "UPDATE"}},
	}
	for name, md := range pass {
		if v := conformance.BigQuery(bqLine(t, md)); len(v) != 0 {
			t.Errorf("%s rejected: %v", name, v)
		}
	}
	reject := map[string]map[string]any{
		"dataset change not an object": {"datasetChange": "x"},
		"binding delta unknown field":  {"datasetChange": map[string]any{"bindingDeltas": []any{map[string]any{"action": "ADD", "role": "r", "member": "m", "notAField": 1}}}},
		"binding delta bad action":     {"tableChange": map[string]any{"bindingDeltas": []any{delta("GRANT")}}},
		"binding delta no member":      {"datasetChange": map[string]any{"bindingDeltas": []any{map[string]any{"action": "ADD", "role": "r"}}}},
		"access change unknown field":  {"datasetChange": map[string]any{"accessChanges": []any{map[string]any{"action": "ADD", "notAField": 1}}}},
		"access change two members":    {"datasetChange": map[string]any{"accessChanges": []any{access("ADD", map[string]any{"userByEmail": "dev@example.com", "domain": "example.com"})}}},
		"access change no member":      {"datasetChange": map[string]any{"accessChanges": []any{access("ADD", nil)}}},
		"access change bad action":     {"datasetChange": map[string]any{"accessChanges": []any{access("SET", map[string]any{"groupByEmail": "team@example.com"})}}},
		"unknown metadata field":       {"notAField": 1},
		"table reason not in enum":     {"tableChange": map[string]any{"reason": "NOT_A_REASON"}},
	}
	for name, md := range reject {
		v := conformance.BigQuery(bqLine(t, md))
		if len(v) != 1 || v[0].Check != "bigquery_metadata_strict" {
			t.Errorf("%s: %v", name, v)
		}
	}
	other := [][]byte{
		[]byte("not json"),
		auditLine(t, map[string]any{"serviceName": "bigquery.googleapis.com"}),
		auditLine(t, map[string]any{"serviceName": "bigquery.googleapis.com", "metadata": map[string]any{"@type": 7}}),
		auditLine(t, map[string]any{"serviceName": "bigquery.googleapis.com", "metadata": map[string]any{"@type": "type.googleapis.com/other", "x": 1}}),
	}
	for _, line := range other {
		if v := conformance.BigQuery(line); v != nil {
			t.Errorf("non-BigQuery metadata %s checked: %v", line, v)
		}
	}
}

// TestCloudSQLRequest: each Cloud SQL write body is decoded into its sqladmin type and the response into an
// Operation, unknown fields rejected; a body on a method no check knows is reported; other services pass.
func TestCloudSQLRequest(t *testing.T) {
	sql := func(method string, body, resp map[string]any) []byte {
		pp := map[string]any{"serviceName": "cloudsql.googleapis.com", "methodName": method}
		if body != nil {
			pp["request"] = map[string]any{"body": body}
		}
		if resp != nil {
			pp["response"] = resp
		}
		return auditLine(t, pp)
	}
	op := map[string]any{"@type": "type.googleapis.com/google.cloud.sql.v1beta4.Operation", "operationType": "CREATE", "status": "PENDING"}
	pass := map[string][]byte{
		"instance create": sql("cloudsql.instances.create", map[string]any{"name": "db-1", "databaseVersion": "POSTGRES_15"}, op),
		"instance update": sql("cloudsql.instances.update", map[string]any{"settings": map[string]any{"tier": "db-custom-1-3840"}}, nil),
		"user create":     sql("cloudsql.users.create", map[string]any{"name": "app"}, nil),
		"backup create":   sql("cloudsql.backupRuns.create", map[string]any{"description": "manual"}, nil),
		"no body":         sql("cloudsql.instances.delete", nil, op),
	}
	for name, line := range pass {
		if v := conformance.CloudSQLRequest(line); len(v) != 0 {
			t.Errorf("%s rejected: %v", name, v)
		}
	}
	reject := map[string]struct {
		line  []byte
		check string
	}{
		"instance unknown field": {sql("cloudsql.instances.create", map[string]any{"notAField": 1}, nil), "cloudsql_body"},
		"user unknown field":     {sql("cloudsql.users.create", map[string]any{"notAField": 1}, nil), "cloudsql_body"},
		"backup unknown field":   {sql("cloudsql.backupRuns.create", map[string]any{"notAField": 1}, nil), "cloudsql_body"},
		"body on unknown method": {sql("cloudsql.instances.restart", map[string]any{"name": "db-1"}, nil), "cloudsql_body"},
		"response unknown field": {sql("cloudsql.instances.delete", nil, map[string]any{"@type": "x", "notAField": 1}), "cloudsql_response"},
	}
	for name, c := range reject {
		v := conformance.CloudSQLRequest(c.line)
		if len(v) != 1 || v[0].Check != c.check {
			t.Errorf("%s: %v", name, v)
		}
	}
	for _, line := range [][]byte{[]byte("not json"), auditLine(t, map[string]any{"serviceName": "storage.googleapis.com", "request": map[string]any{"body": map[string]any{"x": 1}}})} {
		if v := conformance.CloudSQLRequest(line); v != nil {
			t.Errorf("non-Cloud SQL line checked: %v", v)
		}
	}
}
