// Package conformance holds the strict, vendor-typed check for gcp records, registered with sdk/conformance
// under the source's event kind. Only tests and the evaluation harness import it, so the vendor types it uses
// stay out of the generator binary.
package conformance

import (
	"encoding/json"
	"slices"

	logpb "cloud.google.com/go/logging/apiv2/loggingpb"
	functions "google.golang.org/api/cloudfunctions/v2"
	run "google.golang.org/api/run/v2"
	_ "google.golang.org/genproto/googleapis/cloud/audit" // registers AuditLog so the protoPayload Any is resolved and checked
	_ "google.golang.org/genproto/googleapis/iam/v1/logging"
	_ "google.golang.org/genproto/googleapis/rpc/errdetails" // registers google.rpc.PreconditionFailure, the status detail of a VPC Service Controls denial
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

func init() {
	conformance.Register(conformance.Check{Kind: "gcp.audit", Reference: "cloud.google.com/go/logging/apiv2/loggingpb LogEntry via protojson, DiscardUnknown=false", Fn: GCP})
}

// GCP unmarshals one record into Google's LogEntry protobuf through protojson with unknown fields NOT
// discarded. Because AuditLog and the IAM audit types are registered, the protoPayload is resolved and its
// contents are checked too. There are no allow-list entries. Reference:
// https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry and
// https://cloud.google.com/logging/docs/audit/understanding-audit-logs
func GCP(line []byte) []conformance.Violation {
	var le logpb.LogEntry
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(line, &le); err != nil {
		return []conformance.Violation{{Check: "protojson_strict", Detail: conformance.FirstLine(err.Error())}}
	}
	return slices.Concat(GKERequest(line), serverlessRequest(line), BigQuery(line), CloudSQLRequest(line)) // BigQuery: bigquery.go; Cloud SQL: cloudsql.go
}

// serverlessRequest checks the request body of a Cloud Run or Cloud Functions entry against Google's REST types for
// those APIs, unknown fields rejected: protojson resolves the AuditLog but leaves its request a free Struct. The
// Service (run/v2 GoogleCloudRunV2Service), the Function (cloudfunctions/v2 Function) and a SetIamPolicy's policy
// (GoogleIamV1Policy, Policy) are decoded. References:
// https://cloud.google.com/run/docs/reference/rest/v2/projects.locations.services,
// https://cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions.
func serverlessRequest(line []byte) []conformance.Violation {
	var rec struct {
		ProtoPayload struct {
			ServiceName string                     `json:"serviceName"`
			Request     map[string]json.RawMessage `json:"request"`
		} `json:"protoPayload"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return []conformance.Violation{{Check: "request_body", Detail: err.Error()}}
	}
	targets := map[string]map[string]any{
		"run.googleapis.com":            {"service": &run.GoogleCloudRunV2Service{}, "policy": &run.GoogleIamV1Policy{}},
		"cloudfunctions.googleapis.com": {"function": &functions.Function{}, "policy": &functions.Policy{}},
	}[rec.ProtoPayload.ServiceName]
	var out []conformance.Violation
	for _, k := range []string{"service", "function", "policy"} {
		raw, ok := rec.ProtoPayload.Request[k]
		if v := targets[k]; ok && v != nil {
			if err := conformance.StrictDecode(raw, v); err != nil {
				out = append(out, conformance.Violation{Check: "request_body", Detail: k + ": " + err.Error()})
			}
		}
	}
	return out
}
