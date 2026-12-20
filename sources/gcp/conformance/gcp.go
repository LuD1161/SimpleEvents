// Package conformance holds the strict, vendor-typed check for gcp records, registered with sdk/conformance
// under the source's event kind. Only tests and the evaluation harness import it, so the vendor types it uses
// stay out of the generator binary.
package conformance

import (
	logpb "cloud.google.com/go/logging/apiv2/loggingpb"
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
	return GKERequest(line)
}
