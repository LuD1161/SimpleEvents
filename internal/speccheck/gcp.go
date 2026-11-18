package speccheck

import (
	logpb "cloud.google.com/go/logging/apiv2/loggingpb"
	_ "google.golang.org/genproto/googleapis/cloud/audit" // registers AuditLog so the protoPayload Any is resolved and checked
	_ "google.golang.org/genproto/googleapis/iam/v1/logging"
	"google.golang.org/protobuf/encoding/protojson"
)

// GCP unmarshals one record into Google's LogEntry protobuf through protojson with unknown fields NOT
// discarded. Because AuditLog and the IAM audit types are registered, the protoPayload is resolved and its
// contents are checked too. There are no allow-list entries. Reference:
// https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry and
// https://cloud.google.com/logging/docs/audit/understanding-audit-logs
func GCP(line []byte) []Violation {
	var le logpb.LogEntry
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(line, &le); err != nil {
		return []Violation{{"protojson_strict", firstLine(err.Error())}}
	}
	return nil
}
