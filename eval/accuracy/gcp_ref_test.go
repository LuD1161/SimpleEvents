//go:build evalgcp

package accuracy

// GCP records round-trip through Google's own protobuf types: protojson.Unmarshal into LogEntry with unknown
// fields rejected, so a field the vendor does not define fails. This file needs the GCP libraries in go.mod,
// so it is compiled only with -tags evalgcp (run.sh adds the tag when go.mod has them).

import (
	"strings"

	logpb "cloud.google.com/go/logging/apiv2/loggingpb"
	_ "google.golang.org/genproto/googleapis/cloud/audit" // registers AuditLog for the Any payload
	_ "google.golang.org/genproto/googleapis/iam/v1/logging"
	"google.golang.org/protobuf/encoding/protojson"
)

type gcpChecker struct{}

func (gcpChecker) Reference() string {
	return "cloud.google.com/go/logging/apiv2/loggingpb LogEntry via protojson, DiscardUnknown=false"
}

func (gcpChecker) Check(line []byte) []violation {
	var le logpb.LogEntry
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(line, &le); err != nil {
		return []violation{{"protojson_strict", firstLine(err.Error())}}
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
