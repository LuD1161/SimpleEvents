package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

// bqMetaType is the "@type" of protoPayload.metadata on a BigQuery entry
// (https://cloud.google.com/bigquery/docs/reference/auditlogs/migration).
const bqMetaType = "type.googleapis.com/google.cloud.audit.BigQueryAuditMetadata"

// The three fields the BigQueryAuditMetadata reference documents and the vendored Go type predates
// (https://cloud.google.com/bigquery/docs/reference/auditlogs/rest/Shared.Types/BigQueryAuditMetadata): checked
// against these strict local structs; the rest of the metadata against the vendor type.
type bqBindingDelta struct {
	Action    string          `json:"action"`
	Role      string          `json:"role"`
	Member    string          `json:"member"`
	Condition json.RawMessage `json:"condition,omitempty"`
}

type bqAccessChange struct {
	Action string `json:"action"`
	Access struct {
		Role         string          `json:"role"`
		UserByEmail  string          `json:"userByEmail"`
		GroupByEmail string          `json:"groupByEmail"`
		Domain       string          `json:"domain"`
		SpecialGroup string          `json:"specialGroup"`
		IamMember    string          `json:"iamMember"`
		View         json.RawMessage `json:"view"`
		Routine      json.RawMessage `json:"routine"`
		Dataset      json.RawMessage `json:"dataset"`
		Condition    json.RawMessage `json:"condition"`
	} `json:"access"`
}

var bqLocal = []struct{ event, field string }{
	{"datasetChange", "bindingDeltas"}, {"datasetChange", "accessChanges"}, {"tableChange", "bindingDeltas"},
}

// BigQuery checks protoPayload.metadata of a BigQuery entry: the documented fields the vendor type lacks against
// strict local structs, then everything else through protojson into google.cloud.audit.BigQueryAuditMetadata with
// unknown fields not discarded. A record without BigQuery metadata passes.
func BigQuery(line []byte) []conformance.Violation {
	var rec struct {
		ProtoPayload struct {
			Metadata map[string]json.RawMessage `json:"metadata"`
		} `json:"protoPayload"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return nil // the LogEntry check reports malformed records
	}
	md := rec.ProtoPayload.Metadata
	var typ string
	if raw, ok := md["@type"]; !ok || json.Unmarshal(raw, &typ) != nil || typ != bqMetaType {
		return nil
	}
	fail := func(f string, a ...any) []conformance.Violation {
		return []conformance.Violation{{Check: "bigquery_metadata_strict", Detail: conformance.FirstLine(fmt.Sprintf(f, a...))}}
	}
	for _, l := range bqLocal {
		raw, ok := md[l.event]
		if !ok {
			continue
		}
		var ev map[string]json.RawMessage
		if err := json.Unmarshal(raw, &ev); err != nil {
			return fail("%s: %v", l.event, err)
		}
		list, ok := ev[l.field]
		if !ok {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(list))
		dec.DisallowUnknownFields()
		if l.field == "bindingDeltas" {
			var v []bqBindingDelta
			if err := dec.Decode(&v); err != nil {
				return fail("%s.%s: %v", l.event, l.field, err)
			}
			for _, d := range v {
				if (d.Action != "ADD" && d.Action != "REMOVE") || d.Role == "" || d.Member == "" {
					return fail("%s.%s: action %q, role %q, member %q", l.event, l.field, d.Action, d.Role, d.Member)
				}
			}
		} else {
			var v []bqAccessChange
			if err := dec.Decode(&v); err != nil {
				return fail("%s.%s: %v", l.event, l.field, err)
			}
			for _, a := range v {
				x := a.Access
				n := 0
				for _, s := range []string{x.UserByEmail, x.GroupByEmail, x.Domain, x.SpecialGroup, x.IamMember} {
					if s != "" {
						n++
					}
				}
				for _, r := range []json.RawMessage{x.View, x.Routine, x.Dataset} {
					if len(r) > 0 {
						n++
					}
				}
				if (a.Action != "ADD" && a.Action != "REMOVE") || n != 1 {
					return fail("%s.%s: action %q with %d members (want ADD or REMOVE, one member)", l.event, l.field, a.Action, n)
				}
			}
		}
		delete(ev, l.field)
		b, err := json.Marshal(ev)
		if err != nil {
			return fail("%v", err)
		}
		md[l.event] = b
	}
	// TableChange.Reason SET_IAM_POLICY: documented, not in the vendor enum.
	if raw, ok := md["tableChange"]; ok {
		var ev map[string]json.RawMessage
		if json.Unmarshal(raw, &ev) == nil && string(ev["reason"]) == `"SET_IAM_POLICY"` {
			delete(ev, "reason")
			if b, err := json.Marshal(ev); err == nil {
				md["tableChange"] = b
			}
		}
	}
	delete(md, "@type")
	b, err := json.Marshal(md)
	if err != nil {
		return fail("%v", err)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(b, &auditpb.BigQueryAuditMetadata{}); err != nil {
		return fail("%v", err)
	}
	return nil
}
