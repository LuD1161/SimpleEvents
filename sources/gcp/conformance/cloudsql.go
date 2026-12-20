package conformance

import (
	"encoding/json"
	"fmt"

	sqladmin "google.golang.org/api/sqladmin/v1beta4"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

// CloudSQLRequest checks a Cloud SQL entry's request body and response against the Cloud SQL Admin API's own Go
// types (google.golang.org/api/sqladmin/v1beta4, the API version the request @type names) with unknown fields
// rejected: the body of an instances write is a DatabaseInstance, of a users write a User, of a backupRuns write
// a BackupRun, and the response an Operation. Entries of other services pass. Reference:
// https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances (and .../users, .../backupRuns, .../operations).
func CloudSQLRequest(line []byte) []conformance.Violation {
	var rec struct {
		ProtoPayload struct {
			ServiceName string          `json:"serviceName"`
			MethodName  string          `json:"methodName"`
			Response    json.RawMessage `json:"response"`
			Request     struct {
				Body json.RawMessage `json:"body"`
			} `json:"request"`
		} `json:"protoPayload"`
	}
	if err := json.Unmarshal(line, &rec); err != nil || rec.ProtoPayload.ServiceName != "cloudsql.googleapis.com" {
		return nil
	}
	p := rec.ProtoPayload
	var out []conformance.Violation
	if len(p.Request.Body) > 0 {
		var body any
		switch p.MethodName {
		case "cloudsql.instances.create", "cloudsql.instances.update":
			body = &sqladmin.DatabaseInstance{}
		case "cloudsql.users.create":
			body = &sqladmin.User{}
		case "cloudsql.backupRuns.create":
			body = &sqladmin.BackupRun{}
		default:
			return []conformance.Violation{{Check: "cloudsql_body", Detail: p.MethodName + " carries a body no check knows"}}
		}
		if err := conformance.StrictDecode(p.Request.Body, body); err != nil {
			out = append(out, conformance.Violation{Check: "cloudsql_body", Detail: fmt.Sprintf("%s: %v", p.MethodName, err)})
		}
	}
	if len(p.Response) > 0 {
		// The response is a Struct with its "@type"; the Operation type has no such field, so it is dropped first.
		var m map[string]json.RawMessage
		if err := json.Unmarshal(p.Response, &m); err == nil {
			delete(m, "@type")
			b, _ := json.Marshal(m)
			if err := conformance.StrictDecode(b, &sqladmin.Operation{}); err != nil {
				out = append(out, conformance.Violation{Check: "cloudsql_response", Detail: fmt.Sprintf("%s: %v", p.MethodName, err)})
			}
		}
	}
	return out
}
