// Package conformance holds the strict, vendor-typed check for workspace records, registered with sdk/conformance
// under the source's event kind. Only tests and the evaluation harness import it, so the vendor types it uses
// stay out of the generator binary.
package conformance

import (
	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

func init() {
	conformance.Register(conformance.Check{Kind: "google.workspace", Reference: "google.golang.org/api/admin/reports/v1 Activity, DisallowUnknownFields", Fn: Workspace})
}

// Workspace decodes one record into the Admin SDK Reports API Activity type with unknown fields rejected at
// every level (activity, id, actor, events, parameters). There are no allow-list entries: the record is the
// vendor type's own wire form. Reference:
// https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list
func Workspace(line []byte) []conformance.Violation {
	var a reports.Activity
	if err := conformance.StrictDecode(line, &a); err != nil {
		return []conformance.Violation{{Check: "strict_decode", Detail: err.Error()}}
	}
	if a.Id == nil || a.Actor == nil || len(a.Events) == 0 || a.Id.UniqueQualifier <= 0 {
		return []conformance.Violation{{Check: "typed_fields", Detail: "id, actor, events or id.uniqueQualifier missing"}}
	}
	return nil
}
