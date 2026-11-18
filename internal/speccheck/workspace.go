package speccheck

import (
	reports "google.golang.org/api/admin/reports/v1"
)

// Workspace decodes one record into the Admin SDK Reports API Activity type with unknown fields rejected at
// every level (activity, id, actor, events, parameters). There are no allow-list entries: the record is the
// vendor type's own wire form. Reference:
// https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list
func Workspace(line []byte) []Violation {
	var a reports.Activity
	if err := strictDecode(line, &a); err != nil {
		return []Violation{{"strict_decode", err.Error()}}
	}
	if a.Id == nil || a.Actor == nil || len(a.Events) == 0 || a.Id.UniqueQualifier <= 0 {
		return []Violation{{"typed_fields", "id, actor, events or id.uniqueQualifier missing"}}
	}
	return nil
}
