package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// An access key is its own entity in the timeline truth (hub ADR-0002, "Noun and verb", rule 4 and the examples
// table): CreateAccessKey is create on the key, UpdateAccessKey is update of its status, DeleteAccessKey is
// delete, and the IAM user that owns the key goes in related. Before this, all three were rows on the user
// (update accessKeys/<id> add, disable accessKeys/<id>/status, update accessKeys/<id> remove). The run has
// planned rotations (create, disable, delete inside the window), keys held from before the window and the
// revoked_key_used incident.
func TestAccessKeyRowsAreTheKey(t *testing.T) {
	t.Parallel()
	r := genLifecycle(t, lifecycleConfig(t, fastRotation...), 7, 20000, "--scenarios", "revoked_key_used")
	created := map[string]string{} // key entity -> occurred_at of its create row (in the window)
	var rows []core.TimelineRow
	sc := bufio.NewScanner(bytes.NewReader(r.truth))
	sc.Buffer(nil, 1<<24)
	for sc.Scan() {
		var row core.TimelineRow
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(row.SourceAction, "AccessKey") {
			rows = append(rows, row)
			if row.Action == "create" && !row.PreWindow {
				created[row.EntityKey] = row.OccurredAt
			}
		}
	}
	want := map[string]string{"CreateAccessKey": "create", "UpdateAccessKey": "update", "DeleteAccessKey": "delete"}
	seen := map[string]int{}
	for _, row := range rows {
		seen[row.SourceAction]++
		if row.PreWindow {
			seen["pre-window"]++
		}
		switch {
		case row.Action != want[row.SourceAction]:
			t.Errorf("%s %s: action %q, want %q", row.SourceAction, row.SourceEventID, row.Action, want[row.SourceAction])
		case !strings.HasPrefix(row.Subject, "AKIA") || row.EntityKey != "aws:"+row.Subject:
			t.Errorf("%s %s: subject %q entity %q, want the key", row.SourceAction, row.SourceEventID, row.Subject, row.EntityKey)
		case len(row.Related) != 1 || !strings.Contains(row.Related[0], ":user/"):
			t.Errorf("%s %s: related %v, want the IAM user", row.SourceAction, row.SourceEventID, row.Related)
		case row.SourceAction == "UpdateAccessKey" && (len(row.Changed) != 1 || row.Changed[0].Path != "status" || row.Changed[0].After != "Inactive"):
			t.Errorf("UpdateAccessKey %s: changed %+v, want status Inactive", row.SourceEventID, row.Changed)
		case row.SourceAction != "UpdateAccessKey" && len(row.Changed) != 0:
			t.Errorf("%s %s: changed %+v, want none", row.SourceAction, row.SourceEventID, row.Changed)
		}
		// a key created in the window: every later row of it is in the lifetime its create started
		if at, ok := created[row.EntityKey]; ok && !row.PreWindow && row.Incarnation != at {
			t.Errorf("%s %s: incarnation %q, want the create's %q", row.SourceAction, row.SourceEventID, row.Incarnation, at)
		}
	}
	for _, k := range []string{"CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "pre-window"} {
		if seen[k] == 0 {
			t.Errorf("no %s row in the run: %v", k, seen)
		}
	}
}
