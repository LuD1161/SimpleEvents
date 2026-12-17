package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// truthRows reads a truth file written by generate --timeline-truth.
func truthRows(t *testing.T, path string) []core.TimelineRow {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []core.TimelineRow
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r core.TimelineRow
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	return rows
}

// Every timeline truth row uses one of three verbs (hub ADR-0002, "Noun and verb": create, update or delete,
// nothing else). The run is the drift audit's r7 repro: the Okta, Workspace and GitHub change stories and the
// cross-source scenario files, which wrote disable, enable and add_member before. Turning a user off or on and a
// membership change are updates; the source's own name stays in source_action.
func TestTruthUsesThreeVerbs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	truth := filepath.Join(dir, "t.jsonl")
	r := runDefault(t, t.Context(), nil, "generate", "--end", "2026-12-01T00:00:00Z", "--days", "30", "--seed", "7", "-n", "20000", "-q",
		"--sources", "aws=0.4,okta=0.2,workspace=0.2,github=0.2",
		"--scenarios", "change.okta_group_rule,change.recycled_unseen_offboarding,change.person_connected_later,change.recycled_email,revoked_key_used",
		"--scenario-file", "../../examples/aws/story_offboarded_still_active.scenario.yaml",
		"--scenario-file", "../../examples/aws/story_okta_admin_then_aws_admin.scenario.yaml",
		"-o", filepath.Join(dir, "o.jsonl"), "--timeline-truth", truth)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	want := map[string]string{"user.lifecycle.activate": "update", "user.lifecycle.deactivate": "update", "SUSPEND_USER": "update",
		"UNSUSPEND_USER": "update", "group.user_membership.add": "update", "team.add_member": "update", "UpdateAccessKey": "update",
		"left_at": "update", "deactivated_at": "update"}
	seen := map[string]bool{}
	for _, row := range truthRows(t, truth) {
		if !slices.Contains(core.ChangeActions, row.Action) {
			t.Errorf("%s %s (%s): action %q", row.Source, row.SourceEventID, row.SourceAction, row.Action)
		}
		if w, ok := want[row.SourceAction]; ok {
			seen[row.SourceAction] = true
			if row.Action != w {
				t.Errorf("%s %s: action %q, want %q", row.SourceAction, row.SourceEventID, row.Action, w)
			}
		}
	}
	for _, sa := range []string{"user.lifecycle.activate", "user.lifecycle.deactivate", "SUSPEND_USER", "UNSUSPEND_USER", "group.user_membership.add", "team.add_member"} {
		if !seen[sa] {
			t.Errorf("no %s row in the run", sa)
		}
	}
}
