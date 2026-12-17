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

// An Okta group membership writes two rows (hub ADR-0002, "Noun and verb", rule 5: "Group membership changes both
// the group's members and the user's groups, so it writes two rows"; examples table: Okta
// group.user_membership.add is update, paths members and groups). The drift audit's r7 repro found one row per
// event, on the user, add_member, path groups/<group id>, and no group row.
func TestOktaMembershipIsTwoRows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	truth := filepath.Join(dir, "t.jsonl")
	r := runDefault(t, t.Context(), nil, "generate", "--end", "2026-12-01T00:00:00Z", "--days", "30", "--seed", "7", "-n", "20000", "-q",
		"--sources", "aws=0.4,okta=0.2,workspace=0.2,github=0.2",
		"--scenarios", "change.okta_group_rule,change.person_connected_later,change.recycled_email",
		"-o", filepath.Join(dir, "o.jsonl"), "--timeline-truth", truth)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	byEvent := map[string][]core.TimelineRow{}
	for _, row := range truthRows(t, truth) {
		if row.SourceAction == "group.user_membership.add" {
			byEvent[row.SourceEventID] = append(byEvent[row.SourceEventID], row)
		}
	}
	if len(byEvent) < 3 {
		t.Fatalf("%d membership events, want several", len(byEvent))
	}
	for id, rows := range byEvent {
		if len(rows) != 2 {
			t.Errorf("%s: %d rows, want 2", id, len(rows))
			continue
		}
		user, group := rows[0], rows[1]
		if strings.HasPrefix(user.Subject, "00g") {
			user, group = group, user
		}
		ok := user.Action == "update" && group.Action == "update" && strings.HasPrefix(user.EntityKey, "person:") &&
			len(user.Changed) == 1 && user.Changed[0].Path == "groups" && user.Changed[0].Op == "add" &&
			len(group.Changed) == 1 && group.Changed[0].Path == "members" && group.Changed[0].Op == "add" &&
			slices.Equal(user.Related, []string{group.Subject}) && slices.Equal(group.Related, []string{user.Subject})
		if !ok {
			t.Errorf("%s: rows %+v and %+v", id, user, group)
		}
	}
}
