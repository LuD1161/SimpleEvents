package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/timeline"
)

// changeStories names every opt-in change story.
func changeStories() string {
	var out []string
	for _, sc := range core.Default.Scenarios() {
		if sc.OptIn && strings.HasPrefix(sc.Name, "change.") { // the change stories, not the other opt-in cases
			out = append(out, sc.Name)
		}
	}
	return strings.Join(out, ",")
}

// genTimeline generates a run with every change story and returns the paths of its events and timeline truth.
func genTimeline(t *testing.T, dir string, seed string) (events, truth string) {
	t.Helper()
	events, truth = filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "truth.jsonl")
	res := run(t, "generate", "-n", "8000", "--seed", seed, "--end", "2026-11-01T00:00:00Z", "--sources", "aws=0.5,gcp=0.2,okta=0.2,github=0.05,workspace=0.05",
		"--scenarios", changeStories(), "--per-scenario", "2", "-o", events, "--timeline-truth", truth)
	if res.code != 0 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.err, "timeline truth: ") {
		t.Fatalf("no timeline summary line: %s", res.err)
	}
	return events, truth
}

func scoreJSON(t *testing.T, truth, preds string, gates ...string) (map[string]any, result) {
	t.Helper()
	res := run(t, append([]string{"score-timeline", "--truth", truth, "--predictions", preds, "--json"}, gates...)...)
	var doc map[string]any
	if err := json.Unmarshal([]byte(res.out), &doc); err != nil {
		t.Fatalf("%v: %+v", err, res)
	}
	if doc["schema_version"] != float64(core.TimelineScoreSchemaVersion) {
		t.Fatalf("score-timeline --json schema_version %v, want %d", doc["schema_version"], core.TimelineScoreSchemaVersion)
	}
	return doc["report"].(map[string]any), res
}

// End to end: the truth file scores perfect against itself; a mutated copy, with one error of each kind, scores
// exactly those errors; the same seed writes the same truth; every truth row names an event of the output.
func TestTimelineTruthEndToEnd(t *testing.T) {
	dir := t.TempDir()
	events, truth := genTimeline(t, dir, "5")
	_, again := genTimeline(t, t.TempDir(), "5")
	a, _ := os.ReadFile(truth)
	b, _ := os.ReadFile(again)
	if len(a) == 0 || string(a) != string(b) {
		t.Fatal("the same seed must write the same timeline truth")
	}
	rows, err := timeline.Read(truth)
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(events)
	// Credential lifecycle rows (a cause, or state from before the window) and the rows of GCP writes are not
	// change-story rows.
	storyRows := slices.DeleteFunc(slices.Clone(rows), func(r core.TimelineRow) bool {
		return r.PreWindow || r.Cause != "" || !strings.HasPrefix(r.Scenario, "change.")
	})
	for _, r := range storyRows {
		if !strings.Contains(string(ev), r.SourceEventID[strings.LastIndex(r.SourceEventID, "/")+1:]) {
			t.Fatalf("truth row on event %s, not in the output", r.SourceEventID)
		}
	}
	stories := map[string]bool{}
	links := 0
	for _, r := range storyRows {
		stories[r.Scenario] = true
		if r.TruthFormat != core.TruthFormat || r.Incarnation == core.LifetimePreWindow {
			t.Fatalf("row %s: format %q incarnation %q", r.SourceEventID, r.TruthFormat, r.Incarnation)
		}
		// An AWS person link stands only on Identity Center user context in the record (ADR-0002).
		if r.Source == "aws.cloudtrail" && r.Actor.EntityKey != "" {
			links++
			line := eventLine(t, string(ev), r.SourceEventID)
			if !strings.Contains(line, `"onBehalfOf":{"identityStoreArn":"arn:aws:identitystore::`) || !strings.Contains(line, `"userId":"`) {
				t.Fatalf("linked row %s has no onBehalfOf: %s", r.SourceEventID, line)
			}
		}
	}
	if links == 0 {
		t.Fatal("no AWS row is linked to a person")
	}
	if len(stories) != len(strings.Split(changeStories(), ",")) {
		t.Fatalf("stories in the truth: %v", stories)
	}

	rep, res := scoreJSON(t, truth, truth, "--fail-under", "row_f1=1", "--fail-over", "wrong_merges=0")
	if res.code != 0 {
		t.Fatalf("%+v", res)
	}
	m := rep["metrics"].(map[string]any)
	for _, k := range []string{"row_precision", "row_recall", "incarnation_accuracy", "before_accuracy", "actor_link_accuracy"} {
		if m[k] != 1.0 {
			t.Errorf("perfect: %s = %v", k, m[k])
		}
	}

	// One error of each kind, on rows of the stories that plant that pitfall.
	pick := func(scenario string, ok func(core.TimelineRow) bool) int {
		i := slices.IndexFunc(rows, func(r core.TimelineRow) bool { return r.Scenario == scenario && ok(r) })
		if i < 0 {
			t.Fatalf("no row of %s fits", scenario)
		}
		return i
	}
	mut := slices.Clone(rows)
	for i := range mut {
		mut[i].Changed = slices.Clone(mut[i].Changed)
	}
	// a. lose one of the people a group rule run added
	gone := pick("change.okta_group_rule", func(core.TimelineRow) bool { return true })
	// b. put the recreated bucket's second policy write in the first incarnation
	second := pick("change.s3_bucket_recreated", func(r core.TimelineRow) bool {
		return r.Action == "update" && r.Incarnation != "" &&
			slices.ContainsFunc(rows, func(o core.TimelineRow) bool {
				return o.EntityKey == r.EntityKey && o.Action == "delete" && timeline.Less(&o, &r)
			})
	})
	first := pick("change.s3_bucket_recreated", func(r core.TimelineRow) bool { return r.EntityKey == rows[second].EntityKey && r.Action == "create" })
	mut[second].Incarnation = rows[first].Incarnation
	// d. link the self-asserted session to the employee it names
	self := pick("change.self_asserted_session", func(r core.TimelineRow) bool { return r.Actor.MustNotLink != "" })
	mut[self].Actor.EntityKey = rows[self].Actor.MustNotLink
	// e. merge the new hire into the leaver
	hire := pick("change.recycled_email", func(r core.TimelineRow) bool { return r.Action == "create" })
	leaver := pick("change.recycled_email", func(r core.TimelineRow) bool {
		return r.Incident == rows[hire].Incident && r.Action == "delete"
	})
	for i := range mut {
		if rows[i].EntityKey == rows[hire].EntityKey {
			mut[i].EntityKey = rows[leaver].EntityKey
		}
	}
	// f. give a same-second write a known before (the log cannot order the tie: an error), and drop its flag
	tie := pick("change.same_second_policy", func(r core.TimelineRow) bool {
		return len(r.Changed) > 0 && len(r.Changed[0].BeforeCandidates) == 2
	})
	if *rows[tie].Changed[0].BeforeKnown || !slices.Contains(rows[tie].Flags, core.FlagOrderAmbiguous) {
		t.Fatalf("same-second writes must be flagged, with an unknown before: %+v", rows[tie])
	}
	known := true
	mut[tie].Changed[0].BeforeKnown, mut[tie].Changed[0].BeforeCandidates = &known, nil
	mut[tie].Changed[0].BeforeFrom = rows[tie].Changed[0].BeforeCandidates[0]
	mut[tie].Flags = nil
	// i, ii. take the last policy's before from the ACL row instead of the first policy (the failed call has no row)
	last := pick("change.failed_and_interleaved", func(r core.TimelineRow) bool {
		return r.SourceAction == "PutBucketPolicy" && slices.ContainsFunc(rows, func(o core.TimelineRow) bool {
			return o.SourceEventID == r.Changed[0].BeforeFrom && o.SourceAction == "PutBucketPolicy"
		})
	})
	acl := pick("change.failed_and_interleaved", func(r core.TimelineRow) bool {
		return r.EntityKey == rows[last].EntityKey && r.SourceAction == "PutBucketAcl"
	})
	mut[last].Changed[0].BeforeFrom = rows[acl].SourceEventID
	// ii. write the role attachment as a set instead of an add
	attach := pick("change.failed_and_interleaved", func(r core.TimelineRow) bool { return r.SourceAction == "AttachRolePolicy" })
	if rows[attach].Changed[0].Op != "add" {
		t.Fatalf("attachment op %q", rows[attach].Changed[0].Op)
	}
	mut[attach].Changed[0].Op = "set"
	// iv. miss that a create under a held address starts a new person (merge it, and drop the flag)
	unseen := pick("change.recycled_unseen_offboarding", func(r core.TimelineRow) bool { return r.Action == "create" })
	if !slices.Contains(rows[unseen].Flags, core.FlagRecycledIdentity) {
		t.Fatalf("unflagged recycled create %+v", rows[unseen])
	}
	held := pick("change.recycled_unseen_offboarding", func(r core.TimelineRow) bool {
		return r.Incident == rows[unseen].Incident && r.SourceAction == "UNSUSPEND_USER"
	})
	mut[unseen].Flags, mut[unseen].EntityKey = nil, rows[held].EntityKey
	// h. split the AWS half of the connected-later person off into a person of its own
	aws := pick("change.person_connected_later", func(r core.TimelineRow) bool { return r.Source == "aws.cloudtrail" })
	gh := pick("change.person_connected_later", func(r core.TimelineRow) bool {
		return r.Source == "github.audit" && r.EntityKey == rows[aws].Actor.EntityKey
	})
	mut[gh].EntityKey = "person:split-off"
	mut = slices.Delete(mut, gone, gone+1)
	path := filepath.Join(dir, "mutated.jsonl")
	if err := timeline.WriteFile(path, mut); err != nil {
		t.Fatal(err)
	}
	rep, res = scoreJSON(t, truth, path, "--fail-over", "wrong_merges=0")
	if res.code != 1 || !strings.Contains(res.err, "wrong_merges = 2 is over 0") {
		t.Fatalf("the merge gate must fail: %+v", res)
	}
	m = rep["metrics"].(map[string]any)
	want := map[string]float64{"missed": 1, "extra": 0, "incarnation_errors": 1, "self_asserted_links": 1, "wrong_merges": 2,
		"wrong_splits": 1, "before_errors": 1, "before_from_errors": 1, "op_errors": 1, "flag_errors": 2, "action_errors": 0}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("mutated: %s = %v, want %v", k, m[k], v)
		}
	}

	// The text report and the refusals.
	if res := run(t, "score-timeline", "--truth", truth, "--predictions", truth); res.code != 0 || !strings.Contains(res.out, "wrong merges 0  wrong splits 0") {
		t.Fatalf("%+v", res)
	}
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.jsonl")
	if err := os.WriteFile(other, []byte(`{"source":"aws.cloudtrail","source_event_id":"x","subject":"y","entity_key":"z","action":"update","actor":{"raw_identity":"a"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"score-timeline", "--truth", truth}, 2, "required"},
		{[]string{"score-timeline", "--truth", empty, "--predictions", truth}, 1, "has no rows"},
		{[]string{"score-timeline", "--truth", truth, "--predictions", other}, 1, "different runs"},
		{[]string{"score-timeline", "--truth", events, "--predictions", truth}, 1, "needs source"},
		{[]string{"score-timeline", "--truth", truth, "--predictions", filepath.Join(dir, "missing")}, 1, "missing"},
		{[]string{"score-timeline", "--truth", truth, "--predictions", truth, "--fail-under", "nope"}, 2, "METRIC=VALUE"},
	} {
		res := run(t, c.args...)
		if res.code != c.code || !strings.Contains(res.err+res.out, c.msg) {
			t.Errorf("%v: %+v", c.args, res)
		}
	}
}

// --timeline-truth without a change story still writes the plan's rows: the people's offboarding facts in every
// run, and with AWS in the mix the keys held before the window. There is no warning about an empty file.
func TestTimelineTruthWithoutStories(t *testing.T) {
	for _, tc := range []struct {
		sources, want string
	}{{"gcp", `"fact":"left"`}, {"aws", `"pre_window":true`}} {
		path := filepath.Join(t.TempDir(), "truth.jsonl")
		res := run(t, "generate", "-n", "500", "--seed", "1", "--end", "2026-11-01T00:00:00Z", "--scenarios", "none", "--sources", tc.sources,
			"-o", filepath.Join(t.TempDir(), "e.jsonl"), "--timeline-truth", path)
		if res.code != 0 || strings.Contains(res.err, "no change story") {
			t.Fatalf("%s: %+v", tc.sources, res)
		}
		if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), tc.want) {
			t.Fatalf("%s: %v %.300q", tc.sources, err, b)
		}
	}
}

// eventLine is the output line holding event id.
func eventLine(t *testing.T, events, id string) string {
	t.Helper()
	for _, l := range strings.Split(events, "\n") {
		if strings.Contains(l, id) {
			return l
		}
	}
	t.Fatalf("no event %s", id)
	return ""
}

// The summary line counts change stories only when some were planted, and says where the other rows came from.
func TestTimelineSummary(t *testing.T) {
	row := func(entity, scenario string) core.TimelineRow {
		return core.TimelineRow{EntityKey: entity, Scenario: scenario}
	}
	cases := []struct {
		name string
		rows []core.TimelineRow
		want string
	}{
		{"credential plan only", []core.TimelineRow{row("aws:AKIA1", ""), row("aws:AKIA1", ""), row("aws:u", "")},
			"timeline truth: 3 rows on 2 entities (3 rows from routine changes and the credential plan) written to t.jsonl"},
		{"one story", []core.TimelineRow{row("aws:b", "change.s3_bucket_recreated")},
			"timeline truth: 1 row on 1 entity (1 row from 1 change story) written to t.jsonl"},
		{"mixed", []core.TimelineRow{row("aws:b", "change.a"), row("aws:c", "change.b"), row("gcp:x", "gcs_bucket_made_public"), row("gcp:y", "baseline")},
			"timeline truth: 4 rows on 4 entities (2 rows from 2 change stories, 1 row from 1 other scenario, 1 row from routine changes and the credential plan) written to t.jsonl"},
		{"empty", nil, "timeline truth: 0 rows on 0 entities written to t.jsonl"},
	}
	for _, c := range cases {
		if got := timelineSummary(c.rows, "t.jsonl"); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}
