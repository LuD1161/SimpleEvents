package cli

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/scenario"
	"github.com/LuD1161/SimpleEvents/internal/scenario/schemas"
	"github.com/LuD1161/SimpleEvents/internal/timeline"
)

// truthRun generates seed 1 with --timeline-truth and the extra flags, and returns the rows a scenario planted
// (pre-window and fact rows left out), by incident.
func truthRun(t *testing.T, extra ...string) map[string][]core.TimelineRow {
	t.Helper()
	dir := t.TempDir()
	truth := filepath.Join(dir, "t.jsonl")
	args := append([]string{"generate", "-q", "--seed", "1", "--end", fixed, "-n", "20000",
		"--sources", "aws=0.5,okta=0.2,workspace=0.2,github=0.1", "-o", filepath.Join(dir, "o.jsonl"), "--timeline-truth", truth}, extra...)
	r := runDefault(t, t.Context(), nil, args...)
	if r.code != 0 {
		t.Fatalf("generate %v: code %d: %s", extra, r.code, r.err)
	}
	rows, err := timeline.Read(truth)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]core.TimelineRow{}
	for _, row := range rows {
		if row.Scenario != "" && row.Scenario != "baseline" && !row.PreWindow && row.Fact == "" { // planted rows only, not routine writes
			out[row.Incident] = append(out[row.Incident], row)
		}
	}
	return out
}

// rowShape is what a row says about the change, without ids or times: verb, source action and paths.
func rowShape(rows []core.TimelineRow) string {
	var out []string
	for _, r := range rows {
		s := r.Action + " " + r.SourceAction
		for _, c := range r.Changed {
			s += " " + c.Path + ":" + c.Op
		}
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

// Every change.* example file whose events use an action with a change effect in the schema writes story rows
// to --timeline-truth. The bucket recreation file writes the Go story's rows: the same count, and per incident
// the same verbs, paths and number of lifetimes (the file names two buckets where the story reuses one name, so
// the file has two entities of one lifetime each where the story has one entity of two).
func TestScenarioFileTimelineTruth(t *testing.T) {
	if raceOn || testing.Short() {
		t.Skip("runs the generator once per example file; skipped under -race and -short")
	}
	files, err := filepath.Glob("../../examples/aws/change.*.scenario.yaml")
	if err != nil || len(files) < 5 {
		t.Fatalf("got %d change example files (%v)", len(files), err)
	}
	reg, err := schemas.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		res, err := scenario.CheckFile(reg, f, scenario.Options{})
		if err != nil || !res.OK() {
			t.Fatalf("%s: does not pass the checker: %v", f, err)
		}
		effect := slices.ContainsFunc(res.Compile().Events, func(e scenario.CEvent) bool { return e.Change != nil })
		got := truthRun(t, "--scenarios", "none", "--scenario-file", f)
		n := 0
		for _, rows := range got {
			n += len(rows)
		}
		if effect && n == 0 {
			t.Errorf("%s: uses an action with a change effect but writes no story rows", f)
		}
		t.Logf("%s: %d story rows", filepath.Base(f), n)
		if !strings.HasSuffix(f, "change.s3_bucket_recreated.scenario.yaml") {
			continue
		}
		story := truthRun(t, "--scenarios", "change.s3_bucket_recreated")
		shapes := func(m map[string][]core.TimelineRow) (out []string, total int) {
			for _, rows := range m {
				lives := map[string]bool{}
				for _, r := range rows {
					lives[r.EntityKey+" "+r.Incarnation] = true
				}
				out = append(out, rowShape(rows)+" lifetimes="+strconv.Itoa(len(lives)))
				total += len(rows)
			}
			slices.Sort(out)
			return out, total
		}
		fs, fn := shapes(got)
		gs, gn := shapes(story)
		if fn != gn || fn == 0 || !slices.Equal(fs, gs) {
			t.Errorf("file rows differ from the Go story's: %d vs %d\nfile:  %v\nstory: %v", fn, gn, fs, gs)
		}
	}
}
