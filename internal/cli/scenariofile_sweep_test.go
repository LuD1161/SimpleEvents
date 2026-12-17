package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

const revokedFile = "testdata/scenariofiles/revoked_key_used_file.scenario.yaml"

// --scenarios all with --scenario-file plants every built-in scenario and the file's scenario next to them: the
// file adds to the selection instead of replacing it.
func TestScenarioFileWithAll(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	labels := filepath.Join(dir, "l.jsonl")
	r := runDefault(t, t.Context(), nil, "generate", "--end", fixed, "--seed", "7", "-n", "20000", "-q", "--scenarios", "all",
		"--scenario-file", rotationFile, "-o", filepath.Join(dir, "o.jsonl"), "--labels", labels)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	lb, err := os.ReadFile(labels)
	if err != nil {
		t.Fatal(err)
	}
	scen := map[string]bool{}
	for _, l := range strings.Split(string(lb), "\n") {
		if _, rest, ok := strings.Cut(l, `"scenario":"`); ok {
			name, _, _ := strings.Cut(rest, `"`)
			scen[name] = true
		}
	}
	if !scen["key_rotation_clean"] {
		t.Error("the file's scenario is not planted")
	}
	if len(scen) < 10 {
		t.Errorf("only %d scenarios planted, want the built-in ones too: %v", len(scen), scen)
	}
}

// A file whose incidents claim more subjects than are free plants fewer incidents with a warning instead of
// stopping the run: at the default --per-scenario 3 on seed 7, one incident of a revoked_key_used file finds no free user.
func TestScenarioFileFewerSubjects(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	labels := filepath.Join(dir, "l.jsonl")
	r := runDefault(t, t.Context(), nil, "generate", "--end", "2026-12-01T00:00:00Z", "--seed", "7", "-n", "3000", "--days", "30",
		"--scenario-file", revokedFile, "-o", filepath.Join(dir, "o.jsonl"), "--labels", labels)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	if !strings.Contains(r.err, "left out 1 of 3 incidents") || !strings.Contains(r.err, "no subject is free") {
		t.Fatalf("no left-out warning: %s", r.err)
	}
	lb, _ := os.ReadFile(labels)
	if !strings.Contains(string(lb), `"incident":"revoked_key_used_file-1"`) {
		t.Error("the incidents that found a subject are not planted")
	}
}

// Every example file runs at the default --per-scenario on seeds 1 to 10, alone and next to --scenarios all,
// without stopping the run. The sweep runs the generator about 270 times, so it skips under -race and -short.
func TestScenarioFileSweep(t *testing.T) {
	if raceOn || testing.Short() {
		t.Skip("sweep runs without -race and -short")
	}
	files, err := filepath.Glob("../../examples/aws/*.scenario.yaml")
	if err != nil || len(files) != 26 {
		t.Fatalf("got %d example files, want 26 (%v)", len(files), err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "o.jsonl")
	for seed := 1; seed <= 10; seed++ {
		for _, f := range files {
			r := runDefault(t, t.Context(), nil, "generate", "--end", "2026-12-01T00:00:00Z", "--days", "30", "-n", "3000",
				"--seed", fmt.Sprint(seed), "-q", "--scenario-file", f, "-o", out)
			if r.code != 0 {
				t.Errorf("%s seed %d: code %d: %s", filepath.Base(f), seed, r.code, r.err)
			}
		}
		args := []string{"generate", "--end", "2026-12-01T00:00:00Z", "--seed", fmt.Sprint(seed), "-q", "--scenarios", "all", "-o", out}
		for _, f := range files {
			args = append(args, "--scenario-file", f)
		}
		if r := runDefault(t, t.Context(), nil, args...); r.code != 0 {
			t.Errorf("--scenarios all with every file, seed %d: code %d: %s", seed, r.code, r.err)
		}
	}
}

// A file that never disables or deletes its user's key binds the user for the incident's span only, so its three
// incidents share the few users of the account: username_session planted 2 of 3 on seed 2 while each incident
// claimed its user for the rest of the run.
func TestScenarioFileSpanBind(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	labels := filepath.Join(dir, "l.jsonl")
	r := runDefault(t, t.Context(), nil, "generate", "--end", "2026-12-01T00:00:00Z", "--seed", "2", "-n", "3000", "--days", "30",
		"--scenario-file", "../../examples/aws/username_session.scenario.yaml", "-o", filepath.Join(dir, "o.jsonl"), "--labels", labels)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	if strings.Contains(r.err, "of 3 incidents") {
		t.Fatalf("an incident was left out: %s", r.err)
	}
	lb, _ := os.ReadFile(labels)
	for n := 1; n <= 3; n++ {
		if !strings.Contains(string(lb), fmt.Sprintf(`"incident":"username_session-%d"`, n)) {
			t.Errorf("incident username_session-%d is not planted", n)
		}
	}
}

// A user a scenario file creates starts its lifetime at the file's CreateUser: the truth has a create row for it.
// A key the file creates for that user is its own entity (ADR-0002, "Noun and verb"): a create row on the key,
// which starts the key's own lifetime, with the user in related.
func TestScenarioFileCreatedUserLifetime(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	truth := filepath.Join(dir, "t.jsonl")
	r := runDefault(t, t.Context(), nil, "generate", "--end", "2026-11-01T00:00:00Z", "--seed", "1", "-n", "20000", "-q",
		"--sources", "aws=1", "--scenarios", "none", "--scenario-file", "../../examples/aws/iam_privilege_escalation.scenario.yaml",
		"-o", filepath.Join(dir, "o.jsonl"), "--timeline-truth", truth)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	b, err := os.ReadFile(truth)
	if err != nil {
		t.Fatal(err)
	}
	created := map[string]string{} // user ARN -> occurred_at of its create row
	var keys []core.TimelineRow
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var row core.TimelineRow
		if err := json.Unmarshal([]byte(l), &row); err != nil {
			t.Fatal(err)
		}
		switch {
		case !strings.HasPrefix(row.Cause, "iam_privilege_escalation-"):
		case row.SourceAction == "CreateUser" && row.Action == "create":
			created[row.Subject] = row.OccurredAt
		case row.SourceAction == "CreateAccessKey":
			keys = append(keys, row)
		}
	}
	if len(keys) != 3 {
		t.Fatalf("got %d CreateAccessKey rows of the incidents, want 3", len(keys))
	}
	for _, k := range keys {
		switch {
		case k.Action != "create" || !strings.HasPrefix(k.Subject, "AKIA") || k.EntityKey != "aws:"+k.Subject:
			t.Errorf("%s: want a create row on the key itself, got %s on %s", k.SourceEventID, k.Action, k.Subject)
		case k.Incarnation != k.OccurredAt:
			t.Errorf("%s: key create in lifetime %q, want its own %q", k.Subject, k.Incarnation, k.OccurredAt)
		case len(k.Related) != 1 || created[k.Related[0]] == "":
			t.Errorf("%s: related %v does not name a user the incident created (%v)", k.Subject, k.Related, created)
		}
	}
}
