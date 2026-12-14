package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

const rotationFile = "testdata/scenariofiles/key_rotation_clean.scenario.yaml"

// A scenario file given with --scenario-file is checked, planted and rendered: its four events come out labelled
// with the file's scenario name and class, the same on every run with one seed.
func TestScenarioFileRenders(t *testing.T) {
	dir := t.TempDir()
	genFile := func(tag string) (string, string) {
		out, labels := filepath.Join(dir, tag+".jsonl"), filepath.Join(dir, tag+".labels.jsonl")
		r := runDefault(t, t.Context(), nil, "generate", "--end", fixed, "--days", "30", "--seed", "7", "-n", "500", "-q",
			"--scenario-file", rotationFile, "--per-scenario", "1", "-o", out, "--labels", labels)
		if r.code != 0 {
			t.Fatalf("generate: code %d: %s", r.code, r.err)
		}
		ev, _ := os.ReadFile(out)
		lb, _ := os.ReadFile(labels)
		return string(ev), string(lb)
	}
	ev, lb := genFile("a")
	var mine []string
	for _, l := range strings.Split(lb, "\n") {
		if strings.Contains(l, `"scenario":"key_rotation_clean"`) {
			mine = append(mine, l)
			if !strings.Contains(l, `"class":"benign_control"`) {
				t.Errorf("label without the file's class: %s", l)
			}
		}
	}
	if len(mine) != 4 {
		t.Fatalf("got %d labelled events of the file, want 4", len(mine))
	}
	for _, name := range []string{"CreateAccessKey", "ListBuckets", "UpdateAccessKey", "DeleteAccessKey"} {
		if !strings.Contains(ev, `"eventName":"`+name+`"`) {
			t.Errorf("no %s record in the output", name)
		}
	}
	ev2, lb2 := genFile("b")
	if ev != ev2 || lb != lb2 {
		t.Error("two runs with one seed differ")
	}
}

// A file the checker refuses stops the run with the checker's message.
func TestScenarioFileCheckError(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.scenario.yaml")
	src, err := os.ReadFile(rotationFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte(strings.Replace(string(src), "key: aws.iam.access_key.old}", "key: aws.iam.access_key.nope}", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	r := runDefault(t, t.Context(), nil, "generate", "--end", fixed, "-n", "50", "-q", "--scenario-file", bad, "-o", filepath.Join(t.TempDir(), "o.jsonl"))
	if r.code == 0 || !strings.Contains(r.err, "does not pass the checker") || !strings.Contains(r.err, "S-RESOLVE") {
		t.Fatalf("code %d, stderr %q", r.code, r.err)
	}
}

// The run report lists each scenario file once, with what its incidents rendered. A file named like a built-in
// scenario replaces it for the run; two files with one name stop the run.
func TestScenarioFileReport(t *testing.T) {
	dir := t.TempDir()
	tel := filepath.Join(dir, "t.json")
	port := "../../examples/aws/s3_bucket_made_public.scenario.yaml"
	r := runDefault(t, t.Context(), nil, "generate", "--end", fixed, "--days", "30", "--seed", "7", "-n", "500",
		"--scenario-file", rotationFile, "--scenario-file", port, "--per-scenario", "2", "-o", filepath.Join(dir, "o.jsonl"), "--telemetry", tel)
	if r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	if !strings.Contains(r.err, "replaces the built-in scenario") {
		t.Errorf("no note that the port replaces the built-in: %s", r.err)
	}
	b, err := os.ReadFile(tel)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ScenarioFiles []struct {
			Scenario       string
			Incidents      int64
			Records        int64
			NoEvents       int64 `json:"no_events"`
			EventsCompiled int   `json:"events_compiled"`
			SHA256         string
		} `json:"scenario_files"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.ScenarioFiles) != 2 {
		t.Fatalf("scenario_files: %s", b)
	}
	f := doc.ScenarioFiles[0]
	if f.Scenario != "key_rotation_clean" || f.Incidents != 2 || f.Records != 8 || f.EventsCompiled != 4 || len(f.SHA256) != 64 {
		t.Errorf("rotation entry %+v", f)
	}
	r = runDefault(t, t.Context(), nil, "generate", "--end", fixed, "-n", "50", "-q", "--scenario-file", rotationFile, "--scenario-file", rotationFile,
		"-o", filepath.Join(dir, "p.jsonl"))
	if r.code == 0 || !strings.Contains(r.err, "two scenario files are named") {
		t.Fatalf("duplicate files: code %d, %s", r.code, r.err)
	}
}

// generate keeps the checker's evidence rule: a file that relies on an Assumed outcome row stops the run, naming
// the event, unless the configuration allows unverified outcomes; then it renders.
func TestScenarioFileUnverifiedOutcome(t *testing.T) {
	dir := t.TempDir()
	f := "../../sources/stories/testdata/files/okta_admin_then_leaver.scenario.yaml"
	r := runDefault(t, t.Context(), nil, "generate", "--end", fixed, "--days", "30", "-n", "500", "-q", "--per-scenario", "1",
		"--scenario-file", f, "-o", filepath.Join(dir, "a.jsonl"))
	if r.code == 0 || !strings.Contains(r.err, "unverified outcome") || !strings.Contains(r.err, `event "retry"`) {
		t.Fatalf("with the default configuration: code %d, %s", r.code, r.err)
	}
	cfg := filepath.Join(dir, "allow.yaml")
	src := strings.Replace(string(config.DefaultYAML()), "allow_unverified_outcomes: false", "allow_unverified_outcomes: true", 1)
	if err := os.WriteFile(cfg, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	labels := filepath.Join(dir, "b.labels.jsonl")
	r = runDefault(t, t.Context(), nil, "generate", "--end", fixed, "--days", "30", "-n", "500", "-q", "--per-scenario", "1", "--config", cfg,
		"--scenario-file", f, "-o", filepath.Join(dir, "b.jsonl"), "--labels", labels)
	if r.code != 0 {
		t.Fatalf("with the key set: code %d, %s", r.code, r.err)
	}
	if b, _ := os.ReadFile(labels); !strings.Contains(string(b), "outcome assumed") {
		t.Error("no NoEvent label says the outcome is assumed")
	}
}
