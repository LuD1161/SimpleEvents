package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
