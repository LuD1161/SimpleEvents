// Package siem holds the SIEM evaluation harness (shell and Python, see README.md). This Go test runs the harness's
// Python unit tests, so `go test ./...` in CI runs them with everything else.
package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/run"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

func TestPythonUnitTests(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed; the SIEM harness scripts need it")
	}
	// Each engine folder with Python tests is listed here; discovery does not reach subfolders without packages.
	for _, dir := range []string{".", "sigma-pysigma"} {
		out, err := exec.Command(py, "-I", "-B", "-m", "unittest", "discover", "-s", dir, "-p", "test_*.py").CombinedOutput()
		if err != nil {
			t.Fatalf("python unit tests in %s failed: %v\n%s", dir, err, out)
		}
		t.Logf("%s: %s", dir, out)
	}
}

// TestScorerReadsCurrentOutput scores a small `generate --scenarios all` run of this tree, with its `scenarios`
// listing, so a change to either output format fails here instead of at the scoring step of the next benchmark.
func TestScorerReadsCurrentOutput(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed; the SIEM harness scripts need it")
	}
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	var stdout, stderr bytes.Buffer
	gen := []string{"generate", "--scenarios", "all", "-n", "2000", "--seed", "1", "--end", "2026-11-01T00:00:00Z",
		"-o", path("events.jsonl"), "--labels", path("truth.jsonl")}
	if code := run.Main(context.Background(), gen, &stdout, &stderr); code != 0 {
		t.Fatalf("generate: exit %d: %s", code, stderr.String())
	}
	stdout.Reset()
	if code := run.Main(context.Background(), []string{"scenarios"}, &stdout, &stderr); code != 0 {
		t.Fatalf("scenarios: exit %d: %s", code, stderr.String())
	}
	if err := os.WriteFile(path("scenarios.txt"), stdout.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	// An engine that raised no alert: the scorer still reads every input and reports the data set.
	if err := os.MkdirAll(path("run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path("run"), "alerts.jsonl"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(py, "-I", "-B", "score.py", "--truth", path("truth.jsonl"), "--scenarios",
		path("scenarios.txt"), "--events", path("events.jsonl"), "--run", "none="+path("run"),
		"--json", path("siem.json")).CombinedOutput()
	if err != nil {
		t.Fatalf("score.py failed on this tree's output: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(path("siem.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Data struct {
			Events           int                 `json:"events"`
			NoEventLabels    int                 `json:"no_event_labels"`
			Detection        []string            `json:"detection_scenarios"`
			Benign           []string            `json:"benign_scenarios"`
			ByLabelsDiffer   []string            `json:"detection_scenarios_by_labels_differ"`
			NotListed        []string            `json:"scenarios_not_listed"`
			DetectionByClass map[string][]string `json:"detection_scenarios_by_class"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	d := doc.Data
	switch {
	case d.Events == 0 || len(d.Detection) == 0 || len(d.Benign) == 0:
		t.Fatalf("scored nothing: %d events, %d detection and %d benign scenarios", d.Events, len(d.Detection), len(d.Benign))
	case d.NoEventLabels == 0:
		t.Fatal("no no-event labels counted; --scenarios all plants changes that leave no audit record")
	case len(d.ByLabelsDiffer) > 0:
		t.Fatalf("the scenarios listing and the labels disagree on which scenarios should alert: %v", d.ByLabelsDiffer)
	case len(d.NotListed) > 0:
		t.Fatalf("scenarios in the labels but not read from the scenarios listing: %v", d.NotListed)
	case len(d.DetectionByClass["unknown"]) > 0:
		t.Fatalf("detection scenarios without a class: %v", d.DetectionByClass["unknown"])
	}
	for _, s := range append(d.Detection, d.Benign...) {
		if s == "no_event" || s == "SCENARIO" {
			t.Fatalf("%q scored as a scenario", s)
		}
	}
}
