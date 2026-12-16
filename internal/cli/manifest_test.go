package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/score"
)

// perfectPreds writes a predictions file that repeats the truth's detections, one row per event id.
func perfectPreds(t *testing.T, labels, path string) {
	t.Helper()
	raw, err := os.ReadFile(labels)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	seen := map[string]bool{}
	for _, ln := range lines(string(raw)) {
		var l core.Label
		_ = json.Unmarshal([]byte(ln), &l)
		if l.EventID == nil || seen[*l.EventID] {
			continue
		}
		seen[*l.EventID] = true
		b, _ := json.Marshal(map[string]any{"event_id": l.EventID, "detections": l.Detections})
		sb.Write(append(b, '\n'))
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLabelsManifestIsWrittenAndEchoedByScore(t *testing.T) {
	dir := t.TempDir()
	labels, preds := filepath.Join(dir, "truth.jsonl"), filepath.Join(dir, "p.jsonl")
	if r := gen(t, "-n", "600", "--seed", "4", "--labels", labels, "-q", "-o", filepath.Join(dir, "e.jsonl")); r.code != 0 {
		t.Fatal(r)
	}
	b, err := os.ReadFile(labels + ManifestSuffix)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	w, _ := m["window"].(map[string]any)
	args, _ := m["args"].(map[string]any)
	if m["label_schema_version"] != float64(core.LabelSchemaVersion) || m["seed"] != float64(4) || m["generator"] != "simple-events" ||
		m["generator_version"] == "" || w["end"] != fixed || w["start"] != "2026-10-31T00:00:00Z" || args["count"] != float64(600) ||
		m["config_sha256"] == nil || m["config_sha256"] != args["config_sha256"] {
		t.Fatalf("manifest: %s", b)
	}
	if _, ok := m["git_commit"]; !ok {
		t.Fatalf("git_commit must be present (null when unknown): %s", b)
	}

	perfectPreds(t, labels, preds)
	j := run(t, "score", "--truth", labels, "--predictions", preds, "--json")
	var doc map[string]any
	if j.code != 0 || json.Unmarshal([]byte(j.out), &doc) != nil {
		t.Fatalf("%+v", j)
	}
	tm, _ := doc["truth_manifest"].(map[string]any)
	if doc["schema_version"] != float64(score.ResultSchemaVersion) || tm["seed"] != float64(4) || doc["match"] != score.MatchIncident {
		t.Fatalf("score JSON: schema_version %v match %v truth_manifest %v", doc["schema_version"], doc["match"], tm)
	}
	if _, ok := doc["small_denominators"].(map[string]any); !ok {
		t.Fatalf("small_denominators missing: %v", doc["small_denominators"])
	}

	// A manifest from another label schema version is scored, with a warning that says so.
	bad := strings.Replace(string(b), fmt.Sprintf(`"label_schema_version": %d`, core.LabelSchemaVersion), `"label_schema_version": 99`, 1)
	if err := os.WriteFile(labels+ManifestSuffix, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", preds); r.code != 0 || !strings.Contains(r.err, "label schema version 99") {
		t.Fatalf("version mismatch: %+v", r)
	}
	if err := os.WriteFile(labels+ManifestSuffix, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", preds); r.code != 0 || !strings.Contains(r.err, "has no label_schema_version") {
		t.Fatalf("no version: %+v", r)
	}
	if err := os.WriteFile(labels+ManifestSuffix, []byte(`{`), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", preds); r.code != 1 || !strings.Contains(r.err, "not valid JSON") {
		t.Fatalf("broken manifest: %+v", r)
	}
	// Without a manifest the score still runs and the key is absent.
	if err := os.Remove(labels + ManifestSuffix); err != nil {
		t.Fatal(err)
	}
	j = run(t, "score", "--truth", labels, "--predictions", preds, "--json")
	if j.code != 0 || strings.Contains(j.out, "truth_manifest") {
		t.Fatalf("%+v", j)
	}
	// A manifest that cannot be read (a directory in its place) is an error, not silently skipped.
	if err := os.Mkdir(labels+ManifestSuffix, 0o755); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", preds); r.code != 1 {
		t.Fatalf("unreadable manifest: %+v", r)
	}
	// Labels on stdout get no manifest.
	if err := writeLabelManifest("-", 1, nil, 0, 1); err != nil {
		t.Fatal(err)
	}
	if err := writeLabelManifest(filepath.Join(dir, "missing", "x.jsonl"), 1, map[string]any{}, 0, 1); err == nil {
		t.Fatal("a manifest that cannot be written is an error")
	}
}

func TestScoreWarnsOnSmallGatesAndListsLookalikes(t *testing.T) {
	dir := t.TempDir()
	labels, preds := filepath.Join(dir, "truth.jsonl"), filepath.Join(dir, "p.jsonl")
	if r := gen(t, "-n", "600", "--labels", labels, "-q", "-o", filepath.Join(dir, "e.jsonl")); r.code != 0 {
		t.Fatal(r)
	}
	perfectPreds(t, labels, preds)
	r := run(t, "score", "--truth", labels, "--predictions", preds, "--fail-under", "detection_recall.offboarded_still_active=0.5", "--explain", "3")
	if r.code != 0 || !strings.Contains(r.err, "gate detection_recall.offboarded_still_active is checked against a ratio over 3") ||
		!strings.Contains(r.out, "small samples:") || strings.Contains(r.out, "FPs on lookalikes") || !strings.Contains(r.out, "pass  detection_recall.offboarded_still_active 1.000 >= 0.5") {
		t.Fatalf("%+v", r)
	}
	j := run(t, "score", "--truth", labels, "--predictions", preds, "--explain", "3", "--json", "--match", "event")
	var doc map[string]any
	if j.code != 0 || json.Unmarshal([]byte(j.out), &doc) != nil || doc["match"] != score.MatchEvent {
		t.Fatalf("%+v", j)
	}
	if ex := doc["explain"].(map[string]any); ex["false_positives_on_lookalikes"] != float64(0) {
		t.Fatalf("explain: %v", ex)
	}
}

func TestScenariosShowsClass(t *testing.T) {
	r := run(t, "scenarios")
	if r.code != 0 {
		t.Fatal(r)
	}
	for _, want := range []string{"okta_mfa_factor_reset", "attack", "benign_control", "attribution_case", "misconfiguration", "notable_change"} {
		if !strings.Contains(r.out, want) {
			t.Fatalf("missing %q:\n%s", want, r.out)
		}
	}
	for _, ln := range lines(r.out)[1:] { // after the header; a description line is indented
		if strings.HasPrefix(ln, " ") {
			continue
		}
		if f := strings.Fields(ln); len(f) < 2 || f[1] == "-" {
			t.Fatalf("scenario without a class: %q", ln)
		}
	}
}
