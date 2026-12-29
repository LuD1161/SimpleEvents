package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// A run split with --parts writes, part by part, exactly the unsplit run: the events and labels concatenated in
// part order are byte-identical, and every part writes the whole timeline truth. The real AWS and GCP sources run
// with every scenario planted, late and duplicate delivery and label-only NoEvent lines (poison is not linked into this package; the engine test covers it), so every kind of
// record crosses a part boundary.
func TestGeneratePartsAddUpToOneRun(t *testing.T) {
	args := []string{"generate", "--start", "2026-10-31T18:00:00Z", "--end", fixed, "-n", "6000", "--seed", "5",
		"--sources", "aws=1,gcp=0.5", "--scenarios", "all", "--per-scenario", "1",
		"--duplicates", "0.02", "--late", "0.03", "--no-events", "0.01"}
	t.Run("default", func(t *testing.T) { compareParts(t, t.TempDir(), args) })
	// EKS pods keep per-pod sessions across the window: a part must open the same sessions the whole run does.
	t.Run("eks", func(t *testing.T) {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "eks.yaml")
		if err := os.WriteFile(cfg, []byte(eksConfig(t)), 0o600); err != nil {
			t.Fatal(err)
		}
		compareParts(t, dir, append(slices.Clone(args), "--config", cfg))
		if b, err := os.ReadFile(filepath.Join(dir, "all.jsonl")); err != nil || bytes.Count(b, []byte(`"AssumeRoleWithWebIdentity"`)) < 10 {
			t.Fatal("the EKS run opened no pod sessions", err)
		}
	})
}

// eksConfig is the default configuration with the EKS pods of aws.baseline.eks turned on, a fifth of the routine
// AWS events.
func eksConfig(t *testing.T) string {
	t.Helper()
	def := string(config.DefaultYAML())
	const reads = "      reads: 1                     #"
	const share = "      # eks: 0                     #"
	if strings.Count(def, reads) != 1 || strings.Count(def, share) != 1 || strings.Count(def, "\n    # eks:") != 1 {
		t.Fatal("the default configuration's EKS lines moved")
	}
	def = strings.NewReplacer(reads, "      reads: 0.8                   #", share, "      eks: 0.2                     #").Replace(def)
	var out []string
	block := false
	for _, l := range strings.Split(def, "\n") {
		switch {
		case strings.HasPrefix(l, "    # eks:"):
			block, l = true, "    eks:"+strings.TrimPrefix(l, "    # eks:")
		case block && strings.HasPrefix(l, "    #   "):
			l = "      " + strings.TrimPrefix(l, "    #   ")
		default:
			block = false
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// compareParts runs args once unsplit and once in three parts, all in dir, and compares them.
func compareParts(t *testing.T, dir string, args []string) {
	t.Helper()
	file := func(name string) string { return filepath.Join(dir, name) }
	read := func(name string) []byte {
		b, err := os.ReadFile(file(name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	whole := run(t, append(args, "-o", file("all.jsonl"), "--labels", file("all.labels"), "--timeline-truth", file("all.truth"))...)
	if whole.code != 0 {
		t.Fatal(whole.err)
	}
	const m = 3
	var events, labels []byte
	for i := 1; i <= m; i++ {
		n := strconv.Itoa(i)
		r := run(t, append(args, "--parts", strconv.Itoa(m), "--part", n, "-o", file(n+".jsonl"), "--labels", file(n+".labels"),
			"--timeline-truth", file(n+".truth"), "--telemetry", file(n+".json"))...)
		if r.code != 0 {
			t.Fatal(r.err)
		}
		if !strings.Contains(r.err, "part "+n+" of 3 (delivered ") {
			t.Fatalf("the summary does not name the part:\n%s", r.err)
		}
		part := read(n + ".jsonl")
		if len(part) == 0 {
			t.Fatalf("part %d is empty", i)
		}
		events, labels = append(events, part...), append(labels, read(n+".labels")...)
		if !bytes.Equal(read(n+".truth"), read("all.truth")) {
			t.Fatalf("part %d wrote a different timeline truth", i)
		}
		var doc struct {
			Counts struct{ Events int64 } `json:"counts"`
			Part   *struct {
				Part, Parts    int
				From, To       *string
				SkippedRecords int64 `json:"skipped_records"`
				StoppedEarly   bool  `json:"stopped_early"`
			} `json:"part"`
		}
		if err := json.Unmarshal(read(n+".json"), &doc); err != nil {
			t.Fatal(err)
		}
		p := doc.Part
		if p == nil || p.Part != i || p.Parts != m || (p.From == nil) != (i == 1) || (p.To == nil) != (i == m) || p.SkippedRecords == 0 || p.StoppedEarly {
			t.Fatalf("part %d telemetry: %+v", i, p)
		}
		if lines := int64(bytes.Count(part, []byte("\n"))); doc.Counts.Events != lines {
			t.Fatalf("part %d counted %d events, wrote %d lines", i, doc.Counts.Events, lines)
		}
	}
	if !bytes.Equal(events, read("all.jsonl")) {
		t.Fatal("the parts' events do not add up to the unsplit run")
	}
	if !bytes.Equal(labels, read("all.labels")) {
		t.Fatal("the parts' labels do not add up to the unsplit run")
	}

	// Without --timeline-truth a part stops at the end of its slice (the last part has no end to stop at) and still
	// writes the same bytes.
	for i := 1; i <= m; i++ {
		n := strconv.Itoa(i)
		r := run(t, append(args, "--parts", strconv.Itoa(m), "--part", n, "-o", file("early"+n+".jsonl"), "--labels", file("early"+n+".labels"),
			"--telemetry", file("early"+n+".json"))...)
		if r.code != 0 {
			t.Fatal(r.err)
		}
		if !bytes.Equal(read("early"+n+".jsonl"), read(n+".jsonl")) || !bytes.Equal(read("early"+n+".labels"), read(n+".labels")) {
			t.Fatalf("stopping at the end of the slice changed part %d", i)
		}
		if stopped := strings.Contains(string(read("early"+n+".json")), `"stopped_early": true`); stopped != (i < m) {
			t.Fatalf("part %d: stopped_early %v", i, stopped)
		}
	}
	// --parts 1 is the unsplit run, and its telemetry has no part.
	one := run(t, append(args, "--parts", "1", "-o", file("one.jsonl"), "--labels", file("one.labels"), "--telemetry", file("one.json"))...)
	var oneDoc map[string]json.RawMessage
	if err := json.Unmarshal(read("one.json"), &oneDoc); err != nil {
		t.Fatal(err)
	}
	if _, hasPart := oneDoc["part"]; one.code != 0 || !bytes.Equal(read("one.jsonl"), read("all.jsonl")) || hasPart {
		t.Fatal("--parts 1 is not the unsplit run", one.err)
	}
}

func TestGeneratePartsUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--parts", "0"}, "--parts must be between 1 and 1000"},
		{[]string{"--parts", "1001", "--part", "1"}, "--parts must be between 1 and 1000"},
		{[]string{"--part", "2"}, "--part 2 needs --parts"},
		{[]string{"--parts", "3"}, "--parts 3 needs --part N, from 1 to 3, got 0"},
		{[]string{"--parts", "3", "--part", "4"}, "from 1 to 3, got 4"},
		{[]string{"--parts", "2", "--part", "1", "--rate", "10"}, "cannot be used with --rate"},
		{[]string{"--parts", "2", "--part", "1", "--layout", "bucket", "-o", t.TempDir()}, "--layout bucket places records"},
	} {
		r := gen(t, append([]string{"-n", "10"}, c.args...)...)
		if r.code != 2 || !strings.Contains(r.err, c.want) {
			t.Errorf("%v: code %d, stderr %q; want %q", c.args, r.code, r.err, c.want)
		}
	}
	// --part 1 without --parts is the whole run.
	if r := gen(t, "-n", "10", "--part", "1"); r.code != 0 {
		t.Fatal(r.err)
	}
}
