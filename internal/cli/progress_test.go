package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fastProgress makes the reporter tick every few milliseconds for the test, so a run of a fraction of a second
// reports several times.
func fastProgress(t *testing.T) {
	t.Helper()
	old := progressInterval
	progressInterval = 5 * time.Millisecond
	t.Cleanup(func() { progressInterval = old })
}

// A paced run long enough for several ticks: 2,000 events at 8,000/s is about a quarter of a second.
var progressRun = []string{"generate", "-n", "2000", "--rate", "8000", "--sources", "example=1", "--seed", "1"}

// summaryRE is the run summary line, whose format the website quotes: it must not change.
var summaryRE = regexp.MustCompile(`^simple-events: [0-9,]+ events in [0-9]+\.[0-9]s \([0-9,]+/s\); [0-9,]+ from [0-9]+ scenarios; peak heap [0-9]+ MB(, peak RSS [0-9]+ MB)?$`)

func TestProgressLiveLineStaysOffStdoutAndClearsBeforeSummary(t *testing.T) {
	fastProgress(t)
	r := run(t, append(progressRun, "--progress", "always")...)
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	// stdout is events only: every line is a JSON object, no carriage return or progress text.
	if strings.ContainsAny(r.out, "\r\x1b") || strings.Contains(r.out, "progress") {
		t.Fatal("progress text on stdout")
	}
	lines := strings.Split(strings.TrimSuffix(r.out, "\n"), "\n")
	for _, ln := range lines {
		if !json.Valid([]byte(ln)) {
			t.Fatalf("stdout line is not JSON: %q", ln)
		}
	}
	if !strings.Contains(r.err, "\r[") || !strings.Contains(r.err, " of 2,000 events, ") {
		t.Fatalf("no live progress line on stderr: %q", r.err)
	}
	// The line is cleared before the summary, which then prints on a line of its own, unchanged.
	i := strings.LastIndex(r.err, "\r\x1b[K")
	rest := strings.Split(strings.TrimSuffix(r.err[i+len("\r\x1b[K"):], "\n"), "\n")
	if i < 0 || !summaryRE.MatchString(rest[0]) {
		t.Fatalf("summary after the cleared line: %q", r.err)
	}

	// The same run without progress writes the same stderr lines, once the live line is taken out.
	off := run(t, append(progressRun, "--progress", "never")...)
	if off.code != 0 || strings.ContainsAny(off.err, "\r\x1b") || strings.Contains(off.err, "progress") {
		t.Fatalf("--progress never: %+v", off)
	}
	live := regexp.MustCompile("\r[^\r\n]*\x1b\\[K")
	digits := regexp.MustCompile(`[0-9][0-9,.]*`)
	if a, b := digits.ReplaceAllString(live.ReplaceAllString(r.err, ""), "N"), digits.ReplaceAllString(off.err, "N"); a != b {
		t.Fatalf("stderr differs beyond the progress line:\n%q\n%q", a, b)
	}
	// Same events with and without progress (a backfill with a pinned --end, so the bytes are comparable).
	backfill := []string{"generate", "-n", "20000", "--sources", "example=1", "--end", fixed, "--seed", "3"}
	on, noProgress := run(t, append(backfill, "--progress", "always")...), run(t, append(backfill, "--progress", "never")...)
	if on.code != 0 || on.out != noProgress.out {
		t.Fatal("progress changed the events")
	}
}

func TestProgressPeriodicLinesWhenStderrIsNotATerminal(t *testing.T) {
	fastProgress(t)
	r := run(t, append(progressRun, "--scenarios", "none")...) // auto, and the test's stderr is a buffer
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	if strings.ContainsAny(r.err, "\r\x1b") {
		t.Fatalf("live line written to a non-terminal: %q", r.err)
	}
	re := regexp.MustCompile(`(?m)^simple-events: progress: [0-9,]+ of 2,000 events \([0-9]+%\), .*elapsed`)
	if !re.MatchString(r.err) {
		t.Fatalf("no periodic progress line: %q", r.err)
	}
	if regexp.MustCompile(`, [0-9,]+ planted`).MatchString(r.err) {
		t.Fatalf("planted count shown with nothing planned: %q", r.err)
	}

	// JSON logs: progress is an info record with fields.
	j := run(t, append(progressRun, "--log-format", "json")...)
	found := false
	for _, ln := range strings.Split(strings.TrimSpace(j.err), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("stderr line is not JSON: %q", ln)
		}
		if m["msg"] == "progress" {
			found = true
			if m["total"] != 2000.0 || m["events"] == nil || m["planted"] == nil || m["elapsed_seconds"] == nil {
				t.Fatalf("progress record %v", m)
			}
		}
	}
	if !found || j.code != 0 {
		t.Fatalf("no progress record: %+v", j)
	}
}

func TestProgressOffWhenQuietOrNever(t *testing.T) {
	fastProgress(t)
	for _, extra := range [][]string{{"-q", "--progress", "always"}, {"--log-level", "error"}, {"--progress", "never"}} {
		r := run(t, append(progressRun, extra...)...)
		if r.code != 0 || strings.ContainsAny(r.err, "\r\x1b") || strings.Contains(r.err, "progress") {
			t.Fatalf("%v: %+v", extra, r.err)
		}
		if extra[0] == "-q" && r.err != "" {
			t.Fatalf("-q wrote %q", r.err)
		}
	}
	for _, cmd := range [][]string{{"generate"}, {"replay", "x.jsonl"}} {
		r := run(t, append(cmd, "--progress", "sometimes")...)
		if r.code != 2 || !strings.Contains(r.err, "--progress must be one of auto, always, never") {
			t.Fatalf("%v: %+v", cmd, r)
		}
	}
}

func TestReplayProgress(t *testing.T) {
	fastProgress(t)
	f := filepath.Join(t.TempDir(), "in.jsonl")
	if err := os.WriteFile(f, []byte(strings.Repeat("{\"a\":1}\n", 1000)), 0o644); err != nil {
		t.Fatal(err)
	}
	r := run(t, "replay", f, "--rate", "5000", "--progress", "always")
	if r.code != 0 || strings.Count(r.out, "\n") != 1000 || strings.ContainsAny(r.out, "\r\x1b") {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.err, " lines, ") || !strings.HasSuffix(r.err, "\r\x1b[Ksimple-events: replayed 1000 lines\n") {
		t.Fatalf("replay progress: %q", r.err)
	}
	p := run(t, "replay", f, "--rate", "5000")
	if !regexp.MustCompile(`(?m)^simple-events: progress: [0-9,]+ lines, `).MatchString(p.err) {
		t.Fatalf("replay periodic progress: %q", p.err)
	}
}
