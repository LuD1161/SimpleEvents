package cli

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var allCommands = []string{"generate", "replay", "scenarios", "world", "config", "score"}

func TestLogLevels(t *testing.T) {
	// Default (info): the config line and the summary, no debug.
	r := gen(t, "-n", "50", "--scenarios", "none")
	if r.code != 0 || !strings.Contains(r.err, "simple-events: config: built-in default") ||
		!strings.Contains(r.err, "simple-events: 50 events in ") || strings.Contains(r.err, "debug:") {
		t.Fatalf("info: %q", r.err)
	}
	// -q and --log-level warn hide info but keep warnings (here the small -n one).
	for _, q := range [][]string{{"-q"}, {"--quiet"}, {"--log-level", "warn"}} {
		r := gen(t, append([]string{"-n", "3"}, q...)...)
		if r.code != 0 || strings.Contains(r.err, "events in") || strings.Contains(r.err, "config:") ||
			!strings.Contains(r.err, "simple-events: warning: -n 3 is smaller than the") {
			t.Fatalf("%v: %q", q, r.err)
		}
	}
	// --log-level error hides warnings too.
	if r := gen(t, "-n", "3", "--log-level", "error"); r.code != 0 || r.err != "" {
		t.Fatalf("error level: %q", r.err)
	}
	// -v and --log-level debug add the once-per-run detail.
	for _, v := range [][]string{{"-v"}, {"--verbose"}, {"--log-level", "debug"}} {
		r := gen(t, append([]string{"-n", "50", "--seed", "7"}, v...)...)
		for _, want := range []string{"simple-events: debug: run seed=7 count=50", "simple-events: debug: window start=",
			"simple-events: debug: sources mix=", "simple-events: debug: scenarios per_scenario=", "simple-events: debug: output out=-",
			"events in"} {
			if !strings.Contains(r.err, want) {
				t.Fatalf("%v: missing %q in %q", v, want, r.err)
			}
		}
	}
}

func TestErrorsAlwaysShown(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	for _, lvl := range [][]string{{"-q"}, {"--log-level", "error"}, {"--log-format", "json", "-q"}} {
		r := run(t, append([]string{"generate", "-n", "10", "--config", missing}, lvl...)...)
		if r.code != 1 || !strings.Contains(r.err, "missing.yaml") {
			t.Fatalf("%v: %+v", lvl, r)
		}
		// A usage error keeps exit code 2.
		if r := run(t, append([]string{"generate", "--profile", "bogus"}, lvl...)...); r.code != 2 || !strings.Contains(r.err, "--profile must be one of") {
			t.Fatalf("%v: %+v", lvl, r)
		}
	}
	// The text format does not repeat the program name.
	if r := run(t, "nope"); !strings.HasPrefix(r.err, "simple-events: unknown command \"nope\"") {
		t.Fatalf("%q", r.err)
	}
}

func TestLogFormatJSON(t *testing.T) {
	r := gen(t, "-n", "3", "-v", "--log-format", "json")
	if r.code != 0 {
		t.Fatal(r)
	}
	levels := map[string]bool{}
	for _, line := range lines(r.err) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not one JSON object per line: %q: %v", line, err)
		}
		lvl, _ := m["level"].(string)
		if msg, _ := m["msg"].(string); lvl == "" || msg == "" || m["time"] == nil {
			t.Fatalf("missing time, level or msg: %q", line)
		}
		levels[lvl] = true
	}
	for _, want := range []string{"DEBUG", "INFO", "WARN"} {
		if !levels[want] {
			t.Fatalf("no %s record in %q", want, r.err)
		}
	}
	// Errors are JSON too.
	r = run(t, "generate", "--profile", "bogus", "--log-format", "json")
	var m map[string]any
	if r.code != 2 || json.Unmarshal([]byte(strings.TrimSpace(r.err)), &m) != nil || m["level"] != "ERROR" {
		t.Fatalf("%+v", r)
	}
	// A multi-line warning stays one record.
	labels, pf := scoreFiles(t)
	r = run(t, "score", "--truth", labels, "--predictions", pf, "--log-format", "json")
	if n := len(lines(r.err)); n != 1 || json.Unmarshal([]byte(r.err), &m) != nil || m["level"] != "WARN" {
		t.Fatalf("%d lines: %q", n, r.err)
	}
}

// scoreFiles writes a labels file and predictions that name an unknown detection, so score warns.
func scoreFiles(t *testing.T) (labels, preds string) {
	t.Helper()
	dir := t.TempDir()
	labels, preds = filepath.Join(dir, "l.jsonl"), filepath.Join(dir, "p.jsonl")
	if r := gen(t, "-n", "200", "--labels", labels, "-o", filepath.Join(dir, "e.jsonl"), "-q"); r.code != 0 {
		t.Fatal(r)
	}
	b, err := os.ReadFile(labels)
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		EventID string `json:"event_id"`
	}
	if err := json.Unmarshal([]byte(lines(string(b))[0]), &l); err != nil {
		t.Fatal(err)
	}
	row := `{"event_id":"` + l.EventID + `","detections":["My rule 1"]}` + "\n"
	if err := os.WriteFile(preds, []byte(row), 0o644); err != nil {
		t.Fatal(err)
	}
	return labels, preds
}

func TestNoLogOnStdout(t *testing.T) {
	dir := t.TempDir()
	// Every stdout line of generate is an event, at every level and format.
	for _, f := range [][]string{{"-v"}, {"-v", "--log-format", "json"}} {
		r := gen(t, append([]string{"-n", "3"}, f...)...)
		for _, line := range lines(r.out) {
			if strings.Contains(line, "simple-events:") || strings.Contains(line, `"level"`) {
				t.Fatalf("log line on stdout: %q", line)
			}
		}
		if r.err == "" {
			t.Fatal("no log at all")
		}
	}
	// With -o, stdout is empty.
	if r := gen(t, "-n", "50", "-v", "-o", filepath.Join(dir, "e.jsonl")); r.out != "" {
		t.Fatalf("stdout: %q", r.out)
	}
	// replay, world and score keep their logs off stdout.
	src := filepath.Join(dir, "r.jsonl")
	if err := os.WriteFile(src, []byte("a\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "replay", src, "-v"); r.out != "a\nb\n" || r.err != "simple-events: replayed 2 lines\n" {
		t.Fatalf("replay: %+v", r)
	}
	if r := run(t, "world", "-o", filepath.Join(dir, "w")); r.out != "" || !strings.Contains(r.err, "simple-events: wrote ") {
		t.Fatalf("world: %+v", r)
	}
	labels, pf := scoreFiles(t)
	r := run(t, "score", "--truth", labels, "--predictions", pf, "--fail-under", "detection_f1=1")
	if r.code != 1 || strings.Contains(r.out, "warning:") || strings.Contains(r.out, "FAIL:") ||
		!strings.Contains(r.err, "simple-events: warning: 1 detection name") || !strings.Contains(r.err, "simple-events: FAIL: ") {
		t.Fatalf("score: %+v", r)
	}
	// Errors stay on stderr even when everything else is quiet.
	if r := run(t, "score", "--truth", labels, "--predictions", pf, "--fail-under", "detection_f1=1", "--log-level", "error"); r.code != 1 ||
		strings.Contains(r.err, "warning:") || !strings.Contains(r.err, "FAIL: ") {
		t.Fatalf("score errors: %+v", r)
	}
}

func TestLogFlagsOnEveryCommand(t *testing.T) {
	for _, c := range allCommands {
		for _, combo := range [][]string{{"-q", "-v"}, {"--quiet", "--log-level", "info"}, {"-v", "--log-level", "debug"}} {
			r := run(t, append([]string{c}, combo...)...)
			first, second := "--quiet", "--verbose"
			if combo[1] == "--log-level" {
				second = "--log-level"
				if combo[0] == "-v" {
					first = "--verbose"
				}
			}
			if r.code != 2 || !strings.Contains(r.err, first) || !strings.Contains(r.err, second) || r.out != "" {
				t.Errorf("%s %v: %+v", c, combo, r)
			}
		}
		for _, bad := range [][]string{{"--log-level", "loud"}, {"--log-format", "xml"}} {
			if r := run(t, append([]string{c}, bad...)...); r.code != 2 || !strings.Contains(r.err, bad[0]) {
				t.Errorf("%s %v: %+v", c, bad, r)
			}
		}
		// A command's help points at the global flags in one line instead of repeating them.
		if h := run(t, c, "--help"); !strings.Contains(h.out, "Global flags: --log-level, -q/--quiet, -v/--verbose, --log-format") || strings.Contains(h.out, "--log-level LEVEL") {
			t.Errorf("%s --help: %s", c, h.out)
		}
	}
	// scenarios takes the flags and still lists to stdout.
	if r := run(t, "scenarios", "-q"); r.code != 0 || r.out == "" || r.err != "" {
		t.Fatalf("%+v", r)
	}
}

func TestTextHandler(t *testing.T) {
	var b bytes.Buffer
	lg := slog.New(newTextHandler(&b, slog.LevelDebug))
	lg.Debug("plan", "seed", 3, "names", "a b", "empty", "")
	lg.With("k", 1).WithGroup("g").Warn("careful", "x", true)
	lg.Info("simple-events score: already named")
	lg.Error("boom")
	want := "simple-events: debug: plan seed=3 names=\"a b\" empty=\"\"\n" +
		"simple-events: warning: careful k=1 g.x=true\n" +
		"simple-events score: already named\n" +
		"simple-events: boom\n"
	if b.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", b.String(), want)
	}
	var q bytes.Buffer
	slog.New(newTextHandler(&q, slog.LevelWarn)).Info("hidden")
	if q.Len() != 0 {
		t.Fatal("info logged at warn level")
	}
}

// ResolveLevel works on parsed values alone, so any flag parser can call it.
func TestResolveLevel(t *testing.T) {
	for _, c := range []struct {
		o    LogOptions
		want slog.Level
		bad  bool
	}{
		{LogOptions{Level: "info"}, slog.LevelInfo, false},
		{LogOptions{Level: "info", Quiet: true}, slog.LevelWarn, false},
		{LogOptions{Level: "info", Verbose: true}, slog.LevelDebug, false},
		{LogOptions{Level: "error", LevelSet: true}, slog.LevelError, false},
		{LogOptions{Level: "info", Quiet: true, Verbose: true}, 0, true},
		{LogOptions{Level: "warn", LevelSet: true, Quiet: true}, 0, true},
		{LogOptions{Level: "loud", LevelSet: true}, 0, true},
	} {
		got, err := ResolveLevel(c.o)
		if (err != nil) != c.bad || (!c.bad && got != c.want) {
			t.Errorf("%+v: %v %v", c.o, got, err)
		}
	}
}
