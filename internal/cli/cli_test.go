package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/version"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
	_ "github.com/LuD1161/SimpleEvents/sources/example"
)

type result struct {
	out, err string
	code     int
}

func run(t *testing.T, args ...string) result {
	t.Helper()
	return runCtx(t, context.Background(), nil, args...)
}

// runCtx runs the command line. A generate run plants every scenario (--scenarios all) unless the test names
// --scenarios itself, because most tests here are about planted incidents; runDefault keeps the real default.
func runCtx(t *testing.T, ctx context.Context, stdout io.Writer, args ...string) result {
	t.Helper()
	return runDefault(t, ctx, stdout, withAllScenarios(args)...)
}

// withAllScenarios appends --scenarios all to a generate command line that does not choose scenarios or ask for
// help or completion.
func withAllScenarios(args []string) []string {
	cmd := ""
	for _, a := range args {
		switch {
		case a == "--scenarios" || strings.HasPrefix(a, "--scenarios=") || a == "-h" || a == "--help" || a == "__complete":
			return args
		case cmd == "" && !strings.HasPrefix(a, "-"):
			cmd = a
		}
	}
	if cmd != "generate" {
		return args
	}
	return append(slices.Clone(args), "--scenarios", "all")
}

// runDefault runs the command line exactly as given.
func runDefault(t *testing.T, ctx context.Context, stdout io.Writer, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	if stdout == nil {
		stdout = &out
	}
	code := Main(&Env{Ctx: ctx, Registry: core.Default, Stdout: stdout, Stderr: &errb}, args)
	return result{out.String(), errb.String(), code}
}

const fixed = "2026-11-01T00:00:00Z"

func gen(t *testing.T, extra ...string) result {
	t.Helper()
	// The example source and GCP are the mix these tests were written against; tests that care about the real sources say so.
	return run(t, append([]string{"generate", "--end", fixed, "--days", "1", "--sources", "example=1,gcp=0.3"}, extra...)...)
}

func lines(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }

func TestGenerateStdoutLabelsAndDeterminism(t *testing.T) {
	dir := t.TempDir()
	l1, l2 := filepath.Join(dir, "l1.jsonl"), filepath.Join(dir, "l2.jsonl")
	a := gen(t, "-n", "500", "--seed", "4", "--labels", l1, "--duplicates", "0.02")
	b := gen(t, "-n", "500", "--seed", "4", "--labels", l2, "--duplicates", "0.02", "--telemetry", filepath.Join(dir, "t.json"))
	if a.code != 0 || b.code != 0 {
		t.Fatal(a, b)
	}
	if a.out != b.out {
		t.Fatal("telemetry changed the events")
	}
	lb1, _ := os.ReadFile(l1)
	lb2, _ := os.ReadFile(l2)
	if !bytes.Equal(lb1, lb2) {
		t.Fatal("telemetry changed the labels")
	}
	if gen(t, "-n", "500", "--seed", "5").out == a.out {
		t.Fatal("different seed gives different events")
	}
	ev, lab := lines(a.out), lines(string(lb1))
	if len(ev) != len(lab) || len(ev) < 500 {
		t.Fatalf("events %d labels %d", len(ev), len(lab))
	}
	known := map[string]bool{}
	for _, f := range []string{"event_id", "source", "scenario", "incident", "story", "write", "attribution", "technique", "planned_in_code", "clickops", "actor_is_platform", "detections", "person", "delivered_late", "duplicate", "poison", "derived_from", "class", "anchor_for", "lookalike"} {
		known[f] = true
	}
	for i := range ev {
		var rec map[string]any
		var l map[string]any
		if json.Unmarshal([]byte(ev[i]), &rec) != nil || json.Unmarshal([]byte(lab[i]), &l) != nil {
			t.Fatal("not JSON at line", i)
		}
		// The id key differs per source: example eventID, GCP project/insertId, AWS eventID. Assert each
		// slash-separated piece of the label id appears in the record.
		id, _ := l["event_id"].(string)
		if id == "" {
			t.Fatalf("line %d: label has no event_id", i)
		}
		for _, part := range strings.Split(id, "/") {
			if !strings.Contains(ev[i], part) {
				t.Fatalf("line %d: label %v does not describe its event", i, l["event_id"])
			}
		}
		for k := range l {
			if !known[k] {
				t.Fatalf("unexpected label field %s", k)
			}
		}
		if _, ok := l["detections"].([]any); !ok {
			t.Fatalf("detections must be an array: %v", l["detections"])
		}
	}
	if !strings.Contains(a.err, "events in") || !strings.Contains(a.err, "from 11 scenarios") {
		t.Fatalf("summary: %q", a.err)
	}
	// -q hides the info lines (config and summary); warnings such as the planted-share one still show.
	if q := gen(t, "-n", "50", "-q"); strings.Contains(q.err, "events in") || strings.Contains(q.err, "config:") {
		t.Fatalf("quiet: %q", q.err)
	}
	if p := gen(t, "-n", "50", "--profile", "spiky"); !strings.Contains(p.err, "profile=spiky") {
		t.Fatal(p.err)
	}
}

func TestTelemetryDocument(t *testing.T) {
	tp := filepath.Join(t.TempDir(), "t.json")
	r := gen(t, "-n", "3000", "--seed", "2", "--telemetry", tp, "--labels", filepath.Join(t.TempDir(), "l"), "--late", "0.05")
	if r.code != 0 {
		t.Fatal(r)
	}
	b, _ := os.ReadFile(tp)
	var d struct {
		Version int    `json:"telemetry_version"`
		Status  string `json:"status"`
		Inputs  struct {
			Seed int64
			Args map[string]any
		} `json:"inputs"`
		Counts struct {
			Events      int
			BySource    map[string]int `json:"by_source"`
			ByScenario  map[string]int `json:"by_scenario"`
			ByDetection map[string]int `json:"by_detection"`
			Late        int            `json:"late_deliveries"`
		} `json:"counts"`
		Bytes struct {
			Events int `json:"events_written"`
			Labels int `json:"labels_written"`
		} `json:"bytes"`
		Timings struct {
			Wall   float64 `json:"wall_seconds"`
			Phases map[string]float64
		} `json:"timings"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err, string(b))
	}
	out := []byte(r.out)
	if d.Version != 1 || d.Status != "ok" || d.Inputs.Seed != 2 || d.Inputs.Args["count"].(float64) != 3000 {
		t.Fatalf("header: %+v", d)
	}
	if d.Counts.Events != len(lines(r.out)) || d.Bytes.Events != len(out) || d.Bytes.Labels == 0 || d.Counts.BySource["example.log"]+d.Counts.BySource["gcp.audit"] != d.Counts.Events {
		t.Fatalf("counts do not match the output: %+v (output %d lines, %d bytes)", d.Counts, len(lines(r.out)), len(out))
	}
	if d.Counts.ByDetection["offboarded_still_active"] != 3 || d.Counts.Late == 0 || d.Counts.ByScenario["baseline"] == 0 {
		t.Fatalf("breakdowns: %+v", d.Counts)
	}
}

func TestGenerateFilesGzipHTTPAndBucketErrors(t *testing.T) {
	dir := t.TempDir()
	gz := filepath.Join(dir, "e.jsonl.gz")
	if r := gen(t, "-n", "100", "-o", gz); r.code != 0 {
		t.Fatal(r)
	}
	f, _ := os.Open(gz)
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(zr)
	if len(lines(string(body))) < 100 {
		t.Fatal("gz content")
	}

	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got += len(lines(string(b)))
	}))
	defer srv.Close()
	if r := gen(t, "-n", "120", "-o", srv.URL, "--batch", "50"); r.code != 0 || got < 120 {
		t.Fatal(r, got)
	}
	if r := gen(t, "-n", "10", "-o", "http://127.0.0.1:1/x"); r.code != 1 {
		t.Fatalf("unreachable collector must fail: %+v", r)
	}

	// A source without a bucket layout is a usage error found before anything is written.
	r := gen(t, "-n", "100", "-o", filepath.Join(dir, "bucket"), "--layout", "bucket")
	if r.code != 2 || !strings.Contains(r.err, "example.log has no bucket export layout") || !strings.Contains(r.err, "aws, gcp and okta") {
		t.Fatalf("bucket layout has no layout for the example source: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "bucket")); !os.IsNotExist(err) {
		t.Fatalf("a rejected bucket run left files behind: %v", err)
	}
	// A missing output directory is a usage error, found before anything is written.
	if r := gen(t, "-n", "10", "-o", filepath.Join(dir, "no", "such", "dir", "x")); r.code != 2 {
		t.Fatal(r)
	}
	if r := gen(t, "-n", "10", "--labels", filepath.Join(dir, "no", "such", "l")); r.code != 2 {
		t.Fatal(r)
	}
}

func TestGenerateRejectsBadInput(t *testing.T) {
	cases := map[string][]string{
		"unknown source":     {"--sources", "zzz"},
		"bad weight":         {"--sources", "example=x"},
		"unknown scenario":   {"--scenarios", "nope"},
		"bad profile":        {"--profile", "wild"},
		"bad format":         {"--format", "xml"},
		"bad layout":         {"--layout", "tree"},
		"bad time":           {"--end", "yesterday"},
		"bad start":          {"--start", "x"},
		"negative":           {"--late", "-1"},
		"count too small":    {"-n", "3", "--per-scenario", "3"},
		"bucket to stdout":   {"--layout", "bucket"},
		"stray argument":     {"-n", "3", "stray"},
		"poison with bucket": {"--poison", "0.1", "--layout", "bucket"},
		"poison not built":   {"--poison", "0.1"},
		"unknown flag":       {"--frobnicate"},
		"bad int":            {"-n", "many"},
	}
	for name, args := range cases {
		code := 2 // a flag value the generator cannot use is a usage error
		if name == "poison not built" {
			code = 1
		}
		if r := gen(t, args...); r.code != code || r.err == "" {
			t.Errorf("%s: code %d err %q", name, r.code, r.err)
		}
	}
	// The usage errors name the flag and say what to change.
	for args, want := range map[string]string{
		"--profile wild":                 `--profile must be one of steady, spiky, outage, got "wild"`,
		"--end yesterday":                `--end: cannot parse time "yesterday"`,
		"--sources zzz":                  `--sources: unknown source "zzz"`,
		"-n 3 --per-scenario 3":          "raise -n to at least",
		"--layout bucket":                "give the directory with -o DIR",
		"-n 3 stray":                     `unexpected argument "stray"`,
		"--scenarios nope --days 1 -n 9": "--scenarios: unknown scenario(s): nope",
	} {
		if r := gen(t, strings.Fields(args)...); r.code != 2 || !strings.Contains(r.err, want) {
			t.Errorf("%s: code %d err %q, want %q", args, r.code, r.err, want)
		}
	}
	if r := run(t, "scenarios", "extra"); r.code != 2 || !strings.Contains(r.err, `unexpected argument "extra"`) {
		t.Errorf("scenarios with an argument: %+v", r)
	}
	// With --scenarios all (added by runCtx), a small -n plants what fits in half of it and says so, instead of failing: one
	// incident each of as many scenarios as fit, not none.
	if r := gen(t, "-n", "3"); r.code != 0 || len(lines(r.out)) != 3 || !strings.Contains(r.err, "simple-events: warning: -n 3 is smaller than the") ||
		!strings.Contains(r.err, "planted 1 incident each of 1 of the 11 scenarios (only example_ci_change)") || !strings.Contains(r.err, "1 from 1 scenarios") {
		t.Errorf("small -n with --scenarios all: code %d err %s", r.code, r.err)
	}
	if r := run(t, "generate", "--rate", "100", "--start", "bad", "-n", "5"); r.code != 2 || !strings.Contains(r.err, "--start:") {
		t.Fatal("bad --start with --rate")
	}
}

type fakeInj struct{}

func (fakeInj) Inject(_ *core.Ctx, e *core.Ev, _ any) []engine.Out {
	return []engine.Out{{Ev: &core.Ev{TS: e.TS, Source: e.Source, Label: core.Label{Scenario: "poison", Poison: "x", Detections: []string{}}}, Rendered: "{bad"}}
}

func TestPoisonHook(t *testing.T) {
	engine.NewInjector = func(*core.Ctx, float64, []string) (engine.Injector, error) { return fakeInj{}, nil }
	defer func() { engine.NewInjector = nil }()
	r := gen(t, "-n", "120", "--poison", "0.5")
	if r.code != 0 || !strings.Contains(r.out, "{bad") || !strings.Contains(r.err, "poison") {
		t.Fatalf("%+v", r)
	}
	engine.NewInjector = func(*core.Ctx, float64, []string) (engine.Injector, error) { return nil, errors.New("nope") }
	if r := gen(t, "-n", "120", "--poison", "0.5"); r.code != 1 {
		t.Fatal(r)
	}
}

func TestStreamModeAndProfiles(t *testing.T) {
	t0 := time.Now()
	r := run(t, "generate", "--rate", "400", "-n", "40", "--scenarios", "none", "--duplicates", "0", "-q")
	if r.code != 0 || len(lines(r.out)) != 40 || time.Since(t0) < 60*time.Millisecond {
		t.Fatalf("stream: %d lines in %v", len(lines(r.out)), time.Since(t0))
	}
	for _, p := range []string{"outage", "spiky"} {
		if r := gen(t, "-n", "300", "--profile", p, "-q"); r.code != 0 {
			t.Fatal(p, r)
		}
	}
}

type pipeWriter struct{}

func (p *pipeWriter) Write(b []byte) (int, error) {
	return 0, &os.PathError{Op: "write", Path: "/dev/stdout", Err: syscall.EPIPE}
}

func TestBrokenPipeAndInterruptWriteTelemetry(t *testing.T) {
	dir := t.TempDir()
	tp := filepath.Join(dir, "pipe.json")
	r := runCtx(t, context.Background(), &pipeWriter{}, "generate", "-n", "200000", "--end", fixed, "--telemetry", tp, "-q")
	if r.code != 0 {
		t.Fatalf("a closed pipe is a normal way for a run to end: %+v", r)
	}
	b, _ := os.ReadFile(tp)
	if !strings.Contains(string(b), `"status": "broken_pipe"`) {
		t.Fatalf("telemetry: %s", b)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tp2 := filepath.Join(dir, "int.json")
	// An interrupted run exits 130, as a shell reports a process stopped by Ctrl-C, after writing its telemetry.
	if r := runCtx(t, ctx, io.Discard, "generate", "-n", "1000", "--end", fixed, "--telemetry", tp2, "-q"); r.code != 130 || !strings.Contains(r.err, "interrupted (SIGINT)") {
		t.Fatal(r)
	}
	if b, _ := os.ReadFile(tp2); !strings.Contains(string(b), `"status": "interrupted"`) {
		t.Fatalf("telemetry: %s", b)
	}

	// A telemetry path in a missing directory is a usage error, found before the run.
	r = gen(t, "-n", "50", "--telemetry", filepath.Join(dir, "no", "dir", "t.json"))
	if r.code != 2 || !strings.Contains(r.err, "--telemetry") {
		t.Fatalf("%+v", r)
	}
	// An error exit still records telemetry.
	tp3 := filepath.Join(dir, "err.json")
	if r := gen(t, "-n", "50", "-o", "http://127.0.0.1:1/x", "--http-max-bytes", "10", "--telemetry", tp3); r.code != 1 {
		t.Fatal(r)
	}
	if b, _ := os.ReadFile(tp3); !strings.Contains(string(b), `"status": "error"`) {
		t.Fatalf("telemetry: %s", b)
	}
}

func TestCPUProfile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cpu.pprof")
	if r := gen(t, "-n", "2000", "--cpuprofile", p, "-q"); r.code != 0 {
		t.Fatal(r)
	}
	if st, err := os.Stat(p); err != nil || st.Size() == 0 {
		t.Fatal("no profile written", err)
	}
	if r := gen(t, "-n", "5", "--cpuprofile", filepath.Join(t.TempDir(), "no", "x")); r.code != 2 {
		t.Fatal(r)
	}
}

func TestScenariosWorldVersionHelp(t *testing.T) {
	if r := run(t, "scenarios"); r.code != 0 || !strings.Contains(r.out, "example_clickops_change") || !strings.Contains(r.out, "unplanned_change_managed_resource") {
		t.Fatal(r)
	}
	dir := t.TempDir()
	if r := run(t, "world", "-o", dir); r.code != 0 {
		t.Fatal(r)
	}
	for _, f := range []string{"world.json", "terraform/111111111111.tfstate", "terraform/example-prod-111111.tfstate"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil || !json.Valid(b) {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if r := run(t, "world", "-o", filepath.Join(dir, "world.json", "x")); r.code != 1 {
		t.Fatal("world into a file path must fail")
	}
	if r := run(t, "--version"); r.code != 0 || strings.TrimSpace(r.out) != version.String() {
		t.Fatal(r)
	}
	if r := run(t); r.code != 2 || !strings.Contains(r.err, "Commands:") {
		t.Fatal(r)
	}
	if r := run(t, "help"); r.code != 0 || !strings.Contains(r.out, "generate") || !strings.Contains(r.out, "Global flags") {
		t.Fatal(r)
	}
	if r := run(t, "generate", "--help"); r.code != 0 || !strings.Contains(r.out, "--telemetry PATH") || !strings.Contains(r.out, "Sending to a SIEM") {
		t.Fatal(r)
	}
	if r := run(t, "nope"); r.code != 2 || !strings.Contains(r.err, "unknown command") {
		t.Fatal(r)
	}
}

func TestScoreCommandRoundTrip(t *testing.T) {
	dir := t.TempDir()
	labels := filepath.Join(dir, "l.jsonl")
	events := filepath.Join(dir, "e.jsonl")
	if r := gen(t, "-n", "800", "--labels", labels, "--duplicates", "0.02", "-q", "-o", events); r.code != 0 {
		t.Fatal(r)
	}
	raw, _ := os.ReadFile(labels)
	var preds strings.Builder
	seen := map[string]bool{}
	for _, ln := range lines(string(raw)) {
		var l core.Label
		_ = json.Unmarshal([]byte(ln), &l)
		if seen[*l.EventID] {
			continue
		}
		seen[*l.EventID] = true
		b, _ := json.Marshal(map[string]any{"event_id": l.EventID, "attribution": l.Attribution, "clickops": l.Clickops, "detections": l.Detections, "actor_is_platform": l.ActorIsPlatform})
		preds.Write(b)
		preds.WriteString("\n")
	}
	pf := filepath.Join(dir, "p.jsonl")
	_ = os.WriteFile(pf, []byte(preds.String()), 0o644)
	r := run(t, "score", "--truth", labels, "--predictions", pf, "--fail-under", "detection_f1=0.99", "--fail-over", "platform_alerts=0")
	if r.code != 0 || !strings.Contains(r.out, "ATTRIBUTION  accuracy 1.000") {
		t.Fatalf("perfect predictor must pass its gates: %+v", r)
	}
	j := run(t, "score", "--truth", labels, "--predictions", pf, "--json")
	var doc map[string]any
	if json.Unmarshal([]byte(j.out), &doc) != nil || doc["gates"].(map[string]any)["passed"] != true {
		t.Fatal(j.out)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", pf, "--fail-under", "nonsense=1"); r.code != 1 || !strings.Contains(r.err, "unknown metric") {
		t.Fatalf("a typo in a gate must fail: %+v", r)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", pf, "--fail-under", "bad"); r.code != 2 {
		t.Fatal(r)
	}
	silent := filepath.Join(dir, "s.jsonl")
	var first core.Label
	_ = json.Unmarshal([]byte(lines(string(raw))[0]), &first)
	// "clickops": false is a claim, so attribution and ClickOps are scored; a row without it would be detection-only.
	_ = os.WriteFile(silent, []byte(`{"event_id":"`+*first.EventID+`","clickops":false}`+"\n"), 0o644)
	if r := run(t, "score", "--truth", labels, "--predictions", silent, "--fail-under", "detection_recall=0.5", "--json"); r.code != 1 || !strings.Contains(r.err, "FAIL: detection_recall") {
		t.Fatalf("%+v", r)
	}
	// A silent predictor claims nothing, so its precision has no denominator: n/a, null in JSON, and a gate on it fails.
	if r := run(t, "score", "--truth", labels, "--predictions", silent, "--fail-under", "clickops_precision=0.5"); r.code != 1 ||
		!strings.Contains(r.out, "CLICKOPS     precision n/a") || !strings.Contains(r.err, "FAIL: clickops_precision is n/a") {
		t.Fatalf("an n/a metric must not pass a gate: %+v", r)
	}
	j = run(t, "score", "--truth", labels, "--predictions", silent, "--json")
	doc = nil
	if json.Unmarshal([]byte(j.out), &doc) != nil || doc["clickops"].(map[string]any)["precision"] != nil {
		t.Fatalf("n/a must be null in JSON: %s", j.out)
	}
	// Detection-only predictions: attribution is not scored (one line, n/a in JSON), and a detection name the truth
	// never carries is warned about on stderr, with a suggestion for a likely typo. The report itself is unchanged.
	detOnly := filepath.Join(dir, "d.jsonl")
	_ = os.WriteFile(detOnly, []byte(`{"event_id":"`+*first.EventID+`","detections":["My rule 1","My rule 1","offboarded_stil_active"]}`+"\n"), 0o644)
	r = run(t, "score", "--truth", labels, "--predictions", detOnly)
	if r.code != 0 || !strings.Contains(r.out, "ATTRIBUTION  not scored: no prediction carries an attribution or clickops field") ||
		strings.Contains(r.out, "confusion") || strings.Contains(r.out, "CLICKOPS") || strings.Contains(r.out, "missing predictions:") ||
		!strings.Contains(r.err, "warning: 2 detection names in the predictions never appear in the truth labels") ||
		!strings.Contains(r.err, `  "My rule 1" in 1 row`+"\n") || !strings.Contains(r.err, `"offboarded_stil_active" in 1 row (did you mean "offboarded_still_active"?)`) ||
		!strings.Contains(r.err, "detection names in the truth labels: ") {
		t.Fatalf("detection-only predictions: %+v", r)
	}
	j = run(t, "score", "--truth", labels, "--predictions", detOnly, "--json")
	doc = nil
	if json.Unmarshal([]byte(j.out), &doc) != nil || doc["attribution_not_scored"] == nil || doc["attribution"].(map[string]any)["accuracy"] != nil ||
		doc["missing_predictions"] == nil || doc["attribution"].(map[string]any)["confusion"] == nil {
		t.Fatalf("detection-only JSON keeps every key, with null ratios: %s", j.out)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", pf); strings.Contains(r.err, "warning") {
		t.Fatalf("known detection names need no warning: %s", r.err)
	}
	// The events file passed as truth, and predictions that match no labelled event, are refused.
	if r := run(t, "score", "--truth", events, "--predictions", pf); r.code != 1 || !strings.Contains(r.err, "has no label rows") {
		t.Fatalf("events as truth: %+v", r)
	}
	ghost := filepath.Join(dir, "g.jsonl")
	_ = os.WriteFile(ghost, []byte(`{"event_id":"nothing"}`+"\n"), 0o644)
	if r := run(t, "score", "--truth", labels, "--predictions", ghost); r.code != 1 || !strings.Contains(r.err, "swapped") {
		t.Fatalf("no matching prediction: %+v", r)
	}
	for _, args := range [][]string{{"score"}, {"score", "--truth", "/nope", "--predictions", pf}, {"score", "--truth", labels, "--predictions", "/nope"}} {
		if r := run(t, args...); r.code == 0 {
			t.Fatal(args)
		}
	}
	bad := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(bad, []byte("{oops\n"), 0o644)
	if r := run(t, "score", "--truth", bad, "--predictions", pf); r.code != 1 || !strings.Contains(r.err, "bad.jsonl:1") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, "score", "--truth", labels, "--predictions", bad); r.code != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestReplayIsByteForByte(t *testing.T) {
	dir := t.TempDir()
	// An invalid line and a missing final newline must both survive.
	content := "{\"a\":1}\n{broken\n\n{\"last\":true}"
	f := filepath.Join(dir, "in.jsonl")
	_ = os.WriteFile(f, []byte(content), 0o644)
	if r := run(t, "replay", f, "-q"); r.code != 0 || r.out != content {
		t.Fatalf("replay changed bytes: %q", r.out)
	}
	gzPath := filepath.Join(dir, "in.jsonl.gz")
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(content))
	_ = zw.Close()
	_ = os.WriteFile(gzPath, buf.Bytes(), 0o644)
	out := filepath.Join(dir, "out.jsonl")
	if r := run(t, "replay", "-o", out, gzPath); r.code != 0 || !strings.Contains(r.err, "replayed 4 lines") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(out); string(b) != content {
		t.Fatalf("gz replay: %q", b)
	}
	var posted bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(&posted, r.Body) }))
	defer srv.Close()
	if r := run(t, "replay", f, "-o", srv.URL, "--batch", "2", "-q"); r.code != 0 || posted.String() != content {
		t.Fatalf("http replay: %q", posted.String())
	}
	t0 := time.Now()
	if r := run(t, "replay", f, "--rate", "50", "-q"); r.code != 0 || time.Since(t0) < 50*time.Millisecond {
		t.Fatalf("pacing: %v", time.Since(t0))
	}
	for _, args := range [][]string{{"replay"}, {"replay", "/nope"}, {"replay", f, "-o", filepath.Join(dir, "no", "x")}, {"replay", f, "extra"}} {
		if r := run(t, args...); r.code == 0 {
			t.Fatal(args)
		}
	}
	notGz := filepath.Join(dir, "bad.gz")
	_ = os.WriteFile(notGz, []byte("plain"), 0o644)
	if r := run(t, "replay", notGz); r.code != 1 {
		t.Fatal(r)
	}
	if r := runCtx(t, context.Background(), &pipeWriter{}, "replay", f); r.code != 0 {
		t.Fatalf("closed pipe is not an error: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := runCtx(t, ctx, io.Discard, "replay", f, "--rate", "1", "-q"); r.code != 130 || !strings.Contains(r.err, "replayed 0 lines before the signal") {
		t.Fatal(r)
	}
}

func TestFlagsAndPositionalsInterleave(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "in.jsonl")
	_ = os.WriteFile(f, []byte("x\n"), 0o644)
	if r := run(t, "replay", "-q", f, "--rate", "1000"); r.code != 0 || r.out != "x\n" {
		t.Fatalf("%+v", r)
	}
}

func TestGenerateAWSFormatsAndBucketLayout(t *testing.T) {
	for _, format := range []string{"raw", "eventbridge", "lookup"} {
		r := gen(t, "-n", "300", "--seed", "3", "--sources", "aws=1", "--format", format)
		if r.code != 0 {
			t.Fatalf("%s: %+v", format, r)
		}
		var first map[string]any
		if err := json.Unmarshal([]byte(lines(r.out)[0]), &first); err != nil {
			t.Fatal(err)
		}
		key := map[string]string{"raw": "eventVersion", "eventbridge": "detail-type", "lookup": "CloudTrailEvent"}[format]
		if _, ok := first[key]; !ok {
			t.Errorf("%s output lacks %q: %v", format, key, first)
		}
	}
	dir := filepath.Join(t.TempDir(), "bucket")
	if r := gen(t, "-n", "300", "--sources", "aws=1", "--layout", "bucket", "-o", dir, "--format", "lookup"); r.code != 0 {
		t.Fatal(r)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "AWSLogs", "*", "CloudTrail", "*", "*", "*", "*", "*.json.gz")); len(m) == 0 {
		t.Fatal("no CloudTrail files in the bucket layout")
	}
}

// --no-events only adds label lines: the output is byte-identical with and without it, the other labels are
// untouched, and the NoEvent labels land in time order among them.
func TestGenerateNoEvents(t *testing.T) {
	dir := t.TempDir()
	off, on := filepath.Join(dir, "off.jsonl"), filepath.Join(dir, "on.jsonl")
	tel := filepath.Join(dir, "t.json")
	args := []string{"-n", "1000", "--seed", "4", "--duplicates", "0.02", "--late", "0.03"}
	a := gen(t, append(args, "--labels", off)...)
	b := gen(t, append(args, "--labels", on, "--no-events", "0.02", "--telemetry", tel)...)
	if a.code != 0 || b.code != 0 {
		t.Fatal(a, b)
	}
	if a.out != b.out {
		t.Fatal("--no-events changed the emitted events")
	}
	if !strings.Contains(b.err, "20 no-event labels") || strings.Contains(a.err, "no-event") {
		t.Fatalf("summary: %q / %q", b.err, a.err)
	}
	offB, _ := os.ReadFile(off)
	onB, _ := os.ReadFile(on)
	var rest, noev []string
	lastTS := ""
	for _, l := range lines(string(onB)) {
		var m struct {
			Scenario string `json:"scenario"`
			TS       string `json:"ts"`
			EventID  *string
		}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		if m.Scenario != "no_event" {
			if strings.Contains(l, `"no_event"`) || strings.Contains(l, `"ts"`) {
				t.Fatalf("an event label grew no_event or ts: %s", l)
			}
			rest = append(rest, l)
			continue
		}
		if m.EventID != nil || m.TS == "" || m.TS < lastTS || !strings.Contains(l, `"event_id":null`) {
			t.Fatalf("bad NoEvent label (null event id, ts in order): %s", l)
		}
		lastTS = m.TS
		noev = append(noev, l)
	}
	if len(noev) != 20 || strings.Join(rest, "\n")+"\n" != string(offB) {
		t.Fatalf("%d no-event labels; the remaining labels must equal the run without the flag", len(noev))
	}
	var doc struct {
		Counts struct {
			Events  int64            `json:"events"`
			NoEvent int64            `json:"no_events"`
			Reasons map[string]int64 `json:"no_events_by_reason"`
		}
	}
	tb, _ := os.ReadFile(tel)
	if err := json.Unmarshal(tb, &doc); err != nil || doc.Counts.NoEvent != 20 || len(doc.Counts.Reasons) == 0 || doc.Counts.Events != int64(len(lines(b.out))) {
		t.Fatalf("telemetry %s (%v)", tb, err)
	}

	// Errors: it needs a labels file and a non-negative rate.
	if r := gen(t, "-n", "10", "--no-events", "0.1"); r.code == 0 || !strings.Contains(r.err, "--no-events needs --labels") {
		t.Fatalf("%+v", r)
	}
	if r := gen(t, "-n", "10", "--no-events", "-1", "--labels", off); r.code == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestHTTPSinkFlagsValidate(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(f, []byte("{\"a\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := gen(t, "-n", "300", "--scenarios", "none", "-o", "http://127.0.0.1:1/x", "--http-format", "bogus"); r.code != 2 || !strings.Contains(r.err, `invalid value "bogus" for --http-format: must be one of`) {
		t.Fatalf("code %d err %q", r.code, r.err)
	}
	if r := gen(t, "-n", "300", "--scenarios", "none", "-o", "http://127.0.0.1:1/x", "--http-header", "nonsense"); r.code != 2 || !strings.Contains(r.err, "NAME=VALUE") {
		t.Fatalf("code %d err %q", r.code, r.err)
	}
	if r := gen(t, "-n", "300", "--scenarios", "none", "-o", "http://127.0.0.1:1/x", "--http-header", "Content-Type=application/json"); r.code != 2 || !strings.Contains(r.err, "Content-Type") {
		t.Fatalf("code %d err %q", r.code, r.err)
	}
	if r := run(t, "replay", f, "-o", "http://127.0.0.1:1/x", "--http-format", "bogus", "-q"); r.code != 2 || !strings.Contains(r.err, `invalid value "bogus" for --http-format: must be one of`) {
		t.Fatalf("code %d err %q", r.code, r.err)
	}
}

func TestReplaySplunkHECFormatEndsToEnd(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(f, []byte("{\"a\":1}\n{\"a\":2}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got, ct string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, ct = string(b), r.Header.Get("Content-Type")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if r := run(t, "replay", f, "-o", srv.URL, "--batch", "10", "--http-format", "splunk-hec", "-q"); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	want := `{"event":{"a":1}}` + "\n" + `{"event":{"a":2}}` + "\n"
	mu.Lock()
	defer mu.Unlock()
	if got != want || ct != "application/json" {
		t.Fatalf("body %q ct %q", got, ct)
	}
}

// The cobra command line: logging flags before the command, flags after positionals, flag errors as usage errors,
// the single-dash long flag pointer, `help COMMAND`, and the completion scripts.
func TestCommandLineParsing(t *testing.T) {
	quiet := run(t, "-q", "generate", "--end", fixed, "-n", "20", "--seed", "1", "--sources", "example=1", "--scenarios", "none")
	after := run(t, "generate", "--end", fixed, "-n", "20", "--seed", "1", "--sources", "example=1", "--scenarios", "none", "-q")
	if quiet.code != 0 || quiet.err != "" || quiet.out != after.out || after.err != "" {
		t.Fatalf("-q before the command: %+v / %+v", quiet, after)
	}
	if r := run(t, "--log-level", "debug", "scenarios"); r.code != 0 || r.out == "" {
		t.Fatal(r)
	}
	if r := run(t, "config", "check", "--allow-real-values", "/no/such/file.yaml"); r.code != 1 || !strings.Contains(r.err, "file.yaml") {
		t.Fatal("flag before a positional:", r)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"generate", "--bogus"}, "simple-events: generate: unknown flag: --bogus\n"},
		{[]string{"generate", "--sed", "1"}, "unknown flag: --sed; did you mean --seed?\n"},
		{[]string{"genrate"}, `unknown command "genrate"; did you mean generate? (run ` + "`simple-events --help`" + ` for the list)`},
		{[]string{"help", "socre"}, `unknown command "socre"; did you mean score?`},
		{[]string{"generate", "-n", "abc"}, `simple-events: generate: invalid value "abc" for --count: must be an integer` + "\n"},
		{[]string{"generate", "-seed", "1"}, "(long flags take two dashes: --seed)\n"},
		{[]string{"score", "--truth"}, "simple-events: score: flag needs an argument: --truth\n"},
		{[]string{"nope", "--seed", "1"}, "simple-events: unknown command \"nope\" (run"},
		{[]string{"completion", "tcsh"}, `unknown shell "tcsh"`},
	} {
		if r := run(t, c.args...); r.code != 2 || !strings.Contains(r.err, c.want) {
			t.Errorf("%v: want exit 2 and %q, got %+v", c.args, c.want, r)
		}
	}
	if r := run(t, "help", "score"); r.code != 0 || !strings.Contains(r.out, "--fail-under METRIC=VALUE") || r.err != "" {
		t.Fatal(r)
	}
	if r := run(t, "version"); r.code != 0 || strings.TrimSpace(r.out) != version.String() {
		t.Fatal(r)
	}
	for _, sh := range shells {
		if r := run(t, "completion", sh); r.code != 0 || !strings.Contains(r.out, "simple-events") || r.err != "" {
			t.Errorf("completion %s: exit %d, stderr %q", sh, r.code, r.err)
		}
	}
}

// Planned (clock-driven) sequences are counted per source and object in the telemetry, and a run too small for the
// configured rates says so on stderr with the numbers, instead of dropping them silently.
func TestPlannedTelemetryAndDropWarning(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		n    string
		warn bool
	}{{"2000", true}, {"40000", false}} {
		tp := filepath.Join(dir, "t"+tc.n+".json")
		r := run(t, "generate", "-n", tc.n, "--seed", "1", "--end", fixed, "--scenarios", "none", "-o", filepath.Join(dir, "e.jsonl"), "--telemetry", tp, "-v")
		if r.code != 0 {
			t.Fatalf("%+v", r)
		}
		// One warning line names the sources; the per-source detail is debug output (-v).
		warned := strings.Contains(r.err, "warning: -n "+tc.n+" is too small for all the routine changes and lookalikes the configuration plans in aws") &&
			strings.Contains(r.err, "aws: the configured rates planned") && strings.Contains(r.err, "raise -n to about")
		if strings.Count(r.err, "warning: ") > 1 {
			t.Fatalf("-n %s: more than one warning:\n%s", tc.n, r.err)
		}
		if warned != tc.warn {
			t.Fatalf("-n %s: warning %v, want %v:\n%s", tc.n, warned, tc.warn, r.err)
		}
		b, _ := os.ReadFile(tp)
		var doc struct {
			Planned []struct {
				Source string
				Slots  int64
				Kinds  []struct {
					Kind                                 string
					Planned, Started, Dropped, Unreached int64
				}
			}
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		var dropped, deploys int64
		for _, s := range doc.Planned {
			for _, k := range s.Kinds {
				if k.Started+k.Dropped+k.Unreached != k.Planned {
					t.Fatalf("%s %s: started %d + dropped %d + unreached %d != planned %d", s.Source, k.Kind, k.Started, k.Dropped, k.Unreached, k.Planned)
				}
				dropped += k.Dropped
				if s.Source == "aws" && k.Kind == "events.deploy" {
					deploys = k.Planned
				}
			}
		}
		if deploys < 40 || (dropped > 0) != tc.warn {
			t.Fatalf("-n %s: %d aws deploys planned, %d dropped: %s", tc.n, deploys, dropped, b)
		}
	}
}

// TestScoreDetectionsAndExplain: one rule scored among every expected id gets the micro-avg hint; --detections
// scores it alone and refuses a typo with a suggestion; --explain lists its false positive and the misses; without
// the new flags the report has no explain section.
func TestScoreDetectionsAndExplain(t *testing.T) {
	dir := t.TempDir()
	labels := filepath.Join(dir, "l.jsonl")
	if r := run(t, "generate", "--end", fixed, "--days", "1", "-n", "500", "--scenarios", "okta_mfa_factor_reset,s3_bucket_made_public",
		"--labels", labels, "-q", "-o", filepath.Join(dir, "e.jsonl")); r.code != 0 {
		t.Fatal(r)
	}
	raw, _ := os.ReadFile(labels)
	var preds strings.Builder
	var fpID string
	seen := map[string]bool{}
	for _, ln := range lines(string(raw)) {
		var l core.Label
		_ = json.Unmarshal([]byte(ln), &l)
		if l.EventID == nil || seen[*l.EventID] {
			continue
		}
		seen[*l.EventID] = true
		switch {
		case slices.Contains(l.Detections, "okta_mfa_factor_reset"):
		case fpID == "" && l.Incident == nil && !l.ActorIsPlatform:
			fpID = *l.EventID // one alert on ordinary traffic: the false positive
		default:
			continue
		}
		fmt.Fprintf(&preds, `{"event_id":%q,"detections":["okta_mfa_factor_reset"]}`+"\n", *l.EventID)
	}
	pf := filepath.Join(dir, "p.jsonl")
	_ = os.WriteFile(pf, []byte(preds.String()), 0o644)

	r := run(t, "score", "--truth", labels, "--predictions", pf)
	if r.code != 0 || !strings.Contains(strings.Join(strings.Fields(r.out), " "), "ids with no prediction count as misses. Use --detections to score only some.") ||
		strings.Contains(r.out, "FALSE POSITIVES") {
		t.Fatalf("plain report: %+v", r)
	}
	r = run(t, "score", "--truth", labels, "--predictions", pf, "--detections", "okta_mfa_factor_reset", "--explain", "5",
		"--fail-under", "detection_recall=1")
	if r.code != 0 || strings.Contains(r.out, "micro avg covers") || !strings.Contains(r.out, "FALSE POSITIVES  1 of 1 shown") ||
		!strings.Contains(r.out, "  "+fpID+"  okta_mfa_factor_reset  scenario=baseline  incident=baseline  source=") ||
		!strings.Contains(r.out, "MISSES  none: every expected detection fired") || strings.Contains(r.out, "s3_bucket_public") {
		t.Fatalf("filtered and explained: %+v", r)
	}
	j := run(t, "score", "--truth", labels, "--predictions", pf, "--detections", "okta_mfa_factor_reset", "--explain", "5", "--json")
	var doc map[string]any
	if json.Unmarshal([]byte(j.out), &doc) != nil {
		t.Fatal(j.out)
	}
	if f := doc["detections"].(map[string]any)["filter"].([]any); len(f) != 1 || f[0] != "okta_mfa_factor_reset" {
		t.Fatalf("filter in JSON: %v", f)
	}
	if e := doc["explain"].(map[string]any); e["false_positives_total"] != float64(1) || e["misses_total"] != float64(0) {
		t.Fatalf("explain in JSON: %v", e)
	}
	r = run(t, "score", "--truth", labels, "--predictions", pf, "--explain", "2")
	if !strings.Contains(r.out, "MISSES  2 of ") {
		t.Fatalf("misses capped at 2: %s", r.out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--detections", "okta_mfa_factor_rest"}, `"okta_mfa_factor_rest" is not a detection id in ` + labels + ` (did you mean "okta_mfa_factor_reset"?)`},
		{[]string{"--detections", "okta_mfa_factor_reset,,s3_bucket_public"}, "empty id"},
		{[]string{"--explain", "-1"}, `invalid value "-1" for --explain`},
	} {
		if r := run(t, append([]string{"score", "--truth", labels, "--predictions", pf}, c.args...)...); r.code != 2 || !strings.Contains(r.err, c.want) {
			t.Errorf("%v: want exit 2 with %q, got %+v", c.args, c.want, r)
		}
	}
}

// TestTelemetryRedactsSecrets: header values and URL credentials never reach the run telemetry file.
func TestTelemetryRedactsSecrets(t *testing.T) {
	m := map[string]any{
		"http-header": map[string]string{"Authorization": "Splunk SECRETX"},
		"out":         "https://user:pass@hec.example.com:8088/services/collector?token=SECRETX&x=1",
	}
	redactArgs(m)
	b, _ := json.Marshal(m)
	for _, secret := range []string{"SECRETX", "SECRETX", "pass", "user:"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("telemetry args leak %q: %s", secret, b)
		}
	}
	if !strings.Contains(string(b), "Authorization") || !strings.Contains(string(b), "hec.example.com:8088/services/collector") {
		t.Fatalf("redaction removed too much: %s", b)
	}
	m = map[string]any{"out": "events.jsonl"}
	if redactArgs(m); m["out"] != "events.jsonl" {
		t.Fatalf("a file path must stay: %v", m["out"])
	}
}

func TestHugeCountsAreUsageErrors(t *testing.T) {
	if r := run(t, "generate", "-n", "100000001", "--scenarios", "none"); r.code != 2 || !strings.Contains(r.err, "too large for a backfill") {
		t.Fatalf("huge -n: %+v", r)
	}
	if r := run(t, "generate", "-n", "10", "--per-scenario", "1000000000"); r.code != 2 || !strings.Contains(r.err, "--per-scenario") {
		t.Fatalf("huge --per-scenario: %+v", r)
	}
}

// TestGenerateDefaultPlantsNothing: without --scenarios a run is ordinary traffic only, says so, and labels hold
// no planted incident; --scenarios all plants them.
func TestGenerateDefaultPlantsNothing(t *testing.T) {
	r := runDefault(t, context.Background(), nil, "generate", "-n", "3000", "--seed", "1", "--end", fixed, "--days", "1")
	if r.code != 0 || strings.Contains(r.err, "scenarios;") || strings.Contains(r.err, "from 0 scenarios") || !strings.Contains(r.err, "no attack scenarios planted") {
		t.Fatalf("default run: code %d err %q", r.code, r.err)
	}
	all := run(t, "generate", "-n", "3000", "--seed", "1", "--end", fixed, "--days", "1")
	if all.code != 0 || strings.Contains(all.err, "no attack scenarios planted") || strings.Contains(all.err, "from 0 scenarios") {
		t.Fatalf("--scenarios all: code %d err %q", all.code, all.err)
	}
}
