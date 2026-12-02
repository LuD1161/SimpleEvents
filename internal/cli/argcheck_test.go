package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// inDir runs the test with dir as the working directory, so relative output paths land there.
func inDir(t *testing.T, dir string) {
	t.Helper()
	t.Chdir(dir)
}

// usageCase is a command line that must be refused with exit 2 and a message containing every want.
type usageCase struct {
	name string
	args []string
	want []string
}

func runUsageCases(t *testing.T, cases []usageCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inDir(t, t.TempDir())
			r := run(t, tc.args...)
			if r.code != 2 {
				t.Fatalf("exit %d, want 2: %+v", r.code, r)
			}
			for _, w := range tc.want {
				if !strings.Contains(r.err, w) {
					t.Fatalf("stderr %q does not contain %q", r.err, w)
				}
			}
			if strings.Contains(r.err, "goroutine") {
				t.Fatalf("panic: %s", r.err)
			}
			if ents, _ := os.ReadDir("."); len(ents) > 0 {
				t.Fatalf("a usage error left files behind: %v", ents)
			}
		})
	}
}

var genBase = []string{"generate", "-n", "50", "--end", fixed, "--sources", "example=1"}

func genArgs(extra ...string) []string { return append(append([]string{}, genBase...), extra...) }

// G1: a long flag written with one dash is refused before pflag reads it as a one-letter alias plus a value.
func TestOneDashLongFlagsRejected(t *testing.T) {
	runUsageCases(t, []usageCase{
		{"out-eq", genArgs("-out=x"), []string{"(long flags take two dashes: --out)"}},
		{"out-space", genArgs("-out", "x"), []string{"--out"}},
		{"outage-minutes", genArgs("-outage-minutes=5"), []string{"(long flags take two dashes: --outage-minutes)"}},
		{"no-events", genArgs("-no-events", "0.1"), []string{"(long flags take two dashes: --no-events)"}},
		{"persistent", []string{"-log-level=debug", "scenarios"}, []string{"--log-level"}},
		{"world", []string{"world", "-out", "d"}, []string{"world:", "--out"}},
		{"replay", []string{"replay", "f", "-out=x.jsonl"}, []string{"replay:", "--out"}},
	})
}

func TestShortFlagsStillWork(t *testing.T) {
	for _, args := range [][]string{
		genArgs("-n", "60", "-q"),
		genArgs("-n60", "-q"),
		append(genArgs("-q"), "-o", "-"),
	} {
		if r := run(t, args...); r.code != 0 {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	// A value that starts with a dash is still a value: --days -5 reaches the range check, -qv the conflict check.
	if r := run(t, genArgs("--days", "-5")...); r.code != 2 || !strings.Contains(r.err, "--days must be > 0") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, genArgs("-qv")...); r.code != 2 || !strings.Contains(r.err, "--quiet and --verbose conflict") {
		t.Fatalf("%+v", r)
	}
}

// G2, G3, G4: the window is checked before anything is generated.
func TestGenerateWindowBounds(t *testing.T) {
	runUsageCases(t, []usageCase{
		{"days-1e7", genArgs("--days", "1e7"), []string{"--days", "1900-01-01"}},
		{"days-1e308", genArgs("--days", "1e308"), []string{"--days"}},
		{"rate-tiny", []string{"generate", "-n", "5", "--sources", "example=1", "--rate", "1e-300"}, []string{"--rate", "2200-01-01"}},
		{"end-year1", genArgs("--end", "0001-01-01"), []string{"--end 0001-01-01"}},
		{"end-9999", genArgs("--end", "9999-12-31T23:59:59Z"), []string{"--end"}},
		{"start-year1", genArgs("--start", "0001-01-01"), []string{"--start 0001-01-01"}},
		{"start-after-end", genArgs("--start", "2026-11-02"), []string{"--start", "--end", "reversed"}},
		{"start-equal-end", genArgs("--start", fixed), []string{"--start", "--end", "empty"}},
	})
	if r := run(t, genArgs("--start", "1900-01-01", "--end", "1900-01-02", "-q")...); r.code != 0 {
		t.Fatalf("the window's lower bound is allowed: %+v", r)
	}
}

// G5, G6, G10: outputs are checked before any is opened; a usage error leaves no file and truncates nothing.
func TestGenerateOutputChecks(t *testing.T) {
	runUsageCases(t, []usageCase{
		{"labels-eq-out", genArgs("--labels", "x", "-o", "x"), []string{"--out and --labels both write to"}},
		{"telemetry-eq-out", genArgs("--telemetry", "x", "-o", "./x"), []string{"--out and --telemetry"}},
		{"labels-eq-telemetry", genArgs("--labels", "x", "--telemetry", "x"), []string{"--labels and --telemetry"}},
		{"labels-stdout", genArgs("--labels", "-"), []string{"standard output"}},
		{"cpuprofile-eq-labels", genArgs("--labels", "x", "--cpuprofile", "x", "-o", "y"), []string{"--labels and --cpuprofile"}},
		{"labels-nodir", genArgs("-o", "x.jsonl", "--labels", "nodir/l.jsonl"), []string{"--labels nodir/l.jsonl: directory nodir does not exist"}},
		{"telemetry-nodir", genArgs("--telemetry", "nodir/t.json"), []string{"--telemetry"}},
		{"cpuprofile-nodir", genArgs("-o", "x.jsonl", "--cpuprofile", "nodir/c.prof"), []string{"--cpuprofile"}},
		{"too-small", genArgs("-o", "x.jsonl", "--labels", "l.jsonl", "--per-scenario", "1000", "--sources", "aws=1"), []string{"--count 50 is smaller"}},
	})

	dir := t.TempDir()
	keep := filepath.Join(dir, "keep.jsonl")
	if err := os.WriteFile(keep, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "generate", "-n", "200", "-o", keep, "--per-scenario", "1000"); r.code != 2 {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(keep); string(b) != "keep\n" {
		t.Fatalf("a usage error truncated an existing output: %q", b)
	}
}

// G10: a telemetry write that fails at the end of the run fails the run.
func TestTelemetryWriteFailureExits1(t *testing.T) {
	// The directory exists, so the up-front check passes; it is read-only, so the write at the end fails.
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}
	tp := filepath.Join(ro, "t.json")
	r := run(t, genArgs("--telemetry", tp, "-q")...)
	if r.code != 1 || !strings.Contains(r.err, "write telemetry") {
		t.Fatalf("%+v", r)
	}
}

// G7, G8, G9, G14 and the HTTP flag checks, for generate and replay.
func TestFlagValueValidation(t *testing.T) {
	runUsageCases(t, []usageCase{
		{"sources-nan", genArgs("--sources", "example=NaN"), []string{"--sources"}},
		{"sources-inf", genArgs("--sources", "example=Inf"), []string{"--sources"}},
		{"sources-overflow", genArgs("--sources", "example=1e308,gcp=1e308"), []string{"--sources", "largest number"}},
		{"sources-allzero", genArgs("--sources", "example=0,gcp=0"), []string{"--sources", "more than zero"}},
		{"header-crlf", genArgs("--http-header", "X-A=b\r\nX-B: c"), []string{"--http-header", "control character"}},
		{"header-space-name", genArgs("--http-header", "X A=b"), []string{"--http-header", "not a valid HTTP field name"}},
		{"header-bad-name", genArgs("--http-header", "X(A)=b"), []string{"--http-header"}},
		{"batch-zero", genArgs("--batch", "0"), []string{"--batch"}},
		{"batch-neg", genArgs("--batch", "-1"), []string{"--batch"}},
		{"http-format", genArgs("--http-format", "csv"), []string{`simple-events: generate: invalid value "csv" for --http-format`}},
		{"elastic-upper", genArgs("-o", "http://es.example.com:9200/Logs/_bulk"), []string{"--out", "index in the URL path must be lowercase"}},
		{"elastic-removed", genArgs("--elastic-index", "x"), []string{"unknown flag: --elastic-index"}},
		{"out-ftp", genArgs("-o", "ftp://example.com/x"), []string{"--out", "unsupported URL scheme"}},
		{"out-nohost", genArgs("-o", "http://"), []string{"--out", "no host"}},
		{"count-range", genArgs("-n", "99999999999999999999"), []string{"--count: out of range"}},
		{"seed-range", genArgs("--seed", "9223372036854775808"), []string{"--seed: out of range"}},
		{"replay-rate-neg", []string{"replay", "f", "--rate", "-1"}, []string{"--rate"}},
		{"replay-rate-nan", []string{"replay", "f", "--rate", "NaN"}, []string{"--rate"}},
		{"replay-rate-inf", []string{"replay", "f", "--rate", "Inf"}, []string{"--rate"}},
		{"replay-rate-tiny", []string{"replay", "f", "--rate", "1e-300"}, []string{"--rate"}},
		{"replay-batch", []string{"replay", "f", "--batch", "0"}, []string{"replay", "--batch"}},
		{"replay-http-format", []string{"replay", "f", "--http-format", "csv"}, []string{`simple-events: replay: invalid value "csv" for --http-format`}},
		{"replay-header", []string{"replay", "f", "--http-header", "X A=b"}, []string{"--http-header"}},
		{"replay-elastic", []string{"replay", "f", "-o", "http://es.example.com/_x/_bulk", "--http-format", "elastic-bulk"}, []string{"--out", "must not start with"}},
		{"replay-ftp", []string{"replay", "f", "-o", "ftp://x/y"}, []string{"--out"}},
		{"config-check-empty", []string{"config", "check", ""}, []string{"config"}},
	})
}

// G14: an explicitly empty value is refused, naming the flag.
func TestEmptyFlagValuesRejected(t *testing.T) {
	var cases []usageCase
	for _, f := range []string{"out", "labels", "telemetry", "start", "end", "log-level", "log-format", "sources", "scenarios", "config", "cpuprofile", "profile", "format", "layout", "http-format"} {
		cases = append(cases, usageCase{"generate-" + f, genArgs("--" + f + "="), []string{"--" + f + " is empty"}})
	}
	cases = append(cases,
		usageCase{"world-out", []string{"world", "--out="}, []string{"world: --out is empty"}},
		usageCase{"world-config", []string{"world", "--config="}, []string{"--config is empty"}},
		usageCase{"config-show", []string{"config", "show", "--config="}, []string{"--config is empty"}},
		usageCase{"replay-out", []string{"replay", "f", "--out="}, []string{"--out is empty"}},
		usageCase{"score-truth", []string{"score", "--truth=", "--predictions", "p"}, []string{"--truth is empty"}},
	)
	runUsageCases(t, cases)
}

// G11, G13: flags the run does not use, and repeated scenarios, are named on stderr.
func TestGenerateWarnsAboutIgnoredFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"generate", "-n", "20", "--sources", "example=1", "--rate", "1000", "--start", fixed, "--end", fixed}, "--end is ignored with --rate"},
		{[]string{"generate", "-n", "20", "--sources", "example=1", "--rate", "1000", "--start", fixed, "--days", "2"}, "--days is ignored with --rate"},
		{genArgs("--start", "2026-10-30", "--days", "3"), "--days is ignored when --start is given"},
		{genArgs("--batch", "10"), "--batch is ignored"},
		{genArgs("--http-format", "splunk-hec"), "--http-format is ignored"},
		{genArgs("--http-header", "A=b"), "--http-header is ignored"},
		{genArgs("--scenarios", "example_ci_change,example_ci_change"), "--scenarios names example_ci_change more than once"},
	} {
		r := run(t, tc.args...)
		if r.code != 0 || !strings.Contains(r.err, "warning: "+tc.want) {
			t.Fatalf("%v: want warning %q: %+v", tc.args, tc.want, r)
		}
	}
	// A repeated scenario is planted once per --per-scenario, not twice.
	a := run(t, genArgs("--scenarios", "example_ci_change,example_ci_change", "--labels", "-", "-o", filepath.Join(t.TempDir(), "x"), "-q")...)
	b := run(t, genArgs("--scenarios", "example_ci_change", "--labels", "-", "-o", filepath.Join(t.TempDir(), "x"), "-q")...)
	if a.code != 0 || a.out != b.out {
		t.Fatalf("deduplicated scenarios differ: %+v", a)
	}
}

func TestRateWithFutureStartSaysItWaits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the run ends at once; the info line comes before the wait
	r := runCtx(t, ctx, nil, "generate", "-n", "5", "--sources", "example=1", "--rate", "1", "--start", "2199-01-01")
	if !strings.Contains(r.err, "waiting until --start 2199-01-01") {
		t.Fatalf("%+v", r)
	}
}

// G12: no path repeated in errors; .gz suffix in any case.
func TestErrorWordingAndGzipSuffix(t *testing.T) {
	dir := t.TempDir()
	r := run(t, "score", "--truth", dir, "--predictions", dir)
	if r.code != 1 || strings.Count(r.err, dir) != 1 {
		t.Fatalf("path repeated: %+v", r)
	}
	out := filepath.Join(dir, "x.jsonl.GZ")
	if r := run(t, genArgs("-o", out, "-q")...); r.code != 0 {
		t.Fatal(r)
	}
	if b, _ := os.ReadFile(out); len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		t.Fatal("x.jsonl.GZ is not gzip")
	}
	if r := run(t, "replay", out, "-q"); r.code != 0 || !strings.HasPrefix(r.out, "{") {
		t.Fatalf("replay of .GZ: %+v", r)
	}
	if r := run(t, "replay", out, "-o", out); r.code != 2 || !strings.Contains(r.err, "input FILE") {
		t.Fatalf("replay over its input: %+v", r)
	}
}

// L1: errors raised before the logger exists follow --log-format json.
func TestJSONLogFormatForEarlyErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--log-format", "json", "-q", "-v", "scenarios"},
		{"scenarios", "--log-format=json", "-q", "-v"},
		{"--log-format", "json", "generate", "--days", "x"},
		{"--log-format", "json", "generate", "-out=x"},
		{"--log-format", "json", "nosuchcommand"},
	} {
		r := run(t, args...)
		if r.code != 2 {
			t.Fatalf("%v: %+v", args, r)
		}
		ls := lines(r.err)
		var m map[string]any
		if err := json.Unmarshal([]byte(ls[len(ls)-1]), &m); err != nil || m["level"] != "ERROR" {
			t.Fatalf("%v: last stderr line is not a JSON error: %q", args, r.err)
		}
	}
}

// L2: --log-level or --log-format followed by a command name is a missing value.
func TestLogFlagMissingValue(t *testing.T) {
	runUsageCases(t, []usageCase{
		{"level", []string{"--log-level", "generate", "-n", "300"}, []string{"--log-level needs a value (error, warn, info, debug)"}},
		{"format", []string{"--log-format", "scenarios"}, []string{"--log-format needs a value (text, json)"}},
	})
}

// L4: flags with a fixed set of values complete them.
func TestFlagValueCompletion(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"__complete", "score", "--match", ""}, "incident"},
		{[]string{"__complete", "generate", "--log-level", ""}, "debug"},
		{[]string{"__complete", "--log-format", ""}, "json"},
		{[]string{"__complete", "generate", "--http-format", ""}, "splunk-hec"},
		{[]string{"__complete", "replay", "--http-format", ""}, "elastic-bulk"},
		{[]string{"__complete", "generate", "--layout", ""}, "bucket"},
		{[]string{"__complete", "generate", "--format", ""}, "eventbridge"},
		{[]string{"__complete", "generate", "--profile", ""}, "outage"},
	} {
		r := run(t, tc.args...)
		if !strings.Contains(r.out, tc.want+"\n") {
			t.Fatalf("%v: %q", tc.args, r.out)
		}
	}
}

func TestHelpCommandWithHelpFlag(t *testing.T) {
	r := run(t, "help", "replay", "--help")
	if r.code != 0 || !strings.HasPrefix(r.out, "simple-events replay:") {
		t.Fatalf("%+v", r)
	}
}

// The HTTP sink does not retry a request that cannot succeed.
func TestHTTPInvalidRequestNotRetried(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	// https:// against a plain HTTP server fails the TLS handshake: permanent, so no retries (they take 3.5 s).
	url := "https://" + strings.TrimPrefix(srv.URL, "http://") + "/x"
	r := run(t, genArgs("-o", url, "-q")...)
	if r.code != 1 || strings.Contains(r.err, "attempts") {
		t.Fatalf("%+v", r)
	}
}
