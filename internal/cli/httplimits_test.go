package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
)

// The default configuration file repeats the sink's built-in limits, so `config default` shows what is in effect
// and a file without delivery.http behaves the same as the default.
func TestDefaultConfigHTTPLimitsMatchBuiltins(t *testing.T) {
	h := config.Default().Delivery.HTTP
	for _, f := range sinks.HTTPFormats {
		if got, want := resolveHTTPLimits(f, h, 0, 0, nil), sinks.DefaultLimits(f); got != want {
			t.Fatalf("%s: default.yaml gives %+v, built-in %+v", f, got, want)
		}
	}
}

// Precedence: flag > configuration > built-in default, key by key.
func TestHTTPLimitsPrecedence(t *testing.T) {
	rps, bytes, retries, wait := 2.5, 4096, 7, 1.5
	cfg := &config.DeliveryHTTP{SplunkHEC: &config.SplunkHEC{RequestsPerSecond: &rps, MaxRequestBytes: &bytes, MaxRetries: &retries, MaxRetryWaitSeconds: &wait}}
	none := func(string) bool { return false }
	if l := resolveHTTPLimits("splunk-hec", nil, 99, 99, none); l != sinks.DefaultLimits("splunk-hec") {
		t.Fatalf("no config, no flags: %+v", l)
	}
	l := resolveHTTPLimits("splunk-hec", cfg, 99, 99, none)
	if l.RequestsPerSecond != 2.5 || l.MaxRequestBytes != 4096 || l.MaxRetries != 7 || l.MaxRetryWait != 1500*time.Millisecond {
		t.Fatalf("config: %+v", l)
	}
	if l := resolveHTTPLimits("raw", cfg, 99, 99, none); l != sinks.DefaultLimits("raw") {
		t.Fatalf("a block applies to its own format only: %+v", l)
	}
	both := func(n string) bool { return n == "http-rps" || n == "http-max-bytes" }
	l = resolveHTTPLimits("splunk-hec", cfg, 50, 999, both)
	if l.RequestsPerSecond != 50 || l.MaxRequestBytes != 999 || l.MaxRetries != 7 {
		t.Fatalf("flags: %+v", l)
	}
	onlyRPS := func(n string) bool { return n == "http-rps" }
	if l := resolveHTTPLimits("splunk-hec", cfg, 50, 999, onlyRPS); l.RequestsPerSecond != 50 || l.MaxRequestBytes != 4096 {
		t.Fatalf("one flag: %+v", l)
	}
}

func TestHTTPLimitFlagsValidate(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(f, []byte("{\"a\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--http-rps", "0"}, `invalid value "0" for --http-rps: must be a finite number of requests per second > 0`},
		{[]string{"--http-rps", "-3"}, `invalid value "-3" for --http-rps`},
		{[]string{"--http-rps", "NaN"}, `invalid value "NaN" for --http-rps`},
		{[]string{"--http-rps", "+Inf"}, `invalid value "+Inf" for --http-rps`},
		{[]string{"--http-max-bytes", "0"}, `invalid value "0" for --http-max-bytes: must be at least 1 byte`},
		{[]string{"--http-max-bytes", "-1"}, `invalid value "-1" for --http-max-bytes`},
	} {
		if r := gen(t, append([]string{"-n", "10", "-o", "http://127.0.0.1:1/x"}, c.args...)...); r.code != 2 || !strings.Contains(r.err, "generate: "+c.want) {
			t.Errorf("generate %v: code %d err %q", c.args, r.code, r.err)
		}
		if r := run(t, append([]string{"replay", f, "-o", "http://127.0.0.1:1/x"}, c.args...)...); r.code != 2 || !strings.Contains(r.err, "replay: "+c.want) {
			t.Errorf("replay %v: code %d err %q", c.args, r.code, r.err)
		}
	}
	// Not a URL: the flags are named as ignored, and the run goes on.
	if r := gen(t, "-n", "10", "--http-rps", "5", "--http-max-bytes", "100"); r.code != 0 || !strings.Contains(r.err, "--http-rps is ignored") || !strings.Contains(r.err, "--http-max-bytes is ignored") {
		t.Fatalf("code %d err %q", r.code, r.err)
	}
}

// collector records request bodies and answers 429 (Retry-After: 0) to the first request.
type collector struct {
	mu     sync.Mutex
	bodies []string
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bodies = append(c.bodies, string(b))
	if len(c.bodies) == 1 {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}
}

// generate to a collector: --http-max-bytes splits the batches, a 429 is retried and logged, and the telemetry
// records the counts and the limits in effect, in its http section and in inputs.args.
func TestGenerateHTTPLimitsTelemetry(t *testing.T) {
	c := &collector{}
	srv := httptest.NewServer(c)
	defer srv.Close()
	tel := filepath.Join(t.TempDir(), "t.json")
	r := gen(t, "-n", "60", "--scenarios", "none", "-o", srv.URL, "--batch", "1000", "--http-max-bytes", "3000", "--http-rps", "1000", "--telemetry", tel)
	if r.code != 0 || !strings.Contains(r.err, "warning: HTTP 429 from") || !strings.Contains(r.err, "(Retry-After)") || !strings.Contains(r.err, "HTTP: ") {
		t.Fatalf("code %d err %q", r.code, r.err)
	}
	c.mu.Lock()
	bodies := append([]string(nil), c.bodies...)
	c.mu.Unlock()
	if len(bodies) < 3 || bodies[0] != bodies[1] {
		t.Fatalf("%d requests; the 429'd first one must be resent as is", len(bodies))
	}
	lines, sent := 0, 0
	for _, b := range bodies[1:] {
		if len(b) > 3000 {
			t.Fatalf("a %d-byte request passes --http-max-bytes 3000", len(b))
		}
		lines += strings.Count(b, "\n")
	}
	for _, b := range bodies {
		sent += len(b)
	}
	if lines < 60 {
		t.Fatalf("%d records delivered, want at least 60", lines)
	}
	raw, err := os.ReadFile(tel)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Inputs struct {
			Args map[string]any `json:"args"`
		} `json:"inputs"`
		HTTP map[string]any `json:"http"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	h := doc.HTTP
	if h == nil || h["format"] != "raw" || h["requests"] != float64(len(bodies)) || h["retries"] != 1.0 || h["responses_429"] != 1.0 ||
		h["bytes_sent"] != float64(sent) || h["batches_split_by_size"] != float64(len(bodies)-2) || h["limit_requests_per_second"] != 1000.0 ||
		h["limit_max_request_bytes"] != 3000.0 || h["limit_max_retries"] != 3.0 || h["limit_max_retry_wait_seconds"] != 60.0 {
		t.Fatalf("http telemetry %v (requests seen %d)", h, len(bodies))
	}
	if doc.Inputs.Args["http-rps"] != 1000.0 || doc.Inputs.Args["http-max-bytes"] != 3000.0 {
		t.Fatalf("args %v", doc.Inputs.Args)
	}
	// Without the flags the telemetry records the built-in limits in effect, and a file run has no http section.
	r = gen(t, "-n", "5", "--scenarios", "none", "--telemetry", tel)
	raw, _ = os.ReadFile(tel)
	if r.code != 0 || !strings.Contains(string(raw), `"http-rps": 10`) || !strings.Contains(string(raw), `"http-max-bytes": 1048576`) || strings.Contains(string(raw), `"http": {`) {
		t.Fatalf("code %d telemetry %s", r.code, raw)
	}
}

// replay reads delivery.http from --config; --http-max-bytes beats it.
func TestReplayHTTPLimitsFromConfigAndFlag(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(in, []byte(strings.Repeat("{\"a\":1}\n", 6)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML := strings.Replace(string(config.DefaultYAML()), "max_request_bytes: 1048576", "max_request_bytes: 16", 1)
	cfg := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(cfg, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	count := func(args ...string) int {
		t.Helper()
		var mu sync.Mutex
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			mu.Lock()
			n++
			mu.Unlock()
		}))
		defer srv.Close()
		if r := run(t, append([]string{"replay", in, "-o", srv.URL, "--http-rps", "1000"}, args...)...); r.code != 0 {
			t.Fatalf("%v: %+v", args, r)
		}
		mu.Lock()
		defer mu.Unlock()
		return n
	}
	if n := count(); n != 1 {
		t.Fatalf("built-in limits: %d requests, want 1", n)
	}
	if n := count("--config", cfg); n != 3 { // 8-byte lines, 16 bytes per request
		t.Fatalf("config max_request_bytes 16: %d requests, want 3", n)
	}
	if n := count("--config", cfg, "--http-max-bytes", "24"); n != 2 {
		t.Fatalf("flag 24 over config 16: %d requests, want 2", n)
	}
	if r := run(t, "replay", in, "-o", filepath.Join(dir, "out.jsonl"), "--config", cfg); r.code != 0 || !strings.Contains(r.err, "--config is ignored") {
		t.Fatalf("%+v", r)
	}
}

// hecCollector records the sourcetype of every HEC event it receives, in order.
func hecCollector(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
			var ev struct {
				Sourcetype string `json:"sourcetype"`
			}
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Errorf("HEC line is not JSON: %s", line)
			}
			got = append(got, ev.Sourcetype)
		}
	}))
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// Every source's events reach Splunk with its add-on's sourcetype, and replay of the same file infers the same
// sourcetypes from the records alone. A URL with the HEC path needs no --http-format.
func TestHECSourcetypesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "e.jsonl")
	args := []string{"generate", "--end", fixed, "--days", "1", "-n", "400", "--sources", "aws=1,gcp=1,okta=1,github=1,workspace=1", "--http-rps", "1000"}
	if r := run(t, append(args, "-o", file)...); r.code != 0 {
		t.Fatal(r)
	}
	srv, sts := hecCollector(t)
	defer srv.Close()
	if r := run(t, append(args, "-o", srv.URL, "--http-format", "splunk-hec")...); r.code != 0 {
		t.Fatal(r)
	}
	fromGenerate := sts()
	seen := map[string]bool{}
	for _, s := range fromGenerate {
		seen[s] = true
	}
	for _, want := range []string{"aws:cloudtrail", "OktaIM2:log", "github:cloud:audit", "google:gcp:pubsub:audit:admin_activity", "gws:reports:login"} {
		if !seen[want] {
			t.Errorf("no event with sourcetype %s; saw %v", want, seen)
		}
	}
	srv2, sts2 := hecCollector(t)
	defer srv2.Close()
	if r := run(t, "replay", file, "-o", srv2.URL, "--http-format", "splunk-hec", "--http-rps", "1000"); r.code != 0 {
		t.Fatal(r)
	}
	fromReplay := sts2()
	if len(fromReplay) != len(fromGenerate) {
		t.Fatalf("replay sent %d events, generate %d", len(fromReplay), len(fromGenerate))
	}
	for i := range fromReplay {
		if fromReplay[i] != fromGenerate[i] {
			t.Fatalf("event %d: replay infers %q, generate sent %q", i, fromReplay[i], fromGenerate[i])
		}
	}
	srv3, sts3 := hecCollector(t)
	defer srv3.Close()
	r := run(t, "replay", file, "-o", srv3.URL+"/services/collector/event", "--http-rps", "1000")
	if r.code != 0 || !strings.Contains(r.err, "as splunk-hec (from the URL") {
		t.Fatal(r)
	}
	if got := sts3(); !slices.Equal(got, fromGenerate) {
		t.Fatalf("auto format: %d sourcetypes, want the %d of generate", len(got), len(fromGenerate))
	}
	if r := run(t, "replay", file, "-o", srv3.URL, "--hec-sourcetype", "x"); r.code != 2 || !strings.Contains(r.err, "unknown flag: --hec-sourcetype") {
		t.Fatalf("%+v", r)
	}
}

// --http-format auto reads the body shape from the URL, and an elastic-bulk URL names its index.
func TestHTTPFormatFromURL(t *testing.T) {
	for _, tc := range []struct{ flag, out, format, index string }{
		{"auto", "https://splunk.example.com:8088/services/collector/event", sinks.FormatSplunkHEC, ""},
		{"auto", "https://splunk.example.com:8088/services/collector", sinks.FormatSplunkHEC, ""},
		{"auto", "http://es.example.com:9200/_bulk", sinks.FormatElasticBulk, defaultElasticIndex},
		{"auto", "http://es.example.com:9200/cloudtrail-test/_bulk/", sinks.FormatElasticBulk, "cloudtrail-test"},
		{"auto", "http://collector.example.com/ingest", sinks.FormatRaw, ""},
		{"auto", "events.jsonl", sinks.FormatRaw, ""},
		{"raw", "http://es.example.com:9200/_bulk", sinks.FormatRaw, ""},
		{"elastic-bulk", "http://es.example.com:9200/logs/_doc", sinks.FormatElasticBulk, defaultElasticIndex},
	} {
		f, idx := httpFormatFor(tc.flag, tc.out)
		if f != tc.format || idx != tc.index {
			t.Errorf("%s %s: got %s %q, want %s %q", tc.flag, tc.out, f, idx, tc.format, tc.index)
		}
	}
}
