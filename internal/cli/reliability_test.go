package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// --layout bucket with a source that has no bucket layout is a usage error before anything is written, whether
// the source comes from --sources or from a scenario; Okta has a layout and is accepted.
func TestBucketLayoutRejectsUnsupportedSourcesUpFront(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--sources", "aws=1,github=1"},
		{"--sources", "aws=1", "--scenarios", "github_oauth_app_created"},
	} {
		out := filepath.Join(dir, "b")
		r := run(t, append([]string{"generate", "-n", "500", "--end", fixed, "--days", "1", "--layout", "bucket", "-o", out}, args...)...)
		if r.code != 2 || !strings.Contains(r.err, "github.audit has no bucket export layout") || !strings.Contains(r.err, "aws, gcp and okta") {
			t.Fatalf("%v: %+v", args, r)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%v: files left behind: %v", args, err)
		}
	}
	out := filepath.Join(dir, "okta")
	if r := run(t, "generate", "-n", "300", "--end", fixed, "--days", "1", "--layout", "bucket", "-o", out, "--sources", "okta=1,aws=1", "-q"); r.code != 0 {
		t.Fatalf("okta and aws have layouts: %+v", r)
	}
	if m, _ := filepath.Glob(filepath.Join(out, "okta", "system_log", "*", "*", "*", "*.json")); len(m) == 0 {
		t.Fatal("no Okta files")
	}
}

// The -v debug line and the HTTP error never print the --out URL's password or query values.
func TestOutURLSecretsNeverPrinted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer srv.Close()
	secret := strings.Replace(srv.URL, "http://", "http://user:SuperSecretPw@", 1) + "/nosuch?token=QUERYSECRET"
	r := gen(t, "-n", "50", "-o", secret, "-v")
	if r.code != 1 || !strings.Contains(r.err, "HTTP 404") || !strings.Contains(r.err, "debug: output") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.err, "SuperSecretPw") || strings.Contains(r.err, "QUERYSECRET") {
		t.Fatalf("secret printed:\n%s", r.err)
	}
	if !strings.Contains(r.err, "token=REDACTED") {
		t.Fatalf("URL not shown redacted:\n%s", r.err)
	}
	// A URL that does not parse is not echoed either.
	if r := gen(t, "-n", "5", "-o", "http://user:SuperSecretPw@[::1/x?token=QUERYSECRET"); r.code != 2 || strings.Contains(r.err, "SuperSecretPw") || strings.Contains(r.err, "QUERYSECRET") {
		t.Fatalf("bad URL: %+v", r)
	}
}

// replay without --rate stops on cancellation (it checks between lines, and the HTTP request in flight is
// cancelled), exits 130 and says how far it got; SIGTERM as the cause gives 143.
func TestReplayStopsOnInterruptWithoutRate(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "in.jsonl")
	var sb strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&sb, "{\"i\":%d}\n", i)
	}
	_ = os.WriteFile(f, []byte(sb.String()), 0o644)
	for _, tc := range []struct {
		cause error
		code  int
		sig   string
	}{{errors.New("interrupt signal received"), 130, "SIGINT"}, {errors.New("terminated signal received"), 143, "SIGTERM"}} {
		ctx, cancel := context.WithCancelCause(context.Background())
		var reqs atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if reqs.Add(1) == 2 {
				cancel(tc.cause)
			}
		}))
		start := time.Now()
		r := runCtx(t, ctx, nil, "replay", f, "-o", srv.URL, "--batch", "10", "--http-rps", "100000")
		srv.Close()
		if r.code != tc.code || !strings.Contains(r.err, "interrupted ("+tc.sig+")") || !strings.Contains(r.err, "before the signal") {
			t.Fatalf("%s: %+v", tc.sig, r)
		}
		if n := reqs.Load(); n > 10 || time.Since(start) > 10*time.Second {
			t.Fatalf("%s: replay went on after the cancellation: %d requests in %v", tc.sig, n, time.Since(start))
		}
	}
	// generate reports SIGTERM as 143 too.
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("terminated signal received"))
	if r := runCtx(t, ctx, io.Discard, "generate", "-n", "100", "--end", fixed, "-q"); r.code != 143 {
		t.Fatalf("%+v", r)
	}
}

// After a first signal cancelled the run, a second Ctrl-C ends the process at once.
func TestSecondSignalExitsImmediately(t *testing.T) {
	// Keep a handler of our own installed, so a signal that arrives before the watcher arms cannot kill the test.
	guard := make(chan os.Signal, 16)
	signal.Notify(guard, os.Interrupt)
	defer signal.Stop(guard)
	exited := make(chan int, 1)
	forceExit = func(code int) { exited <- code }
	defer func() { forceExit = os.Exit }()

	ctx, cancel := context.WithCancelCause(context.Background())
	stop := watchSecondSignal(ctx)
	defer stop()
	cancel(errors.New("interrupt signal received"))
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case code := <-exited:
			if code != 130 {
				t.Fatalf("exit %d, want 130", code)
			}
			return
		case <-tick.C:
			_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		case <-deadline:
			t.Fatal("a second SIGINT did not end the run")
		}
	}
}

// A run that is not interrupted arms no signal handler, and the watcher ends when the command returns.
func TestSecondSignalWatcherIdleWithoutSignal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := watchSecondSignal(ctx)
	cancel() // a plain cancellation, not a signal
	stop()
	stop2 := watchSecondSignal(context.Background())
	stop2()
}

// Stream mode to HTTP is live: with --rate, records go out within --http-flush-interval instead of once per
// --batch; a backfill still sends full batches only.
func TestStreamToHTTPFlushesOnTime(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 0
		sc := bufio.NewScanner(r.Body)
		for sc.Scan() {
			n++
		}
		mu.Lock()
		sizes = append(sizes, n)
		mu.Unlock()
	}))
	defer srv.Close()
	r := run(t, "generate", "--rate", "40", "-n", "20", "--scenarios", "none", "-o", srv.URL, "--http-flush-interval", "100ms", "-q")
	if r.code != 0 {
		t.Fatal(r)
	}
	mu.Lock()
	got := append([]int(nil), sizes...)
	sizes = nil
	mu.Unlock()
	if len(got) < 3 {
		t.Fatalf("a 0.5 s stream with a 100 ms flush interval sent %d requests (%v), want several", len(got), got)
	}
	if r := gen(t, "-n", "100", "-o", srv.URL, "--http-flush-interval", "1ms", "-q"); r.code != 0 {
		t.Fatal(r)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sizes) != 1 {
		t.Fatalf("a backfill must send full batches only: %v", sizes)
	}
}

// --http-timeout and --http-flush-interval reject values they cannot use, on generate and replay.
func TestHTTPTimingFlagsValidate(t *testing.T) {
	f := filepath.Join(t.TempDir(), "in.jsonl")
	_ = os.WriteFile(f, []byte("{}\n"), 0o644)
	for _, args := range [][]string{
		{"--http-timeout", "0s"}, {"--http-timeout", "-1s"}, {"--http-timeout", "2h"},
		{"--http-flush-interval", "-1s"}, {"--http-flush-interval", "90m"},
	} {
		if r := gen(t, append([]string{"-n", "5"}, args...)...); r.code != 2 || !strings.Contains(r.err, "invalid value") || !strings.Contains(r.err, args[0]) {
			t.Errorf("generate %v: %+v", args, r)
		}
		if r := run(t, append([]string{"replay", f}, args...)...); r.code != 2 || !strings.Contains(r.err, args[0]) {
			t.Errorf("replay %v: %+v", args, r)
		}
	}
	if r := gen(t, "-n", "5", "--http-timeout", "5s", "-q"); r.code != 0 || !strings.Contains(r.err, "") {
		t.Fatal(r)
	}
	if r := gen(t, "-n", "5", "--http-timeout", "5s"); !strings.Contains(r.err, "--http-timeout is ignored") {
		t.Fatalf("an HTTP flag without an http(s) --out must be named: %+v", r)
	}
}
