package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/update"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// updateServer points the update check at a test server for one test, with a clean environment and cache.
func updateServer(t *testing.T) (*atomic.Int32, *atomic.Value) {
	t.Helper()
	var n atomic.Int32
	var ua atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		ua.Store(r.UserAgent())
		_, _ = io.WriteString(w, `{"latest":"999.0.0","min_supported":"0.0.1","url":"https://example.com/releases"}`)
	}))
	t.Cleanup(srv.Close)
	old := update.Endpoint
	update.Endpoint = srv.URL
	t.Cleanup(func() { update.Endpoint = old })
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
	for _, k := range []string{"CI", "SIMPLE_EVENTS_NO_UPDATE_CHECK", "DO_NOT_TRACK"} {
		t.Setenv(k, "")
	}
	return &n, &ua
}

// A command run checks once, prints the notice on stderr and leaves stdout exactly as without the check.
func TestUpdateCheckRunsAndKeepsStdoutClean(t *testing.T) {
	plain := run(t, "scenarios")
	n, ua := updateServer(t)
	oldVersion := version.Version
	version.Version = "1.0.0" // a test binary reports "dev", which is never compared
	t.Cleanup(func() { version.Version = oldVersion })
	got := run(t, "scenarios")
	if got.code != 0 || got.out != plain.out {
		t.Fatalf("exit %d; stdout changed:\n%s", got.code, got.out)
	}
	if n.Load() != 1 {
		t.Fatalf("%d requests", n.Load())
	}
	if want := "simple-events/1.0.0 (" + runtime.GOOS + "/" + runtime.GOARCH + ")"; ua.Load() != want {
		t.Fatalf("User-Agent %q, want %q", ua.Load(), want)
	}
	for _, want := range []string{update.FirstRunNotice, "warning: update available: 999.0.0"} {
		if !strings.Contains(got.err, want) {
			t.Errorf("stderr lacks %q:\n%s", want, got.err)
		}
	}
	// Second run: the request goes out again, the first-run line and the notice (within 24h) do not repeat.
	again := run(t, "scenarios")
	if n.Load() != 2 || strings.Contains(again.err, update.FirstRunNotice) || strings.Contains(again.err, "update available") {
		t.Fatalf("%d requests; stderr:\n%s", n.Load(), again.err)
	}
}

func TestUpdateCheckEnvOptOut(t *testing.T) {
	for _, kv := range [][2]string{{"SIMPLE_EVENTS_NO_UPDATE_CHECK", "1"}, {"DO_NOT_TRACK", "1"}, {"CI", "true"}} {
		n, _ := updateServer(t)
		t.Setenv(kv[0], kv[1])
		if r := run(t, "scenarios"); r.code != 0 || strings.Contains(r.err, "update") || n.Load() != 0 {
			t.Errorf("%s=%s: %d requests; stderr %q", kv[0], kv[1], n.Load(), r.err)
		}
	}
}

// Commands that need no check never send one.
func TestUpdateCheckSkippedCommands(t *testing.T) {
	n, _ := updateServer(t)
	for _, args := range [][]string{{"--version"}, {"version"}, {"help"}, {"help", "generate"}, {"generate", "--help"}, {"completion", "bash"}, {}} {
		run(t, args...)
	}
	if n.Load() != 0 {
		t.Fatalf("%d requests", n.Load())
	}
}

// wantUpdateCheck: the command picked by the parsed command line decides.
func TestWantUpdateCheck(t *testing.T) {
	dir := t.TempDir()
	off := filepath.Join(dir, "off.yaml")
	on := filepath.Join(dir, "on.yaml")
	if err := os.WriteFile(off, append(update0(), "update_check: false\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(on, append(update0(), "update_check: true\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"generate", "-n", "5"}, true},
		{[]string{"generate", "--rate", "100"}, false},
		{[]string{"generate", "--rate", "0"}, true},
		{[]string{"generate", "--config", off}, false},
		{[]string{"generate", "--config", on}, true},
		{[]string{"generate", "--config", filepath.Join(dir, "missing.yaml")}, false},
		{[]string{"config", "show", "--config", off}, false},
		{[]string{"config", "default"}, true},
		{[]string{"world", "--config", off}, false},
		{[]string{"score"}, true},
		{[]string{"replay", "x"}, true},
		{[]string{"completion", "bash"}, false},
		{[]string{"update", "--check"}, false},
		{[]string{"version"}, false},
		{[]string{"help"}, false},
		{[]string{"--version"}, false},
	} {
		env := &Env{Ctx: context.Background(), Registry: core.Default, Stdout: io.Discard, Stderr: io.Discard}
		root := newRoot(env, Commands(env), c.args)
		cmd, rest, err := root.Find(c.args)
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if err := cmd.ParseFlags(rest); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got := wantUpdateCheck(cmd); got != c.want {
			t.Errorf("%v: wantUpdateCheck = %v, want %v", c.args, got, c.want)
		}
	}
}

// update0 is a configuration file body without update_check: only the lenient reader looks at these files.
func update0() []byte { return []byte("version: 1\n") }

// Without an endpoint (every build but a release build) nothing is sent and nothing is printed.
func TestUpdateCheckInertWithoutEndpoint(t *testing.T) {
	updateServer(t)
	update.Endpoint = ""
	var errb bytes.Buffer
	if code := Main(&Env{Ctx: context.Background(), Registry: core.Default, Stdout: io.Discard, Stderr: &errb}, []string{"scenarios"}); code != 0 || strings.Contains(errb.String(), "update") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "simple-events")); !os.IsNotExist(err) {
		t.Fatal("cache dir created without an endpoint")
	}
}
