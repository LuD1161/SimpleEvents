package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"
)

// TestNoGoroutineLeaks runs generate through every sink and mode in-process, then asks Go 1.27's goroutineleak
// profile (a GC-based detector) whether any goroutine is blocked forever on something nothing can reach. A leak
// here would grow memory and goroutines without bound in long stream runs.
func TestNoGoroutineLeaks(t *testing.T) {
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r.Body)
		got += strings.Count(b.String(), "\n")
	}))
	defer srv.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "e.jsonl.gz")
	for name, args := range map[string][]string{
		"stdout":       {"-n", "2000"},
		"gzip file":    {"-n", "2000", "-o", file},
		"http batches": {"-n", "2000", "-o", srv.URL, "--batch", "100"},
		"stream":       {"-n", "300", "--rate", "100000", "--start", fixed},
		"http stream":  {"-n", "300", "--rate", "100000", "--start", fixed, "-o", srv.URL, "--http-rps", "100000"},
	} {
		if r := gen(t, append(args, "-q")...); r.code != 0 {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	if r := run(t, "replay", file, "-q"); r.code != 0 {
		t.Fatalf("replay: %+v", r)
	}
	if got == 0 {
		t.Fatal("the HTTP sink delivered nothing, so the http case did not exercise the sink")
	}
	srv.Close()

	var prof bytes.Buffer
	p := pprof.Lookup("goroutineleak")
	if p == nil {
		t.Fatal("goroutineleak profile missing: needs Go 1.27 or later")
	}
	if err := p.WriteTo(&prof, 1); err != nil { // WriteTo runs the leak-detecting GC first
		t.Fatal(err)
	}
	if n := p.Count(); n != 0 {
		t.Fatalf("%d leaked goroutine(s):\n%s", n, prof.String())
	}
}
