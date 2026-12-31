package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sources/aws"
)

// --coverage-once with every other source off puts every call the coverage runs make into a small output, the
// same bytes for the same seed. Too small an -n names the run that did not finish; --rate is refused, and so is a
// configuration without an aws section.
func TestGenerateCoverageOnce(t *testing.T) {
	dir := t.TempDir()
	gen := func(out string, extra ...string) result {
		return run(t, append([]string{"generate", "--coverage-once", "--sources", "aws=1", "-n", "14000", "--seed", "1",
			"--end", fixed, "--days", "1", "--duplicates", "0", "--scenarios", "none", "-q", "-o", out}, extra...)...)
	}
	a, b := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "b.jsonl")
	if r := gen(a); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	if r := gen(b); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	evs := readLabels(t, a)
	seen := map[string]bool{}
	for _, e := range evs {
		src, _ := e["eventSource"].(string)
		name, _ := e["eventName"].(string)
		seen[strings.SplitN(src, ".", 2)[0]+":"+name] = true
	}
	for _, u := range aws.CallUses() {
		if u.Coverage && !seen[u.Call] {
			t.Errorf("coverage call %s is not in the output", u.Call)
		}
	}
	if len(evs) != 14000 || !sameFile(t, a, b) {
		t.Errorf("%d records, want 14000, or the same seed gave other bytes", len(evs))
	}
	small := run(t, "generate", "--coverage-once", "--sources", "aws=1", "-n", "3000", "--seed", "1", "--end", fixed, "--days", "1", "--scenarios", "none", "-v",
		"-o", filepath.Join(dir, "small.jsonl"))
	if small.code != 0 || !strings.Contains(small.err, "events.api_run_once planned") || !strings.Contains(small.err, "did not finish") {
		t.Errorf("too small an -n: code %d, stderr %q", small.code, small.err)
	}
	if r := run(t, "generate", "--coverage-once", "--rate", "10", "-n", "10"); r.code != 2 || !strings.Contains(r.err, "--coverage-once") {
		t.Errorf("--rate: %+v", r)
	}
	noAWS := writeConfig(t, func(s string) string {
		i, j := strings.Index(s, "\naws:"), strings.Index(s, "\ngcp:")
		if i < 0 || j < i {
			t.Fatal("the default has no aws section to cut")
		}
		return strings.Replace(s[:i]+s[j:], "  aws: 0.5 ", "  aws: 0   ", 1)
	})
	if r := run(t, "generate", "--coverage-once", "--config", noAWS, "-n", "10", "--end", fixed, "--scenarios", "none"); r.code == 0 || !strings.Contains(r.err, "needs the aws section") {
		t.Errorf("no aws section: %+v", r)
	}
}

// sameFile says whether the files at a and b hold the same bytes.
func sameFile(t *testing.T, a, b string) bool {
	t.Helper()
	x, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(x, y)
}
