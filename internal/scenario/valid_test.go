package scenario

import (
	"path/filepath"
	"testing"
)

// TestValidCorpus: every design example and every valid round-3 stress file passes the static checker.
func TestValidCorpus(t *testing.T) {
	for _, f := range globScenarios(t, filepath.Join("testdata", "valid")) {
		t.Run(filepath.Base(f), func(t *testing.T) {
			r := checkPath(t, f)
			if !r.OK() {
				t.Fatalf("want no errors, got:\n%s", render(r))
			}
			if testing.Verbose() {
				t.Logf("MaxSpan %v MinScale %.3f MinWindow %v\n%s", r.MaxSpan, r.MinScale, r.MinWindow, render(r))
			}
		})
	}
}
