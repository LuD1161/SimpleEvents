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

// TestUnverifiedCorpus: files that rely on Assumed outcome rows pass the static checker, fail the plan-time
// evidence check by default, and pass it when the configuration allows unverified outcomes.
func TestUnverifiedCorpus(t *testing.T) {
	for _, f := range globScenarios(t, filepath.Join("testdata", "valid_unverified")) {
		t.Run(filepath.Base(f), func(t *testing.T) {
			r := checkPath(t, f)
			if !r.OK() {
				t.Fatalf("want no static errors, got:\n%s", render(r))
			}
			notes := 0
			for _, d := range r.Diagnostics {
				if d.ID == StateEvidence && d.Severity == Note {
					notes++
				}
			}
			if notes == 0 {
				t.Fatal("want an S-STATE-011 note")
			}
			pr := r.Plan(nil, PlanOptions{})
			if pr.OK() {
				t.Fatal("want the plan-time evidence check to refuse it by default")
			}
			for _, d := range pr.Diagnostics {
				if d.ID != StateEvidence {
					t.Fatalf("want only S-STATE-011 at plan time, got %s", d)
				}
			}
			if pr := r.Plan(nil, PlanOptions{AllowUnverifiedOutcomes: true}); !pr.OK() {
				t.Fatalf("want it to pass with allow_unverified_outcomes, got %v", pr.Diagnostics)
			}
		})
	}
}

// TestRound3Invalid: the round-3 files that are invalid as written fail with the id their header names, as their
// first error (later errors may follow from the same cause).
func TestRound3Invalid(t *testing.T) {
	for _, f := range globScenarios(t, filepath.Join("testdata", "r3bad")) {
		t.Run(filepath.Base(f), func(t *testing.T) {
			id, _ := expectation(t, f)
			ds := failures(t, f)
			if len(ds) == 0 {
				t.Fatalf("want %s, the checker accepted it", id)
			}
			if ds[0].ID != id {
				t.Fatalf("want %s first, got:\n%s", id, renderDiags(ds))
			}
		})
	}
}
