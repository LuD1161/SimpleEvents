package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Out-of-range flag values are usage errors (exit 2) that name the flag and the allowed range.
func TestGenerateRejectsOutOfRangeFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"poison nan", []string{"--poison", "nan"}, "--poison must be a finite number"},
		{"poison inf", []string{"--poison", "inf"}, "--poison must be a finite number"},
		{"poison above 1", []string{"--poison", "50"}, "--poison must be in [0, 1]"},
		{"poison negative", []string{"--poison", "-0.1"}, "--poison must be in [0, 1]"},
		{"late above 1", []string{"--late", "2"}, "--late must be in [0, 1]"},
		{"late nan", []string{"--late", "NaN"}, "--late must be a finite number"},
		{"duplicates above 1", []string{"--duplicates", "1.5"}, "--duplicates must be in [0, 1]"},
		{"duplicates inf", []string{"--duplicates", "+Inf"}, "--duplicates must be a finite number"},
		{"no-events above 1", []string{"--no-events", "2"}, "--no-events must be in [0, 1]"},
		{"no-events nan", []string{"--no-events", "nan"}, "--no-events must be a finite number"},
		{"days zero", []string{"--days", "0"}, "--days must be > 0"},
		{"days negative", []string{"--days", "-3"}, "--days must be > 0"},
		{"days nan", []string{"--days", "nan"}, "--days must be a finite number"},
		{"rate nan", []string{"--rate", "nan"}, "--rate must be a finite number"},
		{"rate inf", []string{"--rate", "inf"}, "--rate must be a finite number"},
		{"rate negative", []string{"--rate", "-5"}, "--rate must be >= 0"},
		{"outage zero", []string{"--profile", "outage", "--outage-minutes", "0"}, "--outage-minutes must be > 0 with --profile outage"},
		{"outage negative", []string{"--profile", "outage", "--outage-minutes", "-1"}, "--outage-minutes must be > 0 with --profile outage"},
		{"outage inf", []string{"--outage-minutes", "inf"}, "--outage-minutes must be a finite number"},
		{"count negative", []string{"-n", "-1"}, "--count and --per-scenario must be >= 0"},
	}
	for _, c := range cases {
		r := run(t, append([]string{"generate", "--sources", "example=1"}, c.args...)...)
		if r.code != 2 || !strings.Contains(r.err, c.want) || strings.Count(strings.TrimSpace(r.err), "\n") != 0 || r.out != "" {
			t.Errorf("%s: code %d out %q err %q", c.name, r.code, r.out, r.err)
		}
	}
}

// Values at the edge of the allowed range, and flags that only matter in some modes, still work.
func TestGenerateAcceptsBoundaryFlags(t *testing.T) {
	for name, args := range map[string][]string{
		"fractions at 0":          {"--late", "0", "--duplicates", "0", "--poison", "0"},
		"fractions at 1":          {"--late", "1", "--duplicates", "1"},
		"outage minutes ignored":  {"--outage-minutes", "0"},
		"days ignored in stream":  {"--rate", "5000", "--days", "0", "--scenarios", "none"},
		"days ignored with start": {"--start", "2026-10-01T00:00:00Z", "--end", "2026-10-02T00:00:00Z", "--days", "0", "--scenarios", "none"},
	} {
		if r := gen(t, append([]string{"-n", "200", "-q"}, args...)...); r.code != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestScoreEmptyPredictions(t *testing.T) {
	dir := t.TempDir()
	labels := filepath.Join(dir, "l.jsonl")
	if r := gen(t, "-n", "50", "--labels", labels, "-q"); r.code != 0 {
		t.Fatal(r)
	}
	for name, content := range map[string]string{"zero bytes": "", "blank lines": "\n  \n"} {
		pf := filepath.Join(dir, "empty.jsonl")
		_ = os.WriteFile(pf, []byte(content), 0o644)
		r := run(t, "score", "--truth", labels, "--predictions", pf)
		if r.code != 1 || r.out != "" || !strings.Contains(r.err, "has no predictions") || strings.Count(strings.TrimSpace(r.err), "\n") != 0 {
			t.Errorf("%s: %+v", name, r)
		}
		if r := run(t, "score", "--truth", labels, "--predictions", pf, "--allow-empty-predictions"); r.code != 0 || !strings.Contains(r.out, "missing") {
			t.Errorf("%s with flag: %+v", name, r)
		}
		// --fail-over keeps working once empty files are allowed.
		if r := run(t, "score", "--truth", labels, "--predictions", pf, "--allow-empty-predictions", "--fail-over", "missing_predictions=0"); r.code != 1 || !strings.Contains(r.err, "FAIL: missing_predictions") {
			t.Errorf("%s fail-over: %+v", name, r)
		}
	}
}
