package scenario

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var wantRe = regexp.MustCompile(`^# want: (S-[A-Z]+-\d{3})`)

// expectation reads a seeded file's wanted id and the line its marker (# <-) sits on (0 if it has none).
func expectation(t *testing.T, path string) (string, int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	id, line, n := "", 0, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
		if m := wantRe.FindStringSubmatch(sc.Text()); m != nil && id == "" {
			id = m[1]
		}
		if strings.HasSuffix(strings.TrimSpace(sc.Text()), "# <-") && line == 0 {
			line = n
		}
	}
	if id == "" {
		t.Fatalf("%s has no `# want: <ID>` line", path)
	}
	return id, line
}

// failures returns the error diagnostics of a file: the static ones, and when it passes statically, the plan-time
// ones (S-STATE-011 is a note statically and an error at plan time).
func failures(t *testing.T, path string) []Diagnostic {
	r := checkPath(t, path)
	var out []Diagnostic
	for _, d := range r.Diagnostics {
		if d.Severity == Error {
			out = append(out, d)
		}
	}
	if len(out) == 0 && !r.Fragment {
		out = r.Plan(nil, PlanOptions{}).Diagnostics
	}
	return out
}

// TestMutationSuite: at least two seeded bugs per check id (68 files, plus two added for the transition-from check
// after review). Each must fail with exactly its id, at its line.
func TestMutationSuite(t *testing.T) {
	files := globScenarios(t, filepath.Join("testdata", "mutations"))
	perID := map[string]int{}
	caught := 0
	for _, f := range files {
		id, line := expectation(t, f)
		perID[id]++
		t.Run(filepath.Base(f), func(t *testing.T) {
			ds := failures(t, f)
			if len(ds) == 0 {
				t.Fatalf("want %s, the checker accepted the file", id)
			}
			var lines []int
			for _, d := range ds {
				if d.ID != id {
					t.Fatalf("want only %s, got:\n%s", id, renderDiags(ds))
				}
				if d.File == "" || d.Line < 1 {
					t.Fatalf("diagnostic without file:line: %s", d)
				}
				lines = append(lines, d.Line)
			}
			if line > 0 && !slices.Contains(lines, line) {
				t.Fatalf("want %s at line %d, got lines %v:\n%s", id, line, lines, renderDiags(ds))
			}
			caught++
		})
	}
	for _, id := range CheckIDs {
		if perID[id] < 2 {
			t.Errorf("check %s has %d seeded bugs, want at least 2", id, perID[id])
		}
	}
	if len(files) < 2*len(CheckIDs) {
		t.Errorf("%d seeded files, want at least %d", len(files), 2*len(CheckIDs))
	}
	t.Logf("mutation suite: %d of %d caught with the expected id and line", caught, len(files))
}

func renderDiags(ds []Diagnostic) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString(d.String())
		b.WriteByte('\n')
	}
	return b.String()
}
