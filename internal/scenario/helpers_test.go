package scenario

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

var (
	regOnce sync.Once
	regVal  *Registry
	regErr  error
)

// testRegistry loads the provider schemas straight from the source folders (the schemas package imports this
// one, so the tests cannot import it).
func testRegistry(t testing.TB) *Registry {
	t.Helper()
	regOnce.Do(func() {
		m := map[string]fs.FS{}
		for _, p := range []string{"aws", "okta", "gcp", "workspace", "github"} {
			m[p] = os.DirFS(filepath.Join("..", "..", "sources", p, "schema"))
		}
		regVal, regErr = NewRegistry(m)
	})
	if regErr != nil {
		t.Fatal(regErr)
	}
	return regVal
}

func checkPath(t testing.TB, path string) *Result {
	t.Helper()
	r, err := CheckFile(testRegistry(t), path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func errorIDs(r *Result) []string {
	var out []string
	for _, d := range r.Diagnostics {
		if d.Severity == Error {
			out = append(out, d.ID)
		}
	}
	sort.Strings(out)
	return out
}

func render(r *Result) string {
	var b strings.Builder
	for _, d := range r.Diagnostics {
		b.WriteString(d.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func globScenarios(t testing.TB, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.scenario.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no scenario files in %s: %v", dir, err)
	}
	return files
}
