package cli

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"os"
	"path/filepath"
	"testing"
)

// Byte-for-byte regression: a small fixed-seed run must not change unless someone means it to. Every registered
// source gets its own run, so a new source cannot ship without pinned output, and a missing golden file fails.
//
// Regenerate on purpose with UPDATE_GOLDEN=1 go test ./internal/cli -run TestGolden, then review `git diff
// internal/cli/testdata` before committing it with the change that caused it.
func TestGolden(t *testing.T) {
	base := []string{"generate", "-n", "300", "--seed", "7", "--days", "1", "--end", "2026-11-01T00:00:00Z",
		"--per-scenario", "1", "--duplicates", "0.02", "--late", "0.03", "-q"}
	type goldenRun struct {
		name  string
		extra []string
	}
	var runs []goldenRun
	for _, s := range coreRegistry().Sources() {
		runs = append(runs, goldenRun{s.Name(), []string{"--sources", s.Name() + "=1"}})
	}
	runs = append(runs, goldenRun{"default-mix", nil}, goldenRun{"outage", []string{"--profile", "outage", "--outage-minutes", "60"}},
		goldenRun{"spiky", []string{"--profile", "spiky"}})
	update := os.Getenv("UPDATE_GOLDEN") == "1"
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			labels := filepath.Join(t.TempDir(), "labels.jsonl")
			res := run(t, append(append(append([]string{}, base...), r.extra...), "--labels", labels)...)
			if res.code != 0 {
				t.Fatalf("%+v", res)
			}
			lb, err := os.ReadFile(labels)
			if err != nil {
				t.Fatal(err)
			}
			for suffix, got := range map[string]string{"events": res.out, "labels": string(lb)} {
				path := filepath.Join("testdata", "golden", r.name+"."+suffix+".golden")
				if update {
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v\nno golden file: run UPDATE_GOLDEN=1 go test ./internal/cli -run TestGolden and review the result", err)
				}
				if got != string(want) {
					t.Errorf("%s changed. If intended: UPDATE_GOLDEN=1 go test ./internal/cli -run TestGolden, review the diff, commit it", path)
				}
			}
		})
	}
}

func coreRegistry() *core.Registry { return core.Default }
