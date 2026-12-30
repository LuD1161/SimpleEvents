package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// stubCatalog replaces the catalog sweep and the coverage table's sweep for the duration of a test.
func stubCatalog(t *testing.T, err error) {
	t.Helper()
	old := checkCatalog
	oldCov := coverageTable
	checkCatalog = func(*core.Registry) error { return err }
	coverageTable = func(*core.Registry) (string, error) { return "| Source |\n", nil }
	t.Cleanup(func() { checkCatalog, coverageTable = old, oldCov })
}

// goodScenarios and goodScoring hold the generated blocks of docs/scenarios.md and docs/scoring.md.
const (
	goodScenarios = "intro\n" + begin + "\nold\n" + end + "\nend\n"
	goodScoring   = "intro\n" + neBegin + "\nold\n" + neEnd + "\nend\n"
	goodReadme    = "intro\n" + badgeBegin + "\nold\n" + badgeEnd + "\n" + covBegin + "\nold\n" + covEnd + "\nend\n"
)

// tree makes a repository root with docs/scenarios.md, docs/scoring.md and README.md holding scenarios, scoring
// and readme; an empty string leaves that file out.
func tree(t *testing.T, scenarios, scoring string, readme ...string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	rd := goodReadme
	if len(readme) > 0 {
		rd = readme[0]
	}
	for name, body := range map[string]string{"docs/scenarios.md": scenarios, "docs/scoring.md": scoring, "README.md": rd} {
		if body == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRunWritesEveryFile(t *testing.T) {
	stubCatalog(t, nil)
	root := tree(t, goodScenarios, goodScoring)
	if err := run(root); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"docs/cli.md", "docs/events.md", "docs/label.schema.json", "docs/config.schema.json", "docs/config.md"} {
		if fi, err := os.Stat(filepath.Join(root, f)); err != nil || fi.Size() == 0 {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	for f, want := range map[string]string{"docs/scenarios.md": "| Scenario |", "docs/scoring.md": "| Reason |", "README.md": "| Source |"} {
		b, _ := os.ReadFile(filepath.Join(root, f))
		s := string(b)
		if strings.Contains(s, "\nold\n") || !strings.HasPrefix(s, "intro\n") || !strings.HasSuffix(s, "end\n") ||
			!strings.Contains(s, want) {
			t.Fatalf("%s block not replaced or text around it lost:\n%.400s", f, s)
		}
	}
}

func TestRunReportsEachFailure(t *testing.T) {
	stubCatalog(t, nil)
	for _, c := range []struct {
		name      string
		scenarios string
		scoring   string
		block     string // a directory created at this path so writing the file fails
		want      string
	}{
		{"events.md", goodScenarios, goodScoring, "docs/events.md", "events.md"},
		{"label schema", goodScenarios, goodScoring, "docs/label.schema.json", "label.schema.json"},
		{"config schema", goodScenarios, goodScoring, "docs/config.schema.json", "config.schema.json"},
		{"config reference", goodScenarios, goodScoring, "docs/config.md", "config.md"},
		{"no scenarios doc", "", goodScoring, "", "scenarios.md"},
		{"no scoring doc", goodScenarios, "", "", "scoring.md"},
		{"no scenario markers", "nothing here\n", goodScoring, "", "scenarios"},
		{"no no-event markers", goodScenarios, "nothing here\n", "", "no-event reasons"},
		{"no README", goodScenarios, goodScoring, "", "README.md"},
		{"no coverage markers", goodScenarios, goodScoring, "", "coverage"},
		{"no badge markers", goodScenarios, goodScoring, "", "badges"},
	} {
		readme := goodReadme
		switch c.name {
		case "no README":
			readme = ""
		case "no coverage markers":
			readme = "nothing here\n"
		case "no badge markers":
			readme = "intro\n" + covBegin + "\nold\n" + covEnd + "\nend\n"
		}
		root := tree(t, c.scenarios, c.scoring, readme)
		if c.block != "" {
			if err := os.MkdirAll(filepath.Join(root, c.block), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		err := run(root)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: run = %v, want an error mentioning %q", c.name, err, c.want)
		}
	}
}

func TestRunStopsOnCatalogMismatch(t *testing.T) {
	stubCatalog(t, errors.New("catalog out of sync: test"))
	root := tree(t, goodScenarios, goodScoring)
	if err := run(root); err == nil || !strings.Contains(err.Error(), "catalog out of sync") {
		t.Fatalf("run = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "docs", "events.md")); err == nil {
		t.Fatal("events.md written although the catalog check failed")
	}
}

func TestGendocsExitCodes(t *testing.T) {
	stubCatalog(t, nil)
	var stderr bytes.Buffer
	if code := gendocs([]string{"-root", tree(t, goodScenarios, goodScoring)}, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("success: code %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	if code := gendocs([]string{"-root", filepath.Join(t.TempDir(), "missing")}, &stderr); code != 1 || !strings.HasPrefix(stderr.String(), "gendocs: ") {
		t.Fatalf("missing root: code %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	if code := gendocs([]string{"-no-such-flag"}, &stderr); code != 2 || !strings.Contains(stderr.String(), "-root") {
		t.Fatalf("bad flag: code %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	if code := gendocs([]string{"-h"}, &stderr); code != 0 || !strings.Contains(stderr.String(), "repository root") {
		t.Fatalf("-h: code %d, stderr %q", code, stderr.String())
	}
}

// unknownSource emits a record no catalog knows.
type unknownSource struct{}

func (unknownSource) Name() string { return "unknown" }
func (unknownSource) Kind() string { return "unknown.test" }
func (unknownSource) Baseline(_ *core.Ctx, ts float64) core.Ev {
	return core.Ev{TS: ts, Source: "unknown.test", Record: map[string]any{"eventName": "Nope"}}
}
func (unknownSource) Scenarios() []core.Scenario {
	return []core.Scenario{{Name: "unknown_scn", Source: "unknown.test", GenAt: func(_ *core.Ctx, ts float64, _ string) []core.Ev {
		return []core.Ev{{TS: ts, Source: "unknown.test", Record: "not a map"}}
	}}}
}
func (unknownSource) Retime(e *core.Ev, ts, _ float64) { e.TS = ts }

// A registry whose sources emit nothing the catalog knows leaves every catalog row stale, and the events doc
// has no section for a source without rows.
func TestCatalogCoverageDetectsStaleRows(t *testing.T) {
	reg := &core.Registry{}
	reg.Register(unknownSource{})
	err := CatalogCoverage(reg)
	if err == nil || !strings.Contains(err.Error(), "stale rows") || !strings.Contains(err.Error(), "aws.cloudtrail") {
		t.Fatalf("CatalogCoverage = %v", err)
	}
	if _, ok := eventID("unknown.test", map[string]any{"eventName": "Nope"}); ok {
		t.Fatal("eventID should not know an unregistered source")
	}
	doc := EventsDoc(reg)
	if !strings.HasPrefix(doc, "# Event catalog") || strings.Contains(doc, "\n## ") {
		t.Fatalf("events doc for a source without rows should have no sections:\n%s", doc)
	}
}
