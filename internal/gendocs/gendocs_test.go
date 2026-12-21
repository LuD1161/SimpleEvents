package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

func TestReplaceBlock(t *testing.T) {
	doc := "before\n" + begin + "\nold\n" + end + "\nafter\n"
	got, err := ReplaceBlock(doc, "new\n")
	if err != nil || got != "before\n"+begin+"\nnew\n"+end+"\nafter\n" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ReplaceBlock("no markers", "x"); err == nil {
		t.Fatal("missing markers must error")
	}
}

// The event catalog must cover exactly what the sources emit: a new event without a documented row, or a row
// for an event nothing emits anymore, is a generation failure (and so a CI failure).
func TestCatalogCoversEmissions(t *testing.T) {
	if err := CatalogCoverage(core.Default); err != nil {
		t.Fatal(err)
	}
}

func TestEventsDocRenders(t *testing.T) {
	doc := EventsDoc(core.Default)
	for _, want := range []string{"# Event catalog", "AWS CloudTrail", "Okta System Log", "`user.session.start`",
		"Transitive events", "sessionCredentialFromConsole"} {
		if !strings.Contains(doc, want) {
			t.Errorf("events doc lacks %q", want)
		}
	}
}

func TestRendering(t *testing.T) {
	tbl := ScenarioTable(core.Default)
	for _, want := range []string{"| `clickops_managed_resource` | misconfiguration | `aws.cloudtrail` |", "`unplanned_change_managed_resource`", "Stratus `aws.exposure.public-bucket`, ATT&CK T1530"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("table lacks %q", want)
		}
	}
	ref := CLIReference(core.Default)
	for _, want := range []string{"DO NOT EDIT", "## generate", "## replay", "## scenarios", "## world", "## config", "## score", "`-n, --count N`", "`--telemetry PATH`", "`--fail-under METRIC=VALUE`"} {
		if !strings.Contains(ref, want) {
			t.Errorf("reference lacks %q", want)
		}
	}
}

// The committed docs must equal what the generator writes: the same check CI makes with `git diff`.
func TestCommittedDocsAreFresh(t *testing.T) {
	root := filepath.Join("..", "..")
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"docs/scenarios.md", "docs/scoring.md", "README.md"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(tmp); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"docs/scenarios.md", "docs/scoring.md", "README.md", "docs/cli.md", "docs/label.schema.json", "docs/config.md", "docs/config.schema.json"} {
		want, _ := os.ReadFile(filepath.Join(tmp, f))
		got, err := os.ReadFile(filepath.Join(root, f))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s is stale: run `go generate ./...`", f)
		}
	}
	if err := run(filepath.Join(tmp, "missing")); err == nil {
		t.Fatal("missing root must error")
	}
}
