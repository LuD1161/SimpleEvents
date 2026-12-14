package sdk

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompileScenarioFile(t *testing.T) {
	cp, err := CompileScenarioFile("../internal/cli/testdata/scenariofiles/key_rotation_clean.scenario.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cp.Name != "key_rotation_clean" || len(cp.Events) != 4 {
		t.Fatalf("compiled %s with %d events", cp.Name, len(cp.Events))
	}
	bad := filepath.Join(t.TempDir(), "bad.scenario.yaml")
	if err := os.WriteFile(bad, []byte("language: 1\nscenario: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CompileScenarioFile(bad); err == nil || !strings.Contains(err.Error(), "does not pass the checker") {
		t.Fatalf("a bad file: %v", err)
	}
	if _, err := CompileScenarioFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("a missing file compiled")
	}
}
