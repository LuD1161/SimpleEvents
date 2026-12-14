package sdk

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCompileScenarioFile(t *testing.T) {
	aws, err := os.ReadFile("../sources/aws/schema/v1/schema.yaml")
	if err != nil {
		t.Fatal(err)
	}
	schemas := map[string]fs.FS{"aws": fstest.MapFS{"v1/schema.yaml": {Data: aws}}}
	cp, err := CompileScenarioFile("../internal/cli/testdata/scenariofiles/key_rotation_clean.scenario.yaml", schemas)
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
	if _, err := CompileScenarioFile(bad, schemas); err == nil || !strings.Contains(err.Error(), "does not pass the checker") {
		t.Fatalf("a bad file: %v", err)
	}
	if _, err := CompileScenarioFile(filepath.Join(t.TempDir(), "missing.yaml"), schemas); err == nil {
		t.Fatal("a missing file compiled")
	}
}
