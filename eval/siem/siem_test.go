// Package siem holds the SIEM evaluation harness (shell and Python, see README.md). This Go test runs the harness's
// Python unit tests, so `go test ./...` in CI runs them with everything else.
package siem

import (
	"os/exec"
	"testing"
)

func TestPythonUnitTests(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed; the SIEM harness scripts need it")
	}
	// Each engine folder with Python tests is listed here; discovery does not reach subfolders without packages.
	for _, dir := range []string{".", "sigma-pysigma"} {
		out, err := exec.Command(py, "-I", "-B", "-m", "unittest", "discover", "-s", dir, "-p", "test_*.py").CombinedOutput()
		if err != nil {
			t.Fatalf("python unit tests in %s failed: %v\n%s", dir, err, out)
		}
		t.Logf("%s: %s", dir, out)
	}
}
