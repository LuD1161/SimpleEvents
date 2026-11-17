package version

import "testing"

func TestVersion(t *testing.T) {
	if Version == "" {
		t.Fatal("empty version")
	}
	_ = Commit() // empty under `go test`; the value depends on how the binary was built
}
