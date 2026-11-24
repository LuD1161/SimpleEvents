package version

import "testing"

func TestVersion(t *testing.T) {
	if String() == "" {
		t.Fatal("empty version")
	}
	_ = Commit() // empty under `go test`; the value depends on how the binary was built
}

func TestResolve(t *testing.T) {
	for _, c := range []struct{ linked, module, want string }{
		{"1.2.3", "v0.1.0", "1.2.3"},                                // a release build's -ldflags value wins
		{"dev", "v0.1.0", "0.1.0"},                                  // go install ...@v0.1.0
		{"dev", "(devel)", "dev"},                                   // built from a source checkout
		{"dev", "", "dev"},                                          // no build info
		{"", "v0.1.1-0.20261101-abcdef", "0.1.1-0.20261101-abcdef"}, // pseudo-version
	} {
		if got := resolve(c.linked, c.module); got != c.want {
			t.Errorf("resolve(%q, %q) = %q, want %q", c.linked, c.module, got, c.want)
		}
	}
}
