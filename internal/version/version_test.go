package version

import (
	"runtime/debug"
	"testing"
)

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

// withBuildInfo replaces the build info for the duration of the test.
func withBuildInfo(t *testing.T, bi *debug.BuildInfo, ok bool) {
	t.Helper()
	old := readBuildInfo
	readBuildInfo = func() (*debug.BuildInfo, bool) { return bi, ok }
	t.Cleanup(func() { readBuildInfo = old })
}

func TestStringAndCommitFromBuildInfo(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{
		Main:     debug.Module{Version: "v1.4.0"},
		Settings: []debug.BuildSetting{{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "0123abcd"}},
	}, true)
	if got := String(); got != "1.4.0" {
		t.Errorf("String() = %q, want the module version without v", got)
	}
	if got := Commit(); got != "0123abcd" {
		t.Errorf("Commit() = %q, want the vcs.revision setting", got)
	}
}

func TestCommitWithoutRevision(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs", Value: "git"}}}, true)
	if got := Commit(); got != "" {
		t.Errorf("Commit() = %q, want empty when the build has no revision", got)
	}
}

func TestNoBuildInfo(t *testing.T) {
	withBuildInfo(t, nil, false)
	if got := String(); got != "dev" {
		t.Errorf("String() = %q, want dev without build info", got)
	}
	if got := Commit(); got != "" {
		t.Errorf("Commit() = %q, want empty without build info", got)
	}
	old := Version
	Version = "9.9.9"
	t.Cleanup(func() { Version = old })
	if got := String(); got != "9.9.9" {
		t.Errorf("String() = %q, want the linked version even without build info", got)
	}
}

func TestLinked(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	for v, want := range map[string]bool{"dev": false, "": false, "0.2.0": true} {
		Version = v
		if Linked() != want {
			t.Errorf("Linked() with Version %q = %v", v, !want)
		}
	}
}
