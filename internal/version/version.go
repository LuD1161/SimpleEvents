// Package version holds the build version of simple-events.
package version

import (
	"runtime/debug"
	"strings"
)

// Version is the release version. It is a variable so a release build can override it with -ldflags -X.
// Left at its default, String falls back to the module version Go records for `go install ...@vX.Y.Z`.
var Version = "dev"

// readBuildInfo is debug.ReadBuildInfo; tests replace it to cover builds with and without build info.
var readBuildInfo = debug.ReadBuildInfo

// String returns the version to report: the -ldflags value when one was set, otherwise the module
// version from the build info (without its leading "v"), otherwise "dev".
func String() string {
	bi, ok := readBuildInfo()
	if !ok {
		return resolve(Version, "")
	}
	return resolve(Version, bi.Main.Version)
}

// resolve picks the reported version from the linked-in value and the module version.
func resolve(linked, module string) string {
	if linked != "" && linked != "dev" {
		return linked
	}
	// "(devel)" marks a build from a source checkout; it is not a version.
	if module != "" && module != "(devel)" {
		return strings.TrimPrefix(module, "v")
	}
	return "dev"
}

// Linked reports whether a release build linked a version in with -ldflags. `go install` and builds from a
// checkout leave Version at "dev" (String may still find a module version), and are updated with `go install`,
// not replaced by `simple-events update`.
func Linked() bool { return Version != "" && Version != "dev" }

// Commit returns the VCS revision the binary was built from, or "" when the build carries none
// (for example under `go run` or `go test`).
func Commit() string {
	bi, ok := readBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}
