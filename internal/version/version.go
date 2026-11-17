// Package version holds the build version of simple-events.
package version

import "runtime/debug"

// Version is the release version. It is a variable so a release build can override it with -ldflags -X.
var Version = "0.2.0-dev"

// Commit returns the VCS revision the binary was built from, or "" when the build carries none
// (for example under `go run` or `go test`).
func Commit() string {
	bi, ok := debug.ReadBuildInfo()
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
