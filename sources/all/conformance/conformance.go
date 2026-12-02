// Package conformance links every source's vendor-typed conformance check (sdk/conformance) for tests and the
// evaluation harness. The generator binary does not import it, so vendor SDKs used only by checks stay out of it.
package conformance

import (
	_ "github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
	_ "github.com/LuD1161/SimpleEvents/sources/github/conformance"
	_ "github.com/LuD1161/SimpleEvents/sources/okta/conformance"
	_ "github.com/LuD1161/SimpleEvents/sources/workspace/conformance"
)
