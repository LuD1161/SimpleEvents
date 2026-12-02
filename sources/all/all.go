// Package all links every source into the binary. Adding a source means adding one blank import here.
// The example source is not linked: it is test-only.
package all

import (
	_ "github.com/LuD1161/SimpleEvents/sources/aws"
	_ "github.com/LuD1161/SimpleEvents/sources/gcp"
	_ "github.com/LuD1161/SimpleEvents/sources/github"
	_ "github.com/LuD1161/SimpleEvents/sources/okta"
	_ "github.com/LuD1161/SimpleEvents/sources/stories"
	_ "github.com/LuD1161/SimpleEvents/sources/workspace"
)
