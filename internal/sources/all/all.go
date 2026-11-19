// Package all links every source into the binary. Adding a source means adding one blank import here.
package all

import (
	_ "github.com/LuD1161/SimpleEvents/internal/sources/aws"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/gcp"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/github"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/okta"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/stories"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/workspace"
)
