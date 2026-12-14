//go:generate go run ../../../cmd/simple-events scenarios schema --out ../../../docs/scenario.schema.json

// Package schemas links the provider schemas of the scenario language, the way sources/all links the sources.
// Each provider ships its schema as embedded data in sources/<name>/schema; this package only lists them.
package schemas

import (
	"io/fs"

	"github.com/LuD1161/SimpleEvents/internal/scenario"
	aws "github.com/LuD1161/SimpleEvents/sources/aws/schema"
	gcp "github.com/LuD1161/SimpleEvents/sources/gcp/schema"
	github "github.com/LuD1161/SimpleEvents/sources/github/schema"
	okta "github.com/LuD1161/SimpleEvents/sources/okta/schema"
	workspace "github.com/LuD1161/SimpleEvents/sources/workspace/schema"
)

// FS returns each provider's schema folder, keyed by the provider id a file names under schema:.
func FS() map[string]fs.FS {
	return map[string]fs.FS{"aws": aws.FS, "okta": okta.FS, "gcp": gcp.FS, "workspace": workspace.FS, "github": github.FS}
}

// Registry loads every provider schema.
func Registry() (*scenario.Registry, error) { return scenario.NewRegistry(FS()) }
