// Package schema holds the workspace schema of the scenario language as embedded data: entity types, bind keys,
// states, attributes, actions, results and outcome rows. The scenario checker reads it; it holds no code.
package schema

import "embed"

// FS holds one folder per schema version, v<N>/schema.yaml.
//
//go:embed v1/schema.yaml
var FS embed.FS
