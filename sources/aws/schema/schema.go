// Package schema holds the aws schema of the scenario language as embedded data: entity types, bind keys,
// states, attributes, actions, results and outcome rows. The scenario checker reads it; it holds no code.
package schema

import "embed"

// FS holds one folder per schema version: v<N>/schema.yaml, and v<N>/captured.actions.yaml, the captured calls a
// scenario file may make, which go generate writes from sources/aws/apidata.
//
//go:generate go run ../internal/gencaptured -out v1/captured.actions.yaml
//go:embed v1/*.yaml
var FS embed.FS
