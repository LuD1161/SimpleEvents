package config

import (
	"bytes"
	_ "embed"
	"fmt"
)

// largeCompanyBlock is the aws block the large-company preset adds to the default.
//
//go:embed large_company.yaml
var largeCompanyBlock []byte

// largeCompanyAnchor is the default's line the block goes before: right after aws.resources.
const largeCompanyAnchor = "  # Routine CloudTrail traffic: what fills the slots -n gives the aws source."

// largeCompanyHeader replaces the default's first line.
const largeCompanyHeader = "# SimpleEvents configuration: the large-company preset (generated from the built-in default; do not edit).\n" +
	"# Regenerate with go generate ./... after changing internal/config/default.yaml or internal/config/large_company.yaml.\n" +
	"#   simple-events generate --config docs/examples/large-company.yaml\n"

// LargeCompanyYAML is docs/examples/large-company.yaml: the built-in default with the large-company block (bulk
// resources, workload roles, resource skew) added to its aws section. Generating it keeps the preset in step
// with every change to the default.
func LargeCompanyYAML() ([]byte, error) {
	d := DefaultYAML()
	i := bytes.Index(d, []byte(largeCompanyAnchor))
	if i < 0 {
		return nil, fmt.Errorf("large-company preset: the default has no line %q to add the block before", largeCompanyAnchor)
	}
	first := bytes.IndexByte(d, '\n') + 1
	var b bytes.Buffer
	b.WriteString(largeCompanyHeader)
	b.Write(d[first:i])
	b.Write(largeCompanyBlock)
	b.Write(d[i:])
	return b.Bytes(), nil
}
