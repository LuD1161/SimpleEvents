package config

import (
	_ "embed"
	"fmt"
	"strings"
)

// largeCompanyBlocks are the blocks the large-company preset puts into the default. Each starts with a marker line,
// "#@ before: " or "#@ replace: ", and the line of the default it goes before or replaces.
//
//go:embed large_company.yaml
var largeCompanyBlocks string

// largeCompanyHeader replaces the default's first line.
const largeCompanyHeader = "# SimpleEvents configuration: the large-company preset (generated from the built-in default; do not edit).\n" +
	"# Regenerate with go generate ./... after changing internal/config/default.yaml or internal/config/large_company.yaml.\n" +
	"# Its rates are set for about 1.2 million AWS events a day; six busy hours of it:\n" +
	"#   simple-events generate --config docs/examples/large-company.yaml --sources aws=1 -n 300000 --days 0.25\n"

// LargeCompanyYAML is docs/examples/large-company.yaml: the built-in default with the blocks of large_company.yaml
// (bulk resources, workload roles, EKS pods, more calls, machine writes) put into its aws section. Generating it
// keeps the preset in step with every change to the default.
func LargeCompanyYAML() ([]byte, error) {
	d := string(DefaultYAML())
	out := largeCompanyHeader + d[strings.IndexByte(d, '\n')+1:]
	for _, b := range strings.Split(largeCompanyBlocks, "#@ ")[1:] {
		marker, text, _ := strings.Cut(b, "\n")
		how, line, _ := strings.Cut(marker, ": ")
		if n := strings.Count(out, "\n"+line+"\n"); n != 1 {
			return nil, fmt.Errorf("large-company preset: the default has the line %q %d times, want once", line, n)
		}
		if how == "before" {
			text += line + "\n"
		}
		out = strings.Replace(out, "\n"+line+"\n", "\n"+text, 1)
	}
	return []byte(out), nil
}
