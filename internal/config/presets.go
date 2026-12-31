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

// largeCompanyHeader replaces the default's header, everything before its rules: the default's lines about being
// built in and printed by `config default` are not true of the preset.
const largeCompanyHeader = "# SimpleEvents configuration: the large-company preset (generated from the built-in default; do not edit).\n" +
	"# Regenerate with go generate ./... after changing internal/config/default.yaml or internal/config/large_company.yaml.\n" +
	"# It is the built-in default with bulk resources, workload roles, EKS pods, more calls and machine writes turned on\n" +
	"# in its aws section. It loads only with --config. Its rates are set for about 1.2 million AWS events a day; six busy\n" +
	"# hours of it:\n" +
	"#   simple-events generate --config docs/examples/large-company.yaml --sources aws=1 -n 300000 --days 0.25\n" +
	"#\n" +
	"# Rules:\n" +
	"#   - Exactly one configuration is in effect. This file, passed with --config, replaces the built-in default\n" +
	"#     entirely: nothing from the default is merged in, and no other file is ever read implicitly.\n"

// largeCompanyKeepFrom is the first line of the default's header that the preset keeps: the rules after the first,
// which speaks of the default as "this one".
const largeCompanyKeepFrom = "#   - Unknown keys are errors"

// LargeCompanyYAML is docs/examples/large-company.yaml: the built-in default with the blocks of large_company.yaml
// (bulk resources, workload roles, EKS pods, more calls, machine writes) put into its aws section. Generating it
// keeps the preset in step with every change to the default.
func LargeCompanyYAML() ([]byte, error) {
	return presetYAML("large-company", largeCompanyHeader, largeCompanyBlocks)
}

// postureNoiseBlocks are the blocks the posture-noise preset puts into the default, marked as largeCompanyBlocks are.
//
//go:embed posture_noise.yaml
var postureNoiseBlocks string

// postureNoiseHeader replaces the default's header, as largeCompanyHeader does.
const postureNoiseHeader = "# SimpleEvents configuration: the posture-noise preset (generated from the built-in default; do not edit).\n" +
	"# Regenerate with go generate ./... after changing internal/config/default.yaml or internal/config/posture_noise.yaml.\n" +
	"# It is the built-in default with routine security-posture writes by CI turned on (aws.events.posture_writes):\n" +
	"# captured successful writes that make the account stricter or only label it, for a noise run against posture\n" +
	"# detections. It loads only with --config. A day of AWS traffic:\n" +
	"#   simple-events generate --config docs/examples/posture-noise.yaml --sources aws=1 -n 200000 --days 1\n" +
	"#\n" +
	"# Rules:\n" +
	"#   - Exactly one configuration is in effect. This file, passed with --config, replaces the built-in default\n" +
	"#     entirely: nothing from the default is merged in, and no other file is ever read implicitly.\n"

// PostureNoiseYAML is docs/examples/posture-noise.yaml: the built-in default with the blocks of posture_noise.yaml
// (routine posture writes) put into its aws section.
func PostureNoiseYAML() ([]byte, error) {
	return presetYAML("posture-noise", postureNoiseHeader, postureNoiseBlocks)
}

// presetYAML is the default with header in place of its own and each block of blocks put before or in place of
// the line its marker names, which must be in the default once.
func presetYAML(name, header, blocks string) ([]byte, error) {
	d := string(DefaultYAML())
	i := strings.Index(d, "\n"+largeCompanyKeepFrom)
	if i < 0 {
		return nil, fmt.Errorf("%s preset: the default has no %q line", name, strings.TrimSpace(largeCompanyKeepFrom))
	}
	out := header + d[i+1:]
	for _, b := range strings.Split(blocks, "#@ ")[1:] {
		marker, text, _ := strings.Cut(b, "\n")
		how, line, _ := strings.Cut(marker, ": ")
		if n := strings.Count(out, "\n"+line+"\n"); n != 1 {
			return nil, fmt.Errorf("%s preset: the default has the line %q %d times, want once", name, line, n)
		}
		if how == "before" {
			text += line + "\n"
		}
		out = strings.Replace(out, "\n"+line+"\n", "\n"+text, 1)
	}
	return []byte(out), nil
}
