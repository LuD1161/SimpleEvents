package sdk

import (
	"fmt"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/scenario"
	"github.com/LuD1161/SimpleEvents/internal/scenario/schemas"
)

// A scenario file, checked and compiled, in the form a source renders (docs/scenario-language.md). The source
// resolves it once per incident (Resolve, with the incident's own stream) and renders the events that occur.
type (
	ScenarioFile = scenario.Compiled
	FileEntity   = scenario.CEntity
	FileEvent    = scenario.CEvent
	FileField    = scenario.CField
	FileTime     = scenario.CTime
)

// CompileScenarioFile checks the scenario file at path against the built-in provider schemas and compiles it.
// A file that fails the checker is an error that lists the checker's errors.
func CompileScenarioFile(path string) (*ScenarioFile, error) {
	reg, err := schemas.Registry()
	if err != nil {
		return nil, err
	}
	res, err := scenario.CheckFile(reg, path, scenario.Options{})
	if err != nil {
		return nil, err
	}
	if !res.OK() {
		var msgs []string
		for _, d := range res.Diagnostics {
			if d.Severity == scenario.Error {
				msgs = append(msgs, d.String())
			}
		}
		return nil, fmt.Errorf("%s does not pass the checker:\n%s", path, strings.Join(msgs, "\n"))
	}
	return res.Compile(), nil
}
