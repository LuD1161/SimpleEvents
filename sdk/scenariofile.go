package sdk

import (
	"fmt"
	"io/fs"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/scenario"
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

// CompileScenarioFile checks the scenario file at path against the given provider schemas (provider id to its
// schema folder, such as a source's embedded schema.FS) and compiles it. A file that fails the checker is an
// error that lists the checker's errors.
func CompileScenarioFile(path string, schemas map[string]fs.FS) (*ScenarioFile, error) {
	reg, err := scenario.NewRegistry(schemas)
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
