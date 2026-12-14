package cli

import (
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/scenario"
	"github.com/LuD1161/SimpleEvents/internal/scenario/schemas"
	"github.com/LuD1161/SimpleEvents/sources/aws"
)

// loadScenarioFiles checks and compiles each scenario file given with --scenario-file and returns a registry that
// also holds them, with their names in the order given. A file that fails the checker stops the run with the
// checker's own diagnostics.
func loadScenarioFiles(env *Env, paths []string) (*core.Registry, []string, error) {
	sreg, err := schemas.Registry()
	if err != nil {
		return nil, nil, fail("scenario schemas: %v", err)
	}
	var scs []core.Scenario
	var names []string
	for _, path := range paths {
		res, err := scenario.CheckFile(sreg, path, scenario.Options{})
		if err != nil {
			return nil, nil, fail("--scenario-file: %v", err)
		}
		if !res.OK() {
			var msgs []string
			for _, d := range res.Diagnostics {
				if d.Severity == scenario.Error {
					msgs = append(msgs, d.String())
				}
			}
			return nil, nil, fail("--scenario-file %s does not pass the checker:\n%s", path, strings.Join(msgs, "\n"))
		}
		if res.Fragment {
			return nil, nil, fail("--scenario-file %s is a fragment; name the scenario file that uses it", path)
		}
		sc, err := aws.FileScenario(res.Compile())
		if err != nil {
			return nil, nil, fail("--scenario-file %s: %v", path, err)
		}
		scs = append(scs, sc)
		names = append(names, sc.Name)
	}
	reg, err := env.Registry.With(scs...)
	if err != nil {
		return nil, nil, fail("--scenario-file: %v", err)
	}
	return reg, names, nil
}
