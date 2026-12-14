package cli

import (
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/scenario"
	"github.com/LuD1161/SimpleEvents/internal/scenario/schemas"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
	"github.com/LuD1161/SimpleEvents/sources/aws"
)

// loadedFile is one scenario file given with --scenario-file: what the run report says about it.
type loadedFile struct {
	path, sha, name string
	events          int
	check           time.Duration
	stats           *aws.FileStats
}

// doc is the file's entry in the run report, read once at the end of the run.
func (f loadedFile) doc() telemetry.ScenarioFileDoc {
	return telemetry.ScenarioFileDoc{Path: f.path, SHA256: f.sha, Scenario: f.name, EventsCompiled: f.events, CheckSeconds: f.check.Seconds(),
		Incidents: f.stats.Incidents.Load(), Records: f.stats.Records.Load(), NoEvents: f.stats.NoEvents.Load(),
		RenderSeconds: time.Duration(f.stats.GenNanos.Load()).Seconds()}
}

// loadScenarioFiles checks and compiles each scenario file given with --scenario-file and returns a registry that
// also holds them, with their names in the order given. A file that fails the checker stops the run with the
// checker's own diagnostics. A file named like a built-in scenario replaces it for the run (an info line says so).
//
// The configuration governs evidence, as in `scenarios check`: an event that relies on an Assumed outcome row
// stops the run unless allowUnverified (identities.lifecycle.allow_unverified_outcomes) is set.
func loadScenarioFiles(env *Env, paths []string, allowUnverified bool) (*core.Registry, []string, []loadedFile, error) {
	sreg, err := schemas.Registry()
	if err != nil {
		return nil, nil, nil, fail("scenario schemas: %v", err)
	}
	var scs []core.Scenario
	var names []string
	var files []loadedFile
	for _, path := range paths {
		t := time.Now()
		res, err := scenario.CheckFile(sreg, path, scenario.Options{})
		if err != nil {
			return nil, nil, nil, fail("--scenario-file: %v", err)
		}
		if !res.OK() {
			var msgs []string
			for _, d := range res.Diagnostics {
				if d.Severity == scenario.Error {
					msgs = append(msgs, d.String())
				}
			}
			return nil, nil, nil, fail("--scenario-file %s does not pass the checker:\n%s", path, strings.Join(msgs, "\n"))
		}
		if !res.Fragment {
			pr := res.Plan(nil, scenario.PlanOptions{AllowUnverifiedOutcomes: allowUnverified})
			if !pr.OK() {
				var msgs []string
				for _, d := range pr.Diagnostics {
					if d.Severity == scenario.Error {
						msgs = append(msgs, d.String())
					}
				}
				return nil, nil, nil, fail("--scenario-file %s relies on an unverified outcome; set identities.lifecycle.allow_unverified_outcomes in the configuration to render it:\n%s",
					path, strings.Join(msgs, "\n"))
			}
		}
		if res.Fragment {
			return nil, nil, nil, fail("--scenario-file %s is a fragment; name the scenario file that uses it", path)
		}
		cp := res.Compile()
		sc, st, err := aws.FileScenario(cp)
		if err != nil {
			return nil, nil, nil, fail("--scenario-file %s: %v", path, err)
		}
		lf := loadedFile{path: path, name: sc.Name, events: len(cp.Events), check: time.Since(t), stats: st}
		if len(res.Telemetry.Files) > 0 {
			lf.sha = res.Telemetry.Files[0].SHA256
		}
		files = append(files, lf)
		scs = append(scs, sc)
		names = append(names, sc.Name)
	}
	reg, replaced, err := env.Registry.With(scs...)
	if err != nil {
		return nil, nil, nil, fail("--scenario-file: %v", err)
	}
	for _, n := range replaced {
		env.log().Info("--scenario-file: the file's " + n + " replaces the built-in scenario of that name for this run")
	}
	return reg, names, files, nil
}
