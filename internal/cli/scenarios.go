package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/scenario"
	"github.com/LuD1161/SimpleEvents/internal/scenario/schemas"
)

// scenarioOpts are the flags of `scenarios check`, `plan` and `schema`.
type scenarioOpts struct {
	list       bool
	telemetry  string
	unverified bool
	config     string
	allowReal  bool
	out        string
}

var scenarioSpecs = []Spec{
	{"list", "", "", "", "with check: print what a scenario file may name, per provider schema: entity types and bind keys, actions and their fields, and every named value (templates, settings, networks)"},
	{"telemetry", "", "FILE", "", "with check: write the checker's telemetry (counts, time per phase, diagnostics by id, derived MaxSpan and MinScale, SHA-256 of every file read) as JSON to FILE, once, at the end"},
	{"allow-unverified-outcomes", "", "", "", "with check: let events rely on Assumed outcome rows, whatever the configuration says. Without it, the configuration's identities.lifecycle.allow_unverified_outcomes decides (--config, else the built-in default, which is false), and a file that relies on such a row fails the plan-time evidence check"},
	configSpec, allowRealSpec,
	{"out", "o", "FILE", "", "with schema: write the JSON Schema to FILE instead of standard output"},
}

func (so *scenarioOpts) bind(fs *pflag.FlagSet) {
	fs.BoolVar(&so.list, "list", false, "")
	fs.StringVar(&so.telemetry, "telemetry", "", "")
	fs.BoolVar(&so.unverified, "allow-unverified-outcomes", false, "")
	fs.StringVar(&so.config, "config", "", "")
	fs.BoolVar(&so.allowReal, "allow-real-values", false, "")
	fs.StringVar(&so.out, "out", "", "")
}

func runScenarioCommand(env *Env, pos []string, so scenarioOpts) error {
	usage := &ExitError{Code: 2, Msg: "simple-events scenarios: use `scenarios`, `scenarios check FILE...`, `scenarios check --list`, `scenarios plan FILE` or `scenarios schema`"}
	reg, err := schemas.Registry()
	if err != nil {
		return fail("scenario schemas: %v", err)
	}
	switch pos[0] {
	case "check":
		if so.list {
			if len(pos) > 1 {
				return &ExitError{Code: 2, Msg: "simple-events scenarios: check --list takes no FILE"}
			}
			reg.WriteList(env.Stdout)
			return nil
		}
		if len(pos) < 2 {
			return &ExitError{Code: 2, Msg: "simple-events scenarios: check needs a FILE (or --list)"}
		}
		return scenarioCheck(env, reg, pos[1:], so)
	case "plan":
		if len(pos) != 2 {
			return usage
		}
		return &ExitError{Code: 2, Msg: "simple-events scenarios: plan needs the binder and frozen plan of lifecycle M2, which this build does not have yet; " +
			"`scenarios check " + pos[1] + "` runs the static checker and the plan-time checks that need no binder"}
	case "schema":
		if len(pos) != 1 {
			return usage
		}
		b, err := reg.JSONSchema()
		if err != nil {
			return fail("%v", err)
		}
		b = append(b, '\n')
		if so.out != "" {
			if err := os.WriteFile(so.out, b, 0o644); err != nil {
				return fail("%v", err)
			}
			env.log().Info("wrote " + so.out)
			return nil
		}
		_, err = env.Stdout.Write(b)
		return err
	}
	return usage
}

// scenarioCheck checks each file: static phases, then the plan-time checks that need no binder. Every diagnostic is
// printed with file:line and its id; the exit code is 1 if any file has an error.
func scenarioCheck(env *Env, reg *scenario.Registry, files []string, so scenarioOpts) error {
	bad := 0
	var tele []scenario.Telemetry
	// The configuration governs unverified outcomes; the flag overrides it for this check.
	unverified := so.unverified
	if !unverified {
		w, _, err := loadWorld(so.config, so.allowReal)
		if err != nil {
			return err
		}
		unverified = w.Identities.LifecycleSettings().AllowUnverifiedOutcomes
	}
	for _, f := range files {
		r, err := scenario.CheckFile(reg, f, scenario.Options{})
		if err != nil {
			return fail("%v", err)
		}
		for _, d := range r.Diagnostics {
			say(env.Stdout, d.String())
		}
		ok := r.OK()
		if ok && !r.Fragment {
			pr := r.Plan(nil, scenario.PlanOptions{AllowUnverifiedOutcomes: unverified})
			for _, d := range pr.Diagnostics {
				say(env.Stdout, "plan: "+d.String())
			}
			ok = pr.OK()
		}
		tele = append(tele, r.Telemetry)
		if !ok {
			bad++
			say(env.Stdout, fmt.Sprintf("%s: %d error(s)", f, max(r.Errors(), 1)))
			continue
		}
		if r.Fragment {
			say(env.Stdout, f+": fragment parsed")
			continue
		}
		say(env.Stdout, fmt.Sprintf("%s: ok (%s): MaxSpan %s, MinScale %.3g, shortest window %s, %d variant(s), %d expansion(s), %s",
			f, r.Name, r.MaxSpan, r.MinScale, r.MinWindow, r.Telemetry.Variants, r.Telemetry.Expansions, r.Telemetry.Phases.Total))
		for _, p := range r.Preconditions {
			say(env.Stdout, "  precondition: "+p)
		}
	}
	if so.telemetry != "" {
		b, err := json.MarshalIndent(map[string]any{"scenario_check": tele}, "", "  ")
		if err != nil {
			return fail("%v", err)
		}
		if err := os.WriteFile(so.telemetry, append(b, '\n'), 0o644); err != nil {
			return fail("%v", err)
		}
	}
	if bad > 0 {
		return &ExitError{Code: 1, Msg: fmt.Sprintf("simple-events scenarios: %d of %d file(s) failed the checker", bad, len(files))}
	}
	_ = strings.TrimSpace
	return nil
}
