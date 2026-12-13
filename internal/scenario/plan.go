package scenario

import (
	"fmt"

	yaml "go.yaml.in/yaml/v3"
	"slices"
	"sort"
	"strings"
	"time"
)

// Frozen is what plan time knows beyond the file (design 5.4): the window, the names the configuration defines,
// and the world subjects a bind can claim. The engine's frozen plan implements it; S0 ships a configuration-backed
// one in the CLI.
type Frozen interface {
	// Window is the length of the run's window.
	Window() time.Duration
	// Names lists the values the configuration defines for a named list (network, permission_set), or nil when
	// the configuration says nothing about it.
	Names(list string) []string
	// Candidates counts the world subjects of a type that fit a bind, or returns -1 when it cannot tell.
	Candidates(typ string, bind map[string]string) int
}

// PlanOptions tunes the plan-time checks.
type PlanOptions struct {
	// AllowUnverifiedOutcomes lets an event rely on an Assumed outcome row. The configuration governs it
	// (identities.lifecycle.allow_unverified_outcomes); a file cannot opt in.
	AllowUnverifiedOutcomes bool
	// PerScenario is how many incidents of the scenario a run plants (world fit multiplies by it).
	PerScenario int
}

// PlanResult is the outcome of the plan-time checks S0 can run without a binder.
type PlanResult struct {
	Diagnostics []Diagnostic
	// Stubbed lists the plan-time checks that need lifecycle M2's binder and frozen plan, and so did not run.
	Stubbed []string
}

// OK reports whether no plan-time check refused the file.
func (p *PlanResult) OK() bool {
	for _, d := range p.Diagnostics {
		if d.Severity == Error {
			return false
		}
	}
	return true
}

// StubbedPlanChecks are the plan-time checks of design 5.4 that wait for lifecycle M2: they need the binder, the
// frozen baseline plan and the seed.
var StubbedPlanChecks = []string{
	"binding each entity to a free subject of the frozen plan that meets its derived preconditions (5.4 step 1)",
	"forcing a missing fact earlier, such as a planned CreateAccessKey (5.4 step 2)",
	"holding every bound entity from the incident's start to its last touch, against background traffic and other incidents",
	"variant choice: reading each open attribute a when names on the bound subject (Attr) and walking the events",
	"uniqueness of drawn names ({hex:N}) in the run, and of bound subjects across names unless shared",
	"no other trail covering an account where the file expects a delivery gap",
}

// Plan runs the plan-time checks that need no binder: evidence (an Assumed outcome row is an error unless the
// configuration allows it), names the configuration must define, the window against MinScale, and world fit.
func (r *Result) Plan(f Frozen, o PlanOptions) *PlanResult {
	out := &PlanResult{Stubbed: StubbedPlanChecks}
	p := r.prog
	if p == nil {
		return out
	}
	add := func(id string, file string, ps pos, format string, a ...any) {
		out.Diagnostics = append(out.Diagnostics, Diagnostic{ID: id, File: file, Line: ps.line, Col: ps.col, Msg: fmt.Sprintf(format, a...)})
	}
	if !o.AllowUnverifiedOutcomes {
		seen := map[string]bool{}
		for _, u := range p.assumed {
			k := fmt.Sprintf("%s:%d", u.ev.file, u.ev.it.pos.line)
			if seen[k] {
				continue
			}
			seen[k] = true
			add(StateEvidence, u.ev.file, u.ev.it.pos, "%s relies on an Assumed outcome (%s), and the configuration does not set identities.lifecycle.allow_unverified_outcomes", u.ev.desc, u.what)
		}
	}
	if f == nil {
		return out
	}
	if w := f.Window(); w > 0 && r.MinWindow > w {
		add(TimeImpossible, p.c.main.Path, p.c.main.top, "the scenario needs a window of at least %s (MaxSpan %s squeezed to %.2f); the run's window is %s, so it is left out",
			r.MinWindow, r.MaxSpan, r.MinScale, w)
	}
	// names the configuration defines
	for _, ev := range p.evs {
		for _, k := range []string{"network"} {
			if n := ev.it.Common[k]; n != nil {
				checkConfigName(f, "network", n.Value, func(msg string) { add(TypeValue, ev.file, at(n), "%s", msg) })
			}
		}
		for _, xf := range ev.fields {
			if xf.key == "permission_set" {
				checkConfigName(f, "permission_set", xf.val, func(msg string) { add(TypeValue, ev.file, at(xf.n), "%s", msg) })
			}
		}
	}
	for _, x := range p.ents {
		if n := x.sym.ent.Keys["network"]; n != nil {
			checkConfigName(f, "network", n.Value, func(msg string) { add(TypeValue, x.sym.file, at(n), "%s", msg) })
		}
	}
	// world fit: enough subjects for every bound name, times the incidents a run plants
	need := map[string]int{}
	binds := map[string]map[string]string{}
	where := map[string]*symbol{}
	for _, x := range p.ents {
		if !x.bound {
			continue
		}
		k := x.sym.full()
		need[k]++
		where[k] = x.sym
		if binds[k] == nil {
			binds[k] = map[string]string{}
			for _, b := range x.sym.ent.Bind {
				if b.Val.Kind == yaml.ScalarNode {
					binds[k][b.Key] = b.Val.Value
				}
			}
		}
	}
	keys := make([]string, 0, len(need))
	for k := range need {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	per := max(o.PerScenario, 1)
	for _, k := range keys {
		s := where[k]
		have := f.Candidates(s.ent.Type, binds[k])
		if have >= 0 && have < need[k]*per {
			add(TypeValue, s.file, s.pos, "world fit: %s needs %d subject(s) of type %s that fit its bind %v, times %d incident(s); the configuration has %d",
				k, need[k], s.ent.Type, binds[k], per, have)
		}
	}
	sortDiags(out.Diagnostics)
	return out
}

func checkConfigName(f Frozen, list, v string, bad func(string)) {
	names := f.Names(list)
	if names == nil || v == "" || slices.Contains(names, v) {
		return
	}
	bad(fmt.Sprintf("%s %q is not defined in the configuration; it defines %s", list, v, strings.Join(names, ", ")))
}
