package accuracy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/all"
)

// TestAccuracy is the whole accuracy evaluation. It is off unless SIMPLE_EVENTS_EVAL=1 (run eval/accuracy/run.sh).
// It writes eval/results/accuracy.json and accuracy.md, then fails if any check failed.
func TestAccuracy(t *testing.T) {
	if os.Getenv("SIMPLE_EVENTS_EVAL") != "1" {
		t.Skip("set SIMPLE_EVENTS_EVAL=1 (or run eval/accuracy/run.sh) to run the accuracy evaluation")
	}
	h := newHarness(t)
	var failures []string
	fail := func(f string, a ...any) { failures = append(failures, fmt.Sprintf(f, a...)) }

	h.results["references"] = h.checkReferences(fail)
	h.results["labels"] = h.checkLabels(fail)
	h.results["score_sanity"] = h.checkScoreSanity(fail)
	h.results["machine"] = h.machine()
	h.results["commands"] = h.cmds
	h.results["failures"] = failures
	h.results["pass"] = len(failures) == 0

	out := os.Getenv("SIMPLE_EVENTS_EVAL_OUT")
	if out == "" {
		out = filepath.Join(h.root, "eval", "results")
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(h.results, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "accuracy.json"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "accuracy.md"), []byte(markdown(h.results)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range failures {
		t.Error(f)
	}
}

// ---- 1. real-world references ----

type unit struct {
	Source, Scenario string
	Events           int
	Violations       map[string]int
	Samples          []string
}

// checkReferences generates, per source, the baseline and every scenario (cross-source stories with the
// sources they span) and validates every scenario event against the source's real-world reference.
func (h *harness) checkReferences(fail func(string, ...any)) map[string]any {
	type run struct {
		scenario string // "baseline" or a scenario name
		sources  []core.Source
		flags    []string
	}
	var runs []run
	for _, s := range core.Default.Sources() {
		runs = append(runs, run{"baseline", []core.Source{s}, []string{"--sources", s.Name() + "=1", "--scenarios", "none", "-n", "3000"}})
	}
	for _, sc := range core.Default.Scenarios() {
		var srcs []core.Source
		var mix []string
		for _, k := range strings.Split(sc.Source, "+") {
			s, _ := core.Default.ByKind(k)
			srcs = append(srcs, s)
			mix = append(mix, s.Name()+"=1")
		}
		runs = append(runs, run{sc.Name, srcs, []string{"--sources", strings.Join(mix, ","), "--scenarios", sc.Name, "--per-scenario", "20", "-n", "4000"}})
	}

	checkers := map[string]Checker{}
	refs := map[string]string{}
	var units []unit
	totals := map[string]*unit{}
	for _, r := range runs {
		g, err := h.generate("ref-"+r.scenario+"-"+r.sources[0].Name(), r.flags...)
		if err != nil {
			fail("references: %v", err)
			continue
		}
		if len(g.Events) != len(g.Labels) {
			fail("references %s: %d events but %d labels", r.scenario, len(g.Events), len(g.Labels))
			continue
		}
		per := map[string]*unit{}
		for i, line := range g.Events {
			kind, _ := g.Labels[i]["source"].(string)
			if g.Labels[i]["scenario"] != r.scenario {
				continue // baseline traffic mixed into a scenario run is checked in the baseline run
			}
			chk, seen := checkers[kind]
			if !seen {
				var err error
				if chk, err = checkerFor(h.root, kind); err != nil {
					fail("references: %v", err)
				}
				checkers[kind] = chk
				if chk != nil {
					refs[kind] = chk.Reference()
				}
			}
			u := per[kind]
			if u == nil {
				u = &unit{Source: kind, Scenario: r.scenario, Violations: map[string]int{}}
				per[kind] = u
			}
			u.Events++
			if chk == nil {
				continue
			}
			for _, v := range chk.Check(line) {
				u.Violations[v.Check]++
				if len(u.Samples) < 3 {
					u.Samples = append(u.Samples, v.Check+": "+v.Detail)
				}
			}
		}
		for _, kind := range sortedKeys(per) {
			u := per[kind]
			units = append(units, *u)
			tot := totals[kind]
			if tot == nil {
				tot = &unit{Source: kind, Scenario: "(all)", Violations: map[string]int{}}
				totals[kind] = tot
			}
			tot.Events += u.Events
			for k, n := range u.Violations {
				tot.Violations[k] += n
			}
			if len(u.Violations) > 0 {
				fail("references: %s/%s: %v, e.g. %v", u.Source, u.Scenario, u.Violations, u.Samples)
			}
		}
		if r.scenario != "baseline" && len(per) == 0 {
			fail("references: scenario %s produced no events", r.scenario)
		}
	}
	srcSummary := map[string]any{}
	for _, kind := range sortedKeys(totals) {
		t := totals[kind]
		ref := refs[kind]
		if ref == "" {
			ref = "none: no public reference exists for this source; label integrity only"
		}
		m := map[string]any{"reference": ref, "events_checked": t.Events, "violations": t.Violations}
		if a, ok := checkers[kind].(*awsChecker); ok {
			m["aws_checks_run"] = a.Stats
		}
		srcSummary[kind] = m
	}
	return map[string]any{"per_source": srcSummary, "per_scenario": units}
}

// ---- 2. label integrity ----

func (h *harness) checkLabels(fail func(string, ...any)) map[string]any {
	var mix []string
	for _, s := range core.Default.Sources() {
		mix = append(mix, s.Name()+"=1")
	}
	schemaBytes, err := os.ReadFile(filepath.Join(h.root, "docs", "label.schema.json"))
	if err != nil {
		fail("labels: %v", err)
		return nil
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		fail("labels: schema: %v", err)
		return nil
	}
	const perScenario = 3
	res := map[string]any{}
	type labelRun struct {
		name  string
		flags []string
	}
	runs := []labelRun{{"all_sources_all_scenarios", nil}}
	// Poison support is detected by running it (the binary is built from the checked-out tree), not from help text.
	probe, perr := h.goCLI("generate", "-q", "-n", "200", "--scenarios", "none", "--poison", "0.05", "--end", evalEnd, "-o", "-")
	switch {
	case perr == nil:
		runs = append(runs, labelRun{"with_poison", []string{"--poison", "0.01"}})
	case bytes.Contains(probe, []byte("not available")):
		res["with_poison"] = "skipped: --poison is not available in this build"
	default:
		fail("labels: --poison probe failed: %v\n%s", perr, probe)
	}
	for _, tc := range runs {
		flags := append([]string{"--sources", strings.Join(mix, ","), "--scenarios", "all", "--per-scenario", fmt.Sprint(perScenario), "-n", "30000"}, tc.flags...)
		g, err := h.generate("labels-"+tc.name, flags...)
		if err != nil {
			fail("labels %s: %v", tc.name, err)
			continue
		}
		bad := map[string]int{}
		samples := []string{}
		perCheck := map[string]int{}
		note := func(check, f string, a ...any) {
			bad[check]++
			if perCheck[check]++; perCheck[check] <= 2 {
				samples = append(samples, check+": "+fmt.Sprintf(f, a...))
			}
		}
		if len(g.Events) != len(g.Labels) {
			note("count", "%d events vs %d labels", len(g.Events), len(g.Labels))
		}
		incidents := map[string]map[string]bool{}
		baseline, scenarioEv, poison, noTechnique := 0, 0, 0, map[string]bool{}
		for i, l := range g.Labels {
			for _, e := range validate(schema, l, "label") {
				note("schema", "line %d: %s", i+1, e)
			}
			sc, _ := l["scenario"].(string)
			id, _ := l["event_id"].(string)
			switch sc {
			case "baseline":
				baseline++
				if l["incident"] != nil || l["technique"] != nil || l["story"] != nil {
					note("baseline_labelled", "line %d: baseline label has incident/technique/story", i+1)
				}
			case "poison":
				poison++
				if l["poison"] == "" || l["poison"] == nil {
					note("poison_class", "line %d: poison label without class", i+1)
				}
			default:
				scenarioEv++
				def, ok := core.Default.Scenario(sc)
				inc, _ := l["incident"].(string)
				switch {
				case !ok:
					note("scenario_unknown", "line %d: scenario %q is not registered", i+1, sc)
					continue
				case inc == "" || !strings.HasPrefix(inc, sc+"-"):
					note("incident", "line %d: incident %v for scenario %s", i+1, l["incident"], sc)
				default:
					if incidents[sc] == nil {
						incidents[sc] = map[string]bool{}
					}
					incidents[sc][inc] = true
				}
				tech, _ := l["technique"].(map[string]any)
				declared := def.Stratus != "" || def.Attack != ""
				if declared && tech == nil {
					note("technique", "line %d: scenario %s declares a technique but the label has none", i+1, sc)
				}
				if !declared {
					noTechnique[sc] = true
				}
				// A scenario with variants (StopLogging or DeleteTrail) may label the variant's own Stratus id, so the
				// ATT&CK id is the one that must match the scenario's.
				if tech != nil && tech["attack"] != nilIfEmpty(def.Attack) {
					note("technique", "line %d: technique %v differs from the scenario's ATT&CK id %q", i+1, tech, def.Attack)
				}
				if def.Story() != (l["story"] != nil) {
					note("story", "line %d: scenario %s story flag %v vs story label %v", i+1, sc, def.Story(), l["story"])
				}
			}
			if sc != "poison" {
				// The label's event_id must be the id the consumer sees: it has to appear in the event itself.
				// Sources that scope ids (GCP project/insertId, Workspace customer/uniqueQualifier) are matched on the
				// part after the last slash.
				short := id[strings.LastIndex(id, "/")+1:]
				if id == "" || i >= len(g.Events) || !bytes.Contains(g.Events[i], []byte(`"`+short+`"`)) {
					note("event_id_in_record", "line %d: label event_id %q not found in the event on the same line", i+1, id)
				}
			}
		}
		for _, sc := range core.Default.Selectable(sourceNames()) {
			if n := len(incidents[sc]); n != perScenario {
				note("incident_count", "scenario %s has %d incidents, want %d", sc, n, perScenario)
			}
		}
		var missing []string
		for sc := range noTechnique {
			missing = append(missing, sc)
		}
		res[tc.name] = map[string]any{
			"events": len(g.Events), "labels": len(g.Labels), "baseline_events": baseline,
			"scenario_events": scenarioEv, "poison_events": poison,
			"scenarios_covered": len(incidents), "incidents_per_scenario": perScenario,
			"schema": "docs/label.schema.json", "violations": bad, "samples": samples,
			// Informational: scenarios that declare neither a Stratus nor an ATT&CK id have technique=null.
			"scenarios_without_technique_id": sortedStrings(missing),
		}
		if tc.name == "with_poison" && poison == 0 {
			fail("labels with_poison: the run injected no poison records")
		}
		for k, n := range bad {
			fail("labels %s: %s x%d (samples: %v)", tc.name, k, n, samples)
		}
	}
	return res
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func sourceNames() map[string]bool {
	m := map[string]bool{}
	for _, n := range core.Default.Names() {
		m[n] = true
	}
	return m
}

func sortedStrings(s []string) []string {
	m := map[string]bool{}
	for _, v := range s {
		m[v] = true
	}
	return sortedKeys(m)
}

// validate checks v against the subset of JSON Schema the generated label schema uses: type (single or list),
// properties, required, additionalProperties:false and items.
func validate(schema map[string]any, v any, path string) []string {
	var out []string
	if t, ok := schema["type"]; ok {
		var want []any
		switch x := t.(type) {
		case string:
			want = []any{x}
		case []any:
			want = x
		}
		match := false
		for _, w := range want {
			switch w {
			case "null":
				match = match || v == nil
			case "string":
				_, ok := v.(string)
				match = match || ok
			case "boolean":
				_, ok := v.(bool)
				match = match || ok
			case "object":
				_, ok := v.(map[string]any)
				match = match || ok
			case "array":
				_, ok := v.([]any)
				match = match || ok
			case "number":
				_, ok := v.(float64)
				match = match || ok
			case "integer":
				f, ok := v.(float64)
				match = match || ok && f == math.Trunc(f)
			}
		}
		if !match {
			return []string{fmt.Sprintf("%s: %T does not match type %v", path, v, t)}
		}
	}
	if m, ok := v.(map[string]any); ok {
		props, _ := schema["properties"].(map[string]any)
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if _, has := m[r.(string)]; !has {
					out = append(out, fmt.Sprintf("%s: missing required %s", path, r))
				}
			}
		}
		for _, k := range sortedKeys(m) {
			if ps, ok := props[k].(map[string]any); ok {
				out = append(out, validate(ps, m[k], path+"."+k)...)
			} else if schema["additionalProperties"] == false {
				out = append(out, fmt.Sprintf("%s: unexpected property %s", path, k))
			}
		}
	}
	if a, ok := v.([]any); ok {
		if is, ok := schema["items"].(map[string]any); ok {
			for i, e := range a {
				out = append(out, validate(is, e, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	return out
}

func markdown(r map[string]any) string {
	var b strings.Builder
	m := r["machine"].(map[string]any)
	fmt.Fprintf(&b, "# SimpleEvents accuracy evaluation\n\nResult: **%s**. Raw numbers: `eval/results/accuracy.json`.\n\n", map[bool]string{true: "PASS", false: "FAIL"}[r["pass"].(bool)])
	fmt.Fprintf(&b, "Commit `%v` (tree dirty: %v), %v, seed %v, window end %v.\n\nMachine: %v; CPU: %v (%v threads).\n\n", m["commit"], m["tree_dirty"], m["go_version"], m["seed"], m["window_end"], m["uname"], m["cpu_model"], m["cpus"])
	refs := r["references"].(map[string]any)["per_source"].(map[string]any)
	b.WriteString("## Records against real-world references\n\n| Source | Events checked | Violations | Reference |\n|---|---:|---:|---|\n")
	for _, k := range sortedKeys(refs) {
		s := refs[k].(map[string]any)
		n := 0
		for _, c := range s["violations"].(map[string]int) {
			n += c
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", k, s["events_checked"], n, s["reference"])
	}
	if lb, ok := r["labels"].(map[string]any); ok {
		b.WriteString("\n## Label integrity\n\n| Run | Events | Labels | Baseline | Scenario events | Poison | Violations |\n|---|---:|---:|---:|---:|---:|---:|\n")
		for _, k := range sortedKeys(lb) {
			s, ok := lb[k].(map[string]any)
			if !ok {
				fmt.Fprintf(&b, "| %s | %v |\n", k, lb[k])
				continue
			}
			n := 0
			for _, c := range s["violations"].(map[string]int) {
				n += c
			}
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d |\n", k, s["events"], s["labels"], s["baseline_events"], s["scenario_events"], s["poison_events"], n)
		}
	}
	if sc, ok := r["score_sanity"].(map[string]any); ok {
		b.WriteString("\n## Score sanity\n\n| Case | Checks | Mismatches |\n|---|---:|---:|\n")
		for _, k := range sortedKeys(sc) {
			s := sc[k].(map[string]any)
			fmt.Fprintf(&b, "| %s | %d | %d |\n", k, s["checks"], len(s["mismatches"].([]string)))
		}
	}
	if f := r["failures"].([]string); len(f) > 0 {
		b.WriteString("\n## Failures\n\n")
		for _, x := range f {
			fmt.Fprintf(&b, "- %s\n", x)
		}
	}
	b.WriteString("\n## Commands\n\n```\n" + strings.Join(r["commands"].([]string), "\n") + "\n```\n")
	return b.String()
}
