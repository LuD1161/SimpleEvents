package accuracy

// Score sanity. The scorer is checked against numbers computed by hand from a small fixture, plus the two limits
// on a large generated label set: a perfect prediction file scores 1.0, an empty one scores nothing.
//
// Fixture (event: truth attribution/confidence, clickops, detections, platform):
//
//	e1 person a high   clickops  [d1]       e5 platform role high  platform  []
//	e2 person b high             []         e6 person c low        clickops  [d2]
//	e3 repo r high               [d1,d2]    e7 service s low                 []
//	e4 none none                 []         e8 person d high                 [d1]
//
// "half" predicts e1..e4 exactly, nothing for e5..e8, plus one repeated row for e1 and one row for an id that
// does not exist. By hand:
//
//	events 8, missing 4, unknown 1, repeated rows 1 (merged into e1, which it repeats exactly)
//	attribution correct: e1 e2 e3 and e4 (truth none, said none) = 4/8 = 0.5; unexplained = e4,e5..e8 = 5/8 = 62.5%
//	by confidence: high 3/5 = 0.6, low 0/2 = 0, none 1/1 = 1
//	clickops truth e1,e6; predicted e1: tp 1 fp 0 fn 1 -> precision 1, recall 0.5, f1 2/3
//	d1 truth e1,e3,e8, predicted e1,e3: tp 2 fn 1 -> recall 2/3, f1 0.8
//	d2 truth e3,e6, predicted e3: tp 1 fn 1 -> recall 0.5, f1 2/3
//	micro: tp 3 fp 0 fn 2 -> precision 1, recall 0.6, f1 0.75
//	platform alerts 0
//
// "empty" (no rows): missing 8; only e4 (truth none) counts as correct = 1/8 = 0.125; unexplained 100%;
// clickops precision n/a (nothing claimed, so null), recall 0, f1 0; detections precision n/a, recall 0, f1 0 (tp 0 fn 5).

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

type fx struct {
	id, kind, value, conf string
	clickops, platform    bool
	det                   []string
}

var fixture = []fx{
	{"e1", "person", "a@example.com", "high", true, false, []string{"d1"}},
	{"e2", "person", "b@example.com", "high", false, false, []string{}},
	{"e3", "repo", "r@main", "high", false, false, []string{"d1", "d2"}},
	{"e4", "none", "", "none", false, false, []string{}},
	{"e5", "platform", "remediation-role", "high", false, true, []string{}},
	{"e6", "person", "c@example.com", "low", true, false, []string{"d2"}},
	{"e7", "service", "s", "low", false, false, []string{}},
	{"e8", "person", "d@example.com", "high", false, false, []string{"d1"}},
}

func (f fx) label() map[string]any {
	a := map[string]any{"kind": f.kind, "confidence": f.conf}
	if f.value != "" {
		a["value"] = f.value
	}
	return map[string]any{"event_id": f.id, "source": "example.log", "scenario": "baseline", "incident": nil, "story": nil,
		"write": true, "attribution": a, "technique": nil, "planned_in_code": nil, "clickops": f.clickops,
		"actor_is_platform": f.platform, "detections": f.det}
}

func (f fx) pred() map[string]any {
	p := map[string]any{"event_id": f.id, "clickops": f.clickops, "detections": f.det, "actor_is_platform": f.platform}
	if f.kind != "none" {
		a := map[string]any{"kind": f.kind}
		if f.value != "" {
			a["value"] = f.value
		}
		p["attribution"] = a
	}
	return p
}

// path walks a decoded JSON document ("attribution.accuracy").
func path(doc map[string]any, p string) float64 {
	var v any = doc
	for _, k := range strings.Split(p, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return math.NaN()
		}
		v = m[k]
	}
	f, ok := v.(float64)
	if !ok {
		return math.NaN()
	}
	return f
}

// expect is one checked value of a score document. A NaN want expects null: a ratio over an empty denominator,
// which score reports as n/a.
type expect struct {
	path string
	want float64
}

func (h *harness) scoreFile(name string, truth, preds string, extra ...string) (map[string]any, error) {
	// The sanity fixtures include an intentionally empty detector; score refuses
	// empty predictions by default, so the empty-fixture runs opt out.
	flag := "--allow-empty-predictions"
	if !strings.HasSuffix(name, "empty") {
		flag = "" // non-empty fixtures keep exercising the default refusal path
	}
	args := []string{"score", "--truth", truth, "--predictions", preds, "--json"}
	if flag != "" {
		args = append(args, flag)
	}
	args = append(args, extra...)
	out, err := h.goCLI(args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w\n%s", name, err, out)
	}
	var doc map[string]any
	return doc, json.Unmarshal(out, &doc)
}

func (h *harness) checkScoreSanity(fail func(string, ...any)) map[string]any {
	res := map[string]any{}
	record := func(name string, doc map[string]any, exp []expect) {
		var bad []string
		for _, e := range exp {
			got := path(doc, e.path)
			if math.IsNaN(e.want) {
				if !math.IsNaN(got) {
					bad = append(bad, fmt.Sprintf("%s = %v, want null (n/a)", e.path, got))
				}
				continue
			}
			if math.IsNaN(got) || math.Abs(got-e.want) > 1e-9 {
				bad = append(bad, fmt.Sprintf("%s = %v, want %v", e.path, got, e.want))
			}
		}
		res[name] = map[string]any{"checks": len(exp), "mismatches": append([]string{}, bad...),
			"expected": exp2map(exp)}
		for _, b := range bad {
			fail("score %s: %s", name, b)
		}
	}

	var truth, perfect, half []any
	for _, f := range fixture {
		truth = append(truth, f.label())
		perfect = append(perfect, f.pred())
		if f.id <= "e4" {
			half = append(half, f.pred())
		}
	}
	half = append(half, fixture[0].pred(), map[string]any{"event_id": "no-such-event"})
	tp := filepath.Join(h.work, "fx.truth.jsonl")
	files := map[string][]any{"fx.perfect": perfect, "fx.half": half, "fx.empty": {}}
	if err := writeLines(tp, truth); err != nil {
		fail("score: %v", err)
		return res
	}
	for n, rows := range files {
		if err := writeLines(filepath.Join(h.work, n+".jsonl"), rows); err != nil {
			fail("score: %v", err)
			return res
		}
	}
	run := func(name string) map[string]any {
		// The hand fixture's labels are baseline events with no incident, and its expected values count events,
		// so it is scored per event; score's default, incident mode, counts an alert on such an event as a false
		// positive.
		doc, err := h.scoreFile(name, tp, filepath.Join(h.work, "fx."+name+".jsonl"), "--match", "event")
		if err != nil {
			fail("score: %v", err)
		}
		return doc
	}
	one := []expect{{"events", 8}, {"missing_predictions", 0}, {"unknown_predictions", 0}, {"repeated_prediction_rows", 0},
		{"attribution.accuracy", 1}, {"attribution.unexplained_pct", 12.5},
		{"clickops.precision", 1}, {"clickops.recall", 1}, {"clickops.f1", 1},
		{"detections.micro.precision", 1}, {"detections.micro.recall", 1}, {"detections.micro.f1", 1}, {"platform_alerts", 0}}
	record("hand_fixture_perfect", run("perfect"), one)
	record("hand_fixture_half", run("half"), []expect{{"events", 8}, {"missing_predictions", 4}, {"unknown_predictions", 1},
		{"repeated_prediction_rows", 1}, {"attribution.accuracy", 0.5}, {"attribution.unexplained_pct", 62.5},
		{"attribution.accuracy_by_confidence.high.accuracy", 0.6}, {"attribution.accuracy_by_confidence.high.events", 5},
		{"attribution.accuracy_by_confidence.low.accuracy", 0}, {"attribution.accuracy_by_confidence.low.events", 2},
		{"attribution.accuracy_by_confidence.none.accuracy", 1}, {"attribution.accuracy_by_confidence.none.events", 1},
		{"clickops.tp", 1}, {"clickops.fp", 0}, {"clickops.fn", 1},
		{"clickops.precision", 1}, {"clickops.recall", 0.5}, {"clickops.f1", 2.0 / 3},
		{"detections.per_id.d1.recall", 2.0 / 3}, {"detections.per_id.d1.f1", 0.8},
		{"detections.per_id.d2.recall", 0.5}, {"detections.per_id.d2.f1", 2.0 / 3},
		{"detections.micro.tp", 3}, {"detections.micro.fp", 0}, {"detections.micro.fn", 2},
		{"detections.micro.precision", 1}, {"detections.micro.recall", 0.6}, {"detections.micro.f1", 0.75},
		{"platform_alerts", 0}})
	record("hand_fixture_empty", run("empty"), []expect{{"events", 8}, {"missing_predictions", 8}, {"unknown_predictions", 0},
		{"attribution.accuracy", 0.125}, {"attribution.unexplained_pct", 100},
		{"clickops.precision", math.NaN()}, {"clickops.recall", 0}, {"clickops.f1", 0},
		{"detections.micro.precision", math.NaN()}, {"detections.micro.recall", 0}, {"detections.micro.f1", 0},
		{"detections.micro.tp", 0}, {"detections.micro.fn", 5}, {"platform_alerts", 0}})

	// Large generated set: perfect and empty prediction files built from the labels themselves.
	var mix []string
	for _, s := range core.Default.Sources() {
		mix = append(mix, s.Name()+"=1")
	}
	g, err := h.generate("score-large", "--sources", strings.Join(mix, ","), "--scenarios", "all", "-n", "30000")
	if err != nil {
		fail("score: %v", err)
		return res
	}
	seen := map[string]bool{}
	var big []any
	for _, l := range g.Labels {
		id, _ := l["event_id"].(string)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		p := map[string]any{"event_id": id, "clickops": l["clickops"], "detections": l["detections"], "actor_is_platform": l["actor_is_platform"]}
		if a, ok := l["attribution"].(map[string]any); ok && a["kind"] != "none" {
			p["attribution"] = map[string]any{"kind": a["kind"], "value": a["value"]}
		}
		big = append(big, p)
	}
	bt := filepath.Join(h.work, "large.labels.jsonl")
	if err := os.WriteFile(bt, g.Raw, 0o644); err != nil {
		fail("score: %v", err)
		return res
	}
	n := float64(len(seen))
	for _, c := range []struct {
		name string
		rows []any
		exp  []expect
	}{
		{"generated_perfect", big, []expect{{"events", n}, {"missing_predictions", 0}, {"unknown_predictions", 0},
			{"repeated_prediction_rows", 0}, {"attribution.accuracy", 1}, {"clickops.f1", 1},
			{"detections.micro.f1", 1}, {"platform_alerts", 0}}},
		{"generated_empty", nil, []expect{{"events", n}, {"missing_predictions", n}, {"attribution.unexplained_pct", 100},
			{"clickops.recall", 0}, {"detections.micro.recall", 0}, {"detections.micro.f1", 0}, {"platform_alerts", 0}}},
	} {
		pp := filepath.Join(h.work, c.name+".pred.jsonl")
		if err := writeLines(pp, c.rows); err != nil {
			fail("score: %v", err)
			continue
		}
		doc, err := h.scoreFile(c.name, bt, pp)
		if err != nil {
			fail("score: %v", err)
			continue
		}
		record(c.name, doc, c.exp)
	}
	return res
}

func exp2map(e []expect) map[string]any {
	m := map[string]any{}
	for _, x := range e {
		if math.IsNaN(x.want) {
			m[x.path] = nil // JSON has no NaN; null is what score reports
		} else {
			m[x.path] = x.want
		}
	}
	return m
}
