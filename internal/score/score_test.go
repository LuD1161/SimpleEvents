package score

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

func sp(s string) *string { return &s }

func lab(id, kind, val, conf string, clickops, platform bool, det ...string) core.Label {
	l := core.NewLabel(id, "x", core.LabelOpts{Write: true, Managed: true, Console: clickops, Platform: platform, Detections: det,
		Attribution: core.Attribution{Kind: kind, Value: val, Confidence: conf}})
	return l
}

func truth() []core.Label {
	dup := lab("e1", "person", "a@example.com", "high", true, false, "d1")
	dup.Duplicate = true
	return []core.Label{
		lab("e1", "person", "a@example.com", "high", true, false, "d1"),
		dup, // a redelivery shares the original's id
		lab("e2", "repo", "o/r@main", "high", false, false),
		lab("e3", "platform", "role", "high", false, true),
		lab("e4", "none", "", "none", false, false, "d1", "d2"),
		lab("e5", "person", "b@example.com", "low", false, false),
		{Scenario: "poison", Poison: "truncated_json"}, // not a logical event
	}
}

func perfect(rows []core.Label) []Prediction {
	var out []Prediction
	seen := map[string]bool{}
	for _, t := range rows {
		if t.Poison != "" || seen[*t.EventID] {
			continue
		}
		seen[*t.EventID] = true
		p := Prediction{EventID: t.EventID, Clickops: t.Clickops, Detections: t.Detections, ActorIsPlatform: t.ActorIsPlatform}
		p.Attribution = &struct {
			Kind  string  `json:"kind"`
			Value *string `json:"value"`
		}{t.Attribution.Kind, nil}
		if t.Attribution.Value != "" {
			p.Attribution.Value = sp(t.Attribution.Value)
		}
		out = append(out, p)
	}
	return out
}

func metrics(r Result) map[string]float64 { return r["metrics"].(map[string]float64) }

func TestPerfectPredictorScoresOne(t *testing.T) {
	r := Score(truth(), perfect(truth()))
	if r["events"].(int) != 5 {
		t.Fatalf("poison and duplicates are not logical events: %v", r["events"])
	}
	for k, v := range metrics(r) {
		switch {
		case strings.HasPrefix(k, "attribution_accuracy"), strings.HasPrefix(k, "clickops_"), strings.HasPrefix(k, "detection_"):
			if v != 1 {
				t.Errorf("%s = %v", k, v)
			}
		}
	}
	m := metrics(r)
	if m["platform_alerts"] != 0 || m["duplicates_double_counted"] != 0 || m["unknown_predictions"] != 0 || m["missing_predictions"] != 0 || m["unexplained_pct"] != 20 {
		t.Fatalf("lower-is-better metrics: %v", m)
	}
	if _, ok := m["detection_f1.d2"]; !ok {
		t.Fatal("per-detection metrics missing")
	}
}

func TestSilentAndEmptyPredictors(t *testing.T) {
	var silent []Prediction
	for _, p := range perfect(truth()) {
		silent = append(silent, Prediction{EventID: p.EventID})
	}
	m := metrics(Score(truth(), silent))
	if m["detection_recall"] != 0 || m["clickops_recall"] != 0 || m["clickops_precision"] != 1 || m["unexplained_pct"] != 100 || m["attribution_accuracy_high"] != 0 {
		t.Fatalf("silent: %v", m)
	}
	r := Score(truth(), nil)
	if r["missing_predictions"].(int) != 5 {
		t.Fatal("empty predictions are all missing")
	}
	empty := Score(nil, nil)
	if empty["events"].(int) != 0 || metrics(empty)["attribution_accuracy"] != 1 || metrics(empty)["unexplained_pct"] != 0 {
		t.Fatal("empty truth is vacuous")
	}
}

func TestWrongPredictions(t *testing.T) {
	p := perfect(truth())
	p[0].Attribution.Value = sp("wrong@example.com") // right kind, wrong person
	p[2].Attribution.Kind = "person"                 // wrong kind
	p[2].Attribution.Value = nil
	p[2].Detections = []string{"extra"} // alert on a platform event
	p[2].ActorIsPlatform = true
	p[3].Detections = []string{"d1"} // only one of two found
	p = append(p, p[1], Prediction{EventID: sp("ghost")}, Prediction{})
	r := Score(truth(), p)
	m := metrics(r)
	if m["duplicates_double_counted"] != 1 || m["unknown_predictions"] != 2 {
		t.Fatalf("double/unknown: %v", m)
	}
	if m["attribution_accuracy_high"] >= 1 || m["platform_alerts"] != 1 {
		t.Fatalf("metrics: %v", m)
	}
	if m["detection_precision"] >= 1 || m["detection_recall"] >= 1 {
		t.Fatalf("detection: %v", m)
	}
	conf := r["attribution"].(map[string]any)["confusion"].(map[string]any)
	if conf["platform"].(map[string]any)["person"].(int) != 1 {
		t.Fatalf("confusion: %v", conf)
	}
	// Clickops false positive.
	p2 := perfect(truth())
	p2[1].Clickops = true
	if m := metrics(Score(truth(), p2)); m["clickops_precision"] >= 1 {
		t.Fatalf("clickops fp: %v", m)
	}
}

func TestGates(t *testing.T) {
	m := map[string]float64{"detection_f1": 0.8, "platform_alerts": 2}
	g := func(n string, v float64) []Gate { return []Gate{{n, v}} }
	if f := CheckGates(m, g("detection_f1", 0.9), g("platform_alerts", 0)); len(f) != 2 {
		t.Fatalf("both should fail: %v", f)
	}
	if f := CheckGates(m, g("detection_f1", 0.5), g("platform_alerts", 5)); len(f) != 0 {
		t.Fatalf("both should pass: %v", f)
	}
	if f := CheckGates(m, g("typo", 1), nil); len(f) != 1 || !strings.Contains(f[0], "unknown metric") {
		t.Fatalf("typo must fail: %v", f)
	}
	for _, bad := range []string{"x", "x=", "=1", "x=abc"} {
		if _, err := ParseGate(bad); err == nil {
			t.Errorf("ParseGate(%q) should fail", bad)
		}
	}
	if g, err := ParseGate("detection_f1=0.9"); err != nil || g.Name != "detection_f1" || g.Limit != 0.9 {
		t.Fatal(g, err)
	}
}

func TestReadAndRender(t *testing.T) {
	var buf strings.Builder
	for _, l := range truth() {
		b, _ := json.Marshal(l)
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	rows, err := ReadTruth(strings.NewReader(buf.String()), "truth.jsonl")
	if err != nil || len(rows) != 7 {
		t.Fatal(len(rows), err)
	}
	if _, err := ReadTruth(strings.NewReader("{\"event_id\":\n"), "bad.jsonl"); err == nil || !strings.Contains(err.Error(), "bad.jsonl:1") {
		t.Fatalf("error should name file and line: %v", err)
	}
	preds, err := ReadPredictions(strings.NewReader(`{"event_id":"e1","attribution":{"kind":"person","value":"a@example.com"},"detections":["d1"]}`), "p")
	if err != nil || len(preds) != 1 || *preds[0].EventID != "e1" {
		t.Fatal(preds, err)
	}
	if _, err := ReadPredictions(strings.NewReader("nope"), "p"); err == nil {
		t.Fatal("want error")
	}
	out := Render(Score(rows, perfect(rows)))
	for _, want := range []string{"events scored: 5", "ATTRIBUTION  accuracy 1.000", "confusion", "CLICKOPS", "(micro avg)", "must be 0"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}
