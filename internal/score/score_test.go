package score

import (
	"encoding/json"
	"slices"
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
	if m["detection_recall"] != 0 || m["clickops_recall"] != 0 || m["unexplained_pct"] != 100 || m["attribution_accuracy_high"] != 0 {
		t.Fatalf("silent: %v", m)
	}
	// Nothing claimed: precision has no denominator, so it is n/a, not 1.
	sr := Score(truth(), silent)
	if _, ok := m["clickops_precision"]; ok || !slices.Contains(sr["metrics_na"].([]string), "clickops_precision") ||
		sr["clickops"].(map[string]any)["precision"] != nil || !strings.Contains(Render(sr), "precision n/a") {
		t.Fatalf("silent precision must be n/a: %v", sr["metrics_na"])
	}
	r := Score(truth(), nil)
	if r["missing_predictions"].(int) != 5 {
		t.Fatal("empty predictions are all missing")
	}
	empty := Score(nil, nil)
	if _, ok := metrics(empty)["attribution_accuracy"]; empty["events"].(int) != 0 || ok || metrics(empty)["unexplained_pct"] != 0 {
		t.Fatal("empty truth has no accuracy")
	}
	if f := CheckGates(metrics(empty), empty["metrics_na"].([]string), []Gate{{"detection_f1", 0.5}}, nil); len(f) != 1 || !strings.Contains(f[0], "is n/a") {
		t.Fatalf("a gate on an n/a metric must fail: %v", f)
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
	if f := CheckGates(m, nil, g("detection_f1", 0.9), g("platform_alerts", 0)); len(f) != 2 {
		t.Fatalf("both should fail: %v", f)
	}
	if f := CheckGates(m, nil, g("detection_f1", 0.5), g("platform_alerts", 5)); len(f) != 0 {
		t.Fatalf("both should pass: %v", f)
	}
	if f := CheckGates(m, nil, g("typo", 1), nil); len(f) != 1 || !strings.Contains(f[0], "unknown metric") {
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

// NoEvent labels are real changes no log shows. They are reported as a visibility gap by reason and must not
// move any other number: not the event count, not misses, not recall.
func TestVisibilityGapIsReportedApartAndNeverAMiss(t *testing.T) {
	rows := truth()
	base := Score(rows, perfect(rows))
	gaps := []core.Label{
		core.NewNoEventLabel("aws.cloudtrail", 1, core.NoEvent{Reason: core.ReasonNotLoggedByDefault, Change: "S3 PutObject"},
			core.LabelOpts{Write: true, Attribution: core.Attribution{Kind: "person", Value: "a@example.com", Confidence: "high"}}),
		core.NewNoEventLabel("kubernetes.audit", 2, core.NoEvent{Reason: core.ReasonNotCloudAudited, Change: "scale"},
			core.LabelOpts{Write: true, Attribution: core.Attribution{Kind: "service", Value: "horizontal-pod-autoscaler", Confidence: "high"}}),
		core.NewNoEventLabel("aws.cloudtrail", 3, core.NoEvent{Reason: core.ReasonNotLoggedByDefault, Change: "S3 GetObject"}, core.LabelOpts{}),
	}
	with := Score(append(append([]core.Label{}, rows...), gaps...), perfect(rows)) // the module saw every event there is
	vg := with["visibility_gap"].(map[string]any)
	by := vg["by_reason"].(map[string]any)
	if vg["total"] != 3 || by[core.ReasonNotLoggedByDefault] != 2 || by[core.ReasonNotCloudAudited] != 1 || by[core.ReasonInGuest] != 0 || by[core.ReasonDeliveryGap] != 0 {
		t.Fatalf("visibility_gap = %v", vg)
	}
	if base["visibility_gap"].(map[string]any)["total"] != 0 {
		t.Fatalf("no NoEvent labels, no gap: %v", base["visibility_gap"])
	}
	for _, k := range []string{"events", "missing_predictions", "unknown_predictions"} {
		if with[k] != base[k] {
			t.Errorf("%s moved from %v to %v: a visibility gap is not an event", k, base[k], with[k])
		}
	}
	for k, v := range metrics(base) {
		if k == "visibility_gap" {
			continue
		}
		if metrics(with)[k] != v {
			t.Errorf("metric %s moved from %v to %v", k, v, metrics(with)[k])
		}
	}
	if metrics(with)["visibility_gap"] != 3 || metrics(with)["detection_recall"] != 1 {
		t.Fatalf("metrics %v", metrics(with))
	}
	out := Render(with)
	if !strings.Contains(out, "VISIBILITY GAP  3 real changes left no audit record") || !strings.Contains(out, "not_logged_by_default 2") {
		t.Fatalf("report lacks the gap:\n%s", out)
	}
	if strings.Contains(Render(base), "VISIBILITY GAP") {
		t.Fatal("no gap, no line")
	}
	// An unknown reason from a newer generator is kept, not dropped.
	x := Score([]core.Label{core.NewNoEventLabel("x", 1, core.NoEvent{Reason: "future_reason"}, core.LabelOpts{})}, nil)
	if x["visibility_gap"].(map[string]any)["by_reason"].(map[string]any)["future_reason"] != 1 {
		t.Fatalf("%v", x["visibility_gap"])
	}
}

func incLab(id, incident string, det ...string) core.Label {
	l := lab(id, "person", "a@example.com", "high", false, false, det...)
	l.Incident = sp(incident)
	return l
}

func baseLab(id string, det ...string) core.Label {
	return lab(id, "person", "b@example.com", "low", false, false, det...)
}

func TestIncidentModeMatchesAnywhereInTheIncident(t *testing.T) {
	// One incident, two events: only the second carries the detection id. The first is the unlabelled step.
	truth := []core.Label{
		incLab("i1-a", "s3_bucket_made_public-1"),
		incLab("i1-b", "s3_bucket_made_public-1", "s3_bucket_public"),
		baseLab("b1"), // ordinary work before the incident
	}
	// The detector fires on the first step (which carries no detection id) and not on the labelled one.
	preds := []Prediction{
		{EventID: sp("i1-a"), Detections: []string{"s3_bucket_public"}},
		{EventID: sp("b1")},
	}

	ev := ScoreMode(truth, preds, MatchEvent)
	dm := sub(ev, "detections")
	if got := sub(dm, "micro"); got["fp"].(int) != 1 || got["fn"].(int) != 1 || got["tp"].(int) != 0 {
		t.Fatalf("event mode must stay per event: %v", got)
	}

	inc := ScoreMode(truth, preds, MatchIncident)
	if inc["match"] != MatchIncident {
		t.Fatalf("match = %v", inc["match"])
	}
	di := sub(inc, "detections")
	mi := sub(di, "micro")
	if mi["tp"].(int) != 1 || mi["fp"].(int) != 0 || mi["fn"].(int) != 0 {
		t.Fatalf("incident mode must count the in-incident hit: %v", mi)
	}
	if f1 := mi["f1"].(float64); f1 != 1 {
		t.Fatalf("f1 = %v, want 1", f1)
	}
	ii := inc["incidents"].(map[string]any)
	if ii["total"].(int) != 1 || ii["with_detection"].(int) != 1 || ii["recall"].(float64) != 1 {
		t.Fatalf("incidents = %v", ii)
	}
	if got := inc["metrics"].(map[string]float64)["incident_recall"]; got != 1 {
		t.Fatalf("incident_recall = %v", got)
	}
	if _, ok := ev["incidents"]; ok {
		t.Fatal("event mode must not report incidents")
	}
}

func TestIncidentModeCountsMissesAndBaselineAlerts(t *testing.T) {
	truth := []core.Label{
		incLab("i1-a", "s3_bucket_made_public-1", "s3_bucket_public"),
		incLab("i2-a", "okta_mfa_factor_reset-1", "okta_mfa_factor_reset"),
		baseLab("b1"),
	}
	// d1 seen on incident 1; incident 2 never alerted; a baseline alert is noise.
	preds := []Prediction{
		{EventID: sp("i1-a"), Detections: []string{"s3_bucket_public"}},
		{EventID: sp("b1"), Detections: []string{"s3_bucket_public"}},
	}
	inc := ScoreMode(truth, preds, MatchIncident)
	mi := sub(sub(inc, "detections"), "micro")
	if mi["tp"].(int) != 1 || mi["fp"].(int) != 1 || mi["fn"].(int) != 1 {
		t.Fatalf("micro = %v (want tp 1, fp 1 baseline alert, fn 1 missed incident)", mi)
	}
	ii := inc["incidents"].(map[string]any)
	if ii["total"].(int) != 2 || ii["with_detection"].(int) != 1 || ii["recall"].(float64) != 0.5 {
		t.Fatalf("incidents = %v", ii)
	}
}

func TestIncidentModeUnionsDetectionsAcrossEvents(t *testing.T) {
	// The two events of one incident expect different detection ids; one alert per id, on different events, hits both.
	truth := []core.Label{
		incLab("i1-a", "okta_suspicious_session-1", "okta_impossible_travel"),
		incLab("i1-b", "okta_suspicious_session-1", "okta_new_country_login"),
	}
	preds := []Prediction{
		{EventID: sp("i1-a"), Detections: []string{"okta_new_country_login"}},
		{EventID: sp("i1-b"), Detections: []string{"okta_impossible_travel"}},
	}
	inc := ScoreMode(truth, preds, MatchIncident)
	mi := sub(sub(inc, "detections"), "micro")
	if mi["tp"].(int) != 2 || mi["fp"].(int) != 0 || mi["fn"].(int) != 0 {
		t.Fatalf("micro = %v", mi)
	}
}

func TestIncidentModeUnknownAndDoubleStillCounted(t *testing.T) {
	truth := []core.Label{incLab("i1-a", "s-1", "d1")}
	preds := []Prediction{
		{EventID: sp("i1-a"), Detections: []string{"d1"}},
		{EventID: sp("i1-a"), Detections: []string{"d1"}}, // double
		{EventID: sp("nope"), Detections: []string{"d1"}}, // unknown
	}
	inc := ScoreMode(truth, preds, MatchIncident)
	if inc["duplicates_double_counted"].(int) != 1 || inc["unknown_predictions"].(int) != 1 {
		t.Fatalf("double/unknown = %v/%v", inc["duplicates_double_counted"], inc["unknown_predictions"])
	}
	// the unknown event belongs to no incident: no tp was added twice
	if mi := sub(sub(inc, "detections"), "micro"); mi["tp"].(int) != 1 {
		t.Fatalf("micro = %v", mi)
	}
}
