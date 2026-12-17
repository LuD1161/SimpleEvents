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
		p.Attribution = &PredictedAttribution{Kind: t.Attribution.Kind, Value: nil, Confidence: t.Attribution.Confidence}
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
	if m["platform_alerts"] != 0 || m["repeated_prediction_rows"] != 0 || m["unknown_predictions"] != 0 || m["missing_predictions"] != 0 || m["unexplained_pct"] != 20 {
		t.Fatalf("lower-is-better metrics: %v", m)
	}
	if _, ok := m["detection_f1.d2"]; !ok {
		t.Fatal("per-detection metrics missing")
	}
}

func TestSilentAndEmptyPredictors(t *testing.T) {
	// Silent: a row per event that claims nothing, but does carry the attribution field, so attribution is scored.
	var silent []Prediction
	for _, p := range perfect(truth()) {
		q := Prediction{EventID: p.EventID}
		q.Attribution = &PredictedAttribution{}
		silent = append(silent, q)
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
	if m["repeated_prediction_rows"] != 1 || m["unknown_predictions"] != 2 {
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

func baseLab(id string) core.Label {
	return lab(id, "person", "b@example.com", "low", false, false)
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
	if inc["repeated_prediction_rows"].(int) != 1 || inc["unknown_predictions"].(int) != 1 {
		t.Fatalf("double/unknown = %v/%v", inc["repeated_prediction_rows"], inc["unknown_predictions"])
	}
	// the unknown event belongs to no incident: no tp was added twice
	if mi := sub(sub(inc, "detections"), "micro"); mi["tp"].(int) != 1 {
		t.Fatalf("micro = %v", mi)
	}
}

// A detection-only predictions file (no row has an attribution or clickops field) does not score attribution or
// ClickOps: the ratios are n/a (null in JSON, every key kept), a gate on them fails, and the report says so in one
// line instead of printing an accuracy of 0 and a confusion matrix. Detections score as before.
func TestDetectionOnlyPredictionsDoNotScoreAttribution(t *testing.T) {
	rows := truth()
	var detOnly []Prediction
	for _, p := range perfect(rows) {
		detOnly = append(detOnly, Prediction{EventID: p.EventID, Detections: p.Detections})
	}
	r := Score(rows, detOnly)
	if r["attribution_not_scored"] != NotScored {
		t.Fatalf("attribution_not_scored = %v", r["attribution_not_scored"])
	}
	a, c := r["attribution"].(map[string]any), r["clickops"].(map[string]any)
	if a["accuracy"] != nil || a["unexplained_pct"] != nil || c["precision"] != nil || c["recall"] != nil || c["f1"] != nil {
		t.Fatalf("ratios must be null: %v %v", a, c)
	}
	for _, k := range []string{"confusion", "accuracy_by_confidence"} {
		if _, ok := a[k]; !ok {
			t.Errorf("key %s must stay", k)
		}
	}
	m := metrics(r)
	for _, k := range []string{"attribution_accuracy", "attribution_accuracy_high", "unexplained_pct", "clickops_precision", "clickops_recall"} {
		if _, ok := m[k]; ok || !slices.Contains(r["metrics_na"].([]string), k) {
			t.Errorf("%s must be n/a", k)
		}
	}
	if m["detection_f1"] != 1 || m["missing_predictions"] != 0 {
		t.Fatalf("detections must score as before: %v", m)
	}
	if f := CheckGates(m, r["metrics_na"].([]string), []Gate{{"attribution_accuracy", 0.5}}, nil); len(f) != 1 || !strings.Contains(f[0], "is n/a") {
		t.Fatalf("a gate on unscored attribution must fail: %v", f)
	}
	out := Render(r)
	for _, bad := range []string{"accuracy", "confusion", "CLICKOPS", "unexplained", "missing predictions:"} {
		if strings.Contains(out, bad) {
			t.Errorf("report shows %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "ATTRIBUTION  not scored: "+NotScored) || !strings.Contains(out, "(micro avg)") || !strings.Contains(out, "must be 0") {
		t.Fatalf("report:\n%s", out)
	}

	// One row with any attribution field, even "clickops": false read from JSON, scores attribution as today.
	preds, err := ReadPredictions(strings.NewReader(`{"event_id":"e1","clickops":false}`+"\n"+`{"event_id":"e2","detections":[]}`), "p")
	if err != nil {
		t.Fatal(err)
	}
	if r := Score(rows, preds); r["attribution_not_scored"] != nil || !strings.Contains(Render(r), "ATTRIBUTION  accuracy") {
		t.Fatalf("an explicit clickops field is a claim: %v", r["attribution_not_scored"])
	}
	if preds[0].Clickops || !preds[0].saidClickops || preds[1].saidClickops {
		t.Fatalf("clickops presence: %+v", preds)
	}

	// An empty file (allowed with --allow-empty-predictions) said nothing at all: every event is missing and
	// attribution is scored, as before, rather than called detection-only.
	if r := Score(rows, nil); r["attribution_not_scored"] != nil || r["missing_predictions"] != r["events"] {
		t.Fatalf("empty predictions: not_scored %v, missing %v", r["attribution_not_scored"], r["missing_predictions"])
	}
}

func TestUnknownDetections(t *testing.T) {
	preds := []Prediction{
		{EventID: sp("e1"), Detections: []string{"d1", "My rule", "My rule"}}, // a repeat in one row counts once
		{EventID: sp("e4"), Detections: []string{"My rule", "d3"}},
		{EventID: sp("ghost"), Detections: []string{"d3"}},
	}
	unknown, known := UnknownDetections(truth(), preds)
	if want := []UnknownDetection{{"My rule", 2}, {"d3", 2}}; !slices.Equal(unknown, want) {
		t.Fatalf("unknown = %v, want %v", unknown, want)
	}
	if !slices.Equal(known, []string{"d1", "d2"}) {
		t.Fatalf("known = %v", known)
	}
	if u, _ := UnknownDetections(truth(), perfect(truth())); len(u) != 0 {
		t.Fatalf("perfect predictions name only known ids: %v", u)
	}
}

// TestMetricNamesMatchScore keeps the documented gate names equal to the names Score reports.
func TestMetricNamesMatchScore(t *testing.T) {
	rows := append(truth(), lab("e6", "person", "c@example.com", "medium", false, false)) // every confidence band
	got := map[string]bool{}
	for _, mode := range MatchModes {
		r := ScoreMode(rows, perfect(rows), mode)
		m, na := flatMetrics(r)
		for k := range m {
			got[k] = true
		}
		for _, k := range na {
			got[k] = true
		}
	}
	norm := map[string]bool{}
	for k := range got {
		if i := strings.Index(k, "."); i > 0 {
			k = k[:i] + ".ID"
		}
		norm[k] = true
	}
	want := map[string]bool{}
	for _, k := range MetricNames {
		want[k] = true
	}
	for k := range norm {
		if !want[k] {
			t.Errorf("Score reports %q but MetricNames does not list it", k)
		}
	}
	for k := range want {
		if !norm[k] {
			t.Errorf("MetricNames lists %q but Score never reports it", k)
		}
	}
}

func TestParseGate(t *testing.T) {
	if g, err := ParseGate("detection_f1=0.9"); err != nil || g != (Gate{"detection_f1", 0.9}) {
		t.Fatalf("valid gate: %v %v", g, err)
	}
	// A NaN or infinite limit could never fail (or always would); trailing text, digit separators and a
	// comma-joined second gate are typos that used to be read as a number prefix.
	for _, bad := range []string{"detection_f1=NaN", "detection_f1=Inf", "detection_f1=-Inf", "detection_f1=0.5abc",
		"detection_f1=0.5 0.9", "detection_f1=1_0", "detection_f1=0.5,detection_recall=0.99", "detection_f1", "=0.5", "detection_f1="} {
		if _, err := ParseGate(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestReadTruthRefusesOtherFiles(t *testing.T) {
	// A predictions file passed as truth has no scenario on any row: it yields no labels, which score refuses.
	if l, err := ReadTruth(strings.NewReader(`{"event_id":"e1","detections":["d1"]}`+"\n"), "p"); err != nil || len(l) != 0 {
		t.Fatalf("predictions as truth: %v %v", l, err)
	}
	if _, err := ReadTruth(strings.NewReader(`{"event_id":"e1","scenario":"baseline"}`+"\n"+`{"event_id":"e2"}`+"\n"), "t"); err == nil {
		t.Fatal("a file mixing labels and other rows must be refused")
	}
}

// TestDetectionsFilterAndMicroAvgHint: one good rule among several expected ids gets a hint under the table, and
// --detections scores that rule alone, leaving attribution and platform alerts as they were.
func TestDetectionsFilterAndMicroAvgHint(t *testing.T) {
	rows := truth()
	preds := []Prediction{
		{EventID: sp("e1"), Detections: []string{"d1"}},
		{EventID: sp("e3"), Detections: []string{"d2"}}, // a platform event: an alert here always counts
		{EventID: sp("e4"), Detections: []string{"d1"}},
	}
	all := Score(rows, preds)
	d := all["detections"].(map[string]any)
	if d["truth_ids"] != 2 || !slices.Equal(d["truth_ids_without_predictions"].([]string), []string{}) || d["filter"] != nil {
		t.Fatalf("d2 has a (false) prediction, so no id is silent: %v", d)
	}
	preds[1].Detections = nil
	all = Score(rows, preds)
	d = all["detections"].(map[string]any)
	if !slices.Equal(d["truth_ids_without_predictions"].([]string), []string{"d2"}) {
		t.Fatalf("silent ids: %v", d["truth_ids_without_predictions"])
	}
	if out := Render(all); !strings.Contains(out, "micro avg covers all 2 detection ids in the truth file; ids with no prediction count as misses. Use --detections to score only some.") {
		t.Fatalf("hint missing:\n%s", out)
	}
	if out := Render(Score(rows, perfect(rows))); strings.Contains(out, "micro avg covers") {
		t.Fatalf("no hint when every id has predictions:\n%s", out)
	}

	preds[1].Detections = []string{"d2"}
	for _, mode := range MatchModes {
		r := ScoreOpts(rows, preds, Options{Match: mode, Detections: []string{"d1"}})
		m := metrics(r)
		// truth() has no incidents, so in incident mode every alert is on baseline traffic: only event mode scores 1.
		if mode == MatchEvent && (m["detection_recall"] != 1 || m["detection_precision"] != 1) || m["platform_alerts"] != 1 {
			t.Fatalf("%s: filtered to d1: %v", mode, m)
		}
		if _, ok := m["detection_f1.d2"]; ok {
			t.Fatalf("%s: d2 must be left out: %v", mode, m)
		}
		dd := r["detections"].(map[string]any)
		if !slices.Equal(dd["filter"].([]string), []string{"d1"}) || dd["truth_ids"] != 1 {
			t.Fatalf("%s: filter in result: %v", mode, dd)
		}
		if m["attribution_accuracy"] != metrics(ScoreMode(rows, preds, mode))["attribution_accuracy"] {
			t.Fatalf("%s: attribution must not change", mode)
		}
		b, err := json.Marshal(r)
		if err != nil || !strings.Contains(string(b), `"filter":["d1"]`) {
			t.Fatalf("JSON must carry the filter: %s", b)
		}
	}
	// A filtered id with no predictions gets the filtered wording.
	if out := Render(ScoreOpts(rows, nil, Options{Detections: []string{"d2"}})); !strings.Contains(out, "micro avg covers the 1 detection id given with --detections; ids with no prediction count as misses.") {
		t.Fatalf("filtered hint:\n%s", out)
	}
}

func TestExplainListsFalsePositivesAndMisses(t *testing.T) {
	rows := truth()
	preds := []Prediction{
		{EventID: sp("e1"), Detections: []string{"d1"}},
		{EventID: sp("e2"), Detections: []string{"d1"}},
		{EventID: sp("e4")},
	}
	fps, misses := Explain(rows, preds, Options{Match: MatchEvent})
	want := ExplainRow{EventID: "e2", Detection: "d1", Scenario: "baseline", Incident: "baseline", Source: "x", Attribution: "repo:o/r@main"}
	if len(fps) != 1 || fps[0] != want {
		t.Fatalf("false positives: %+v", fps)
	}
	if len(misses) != 2 || misses[0].EventID != "e4" || misses[0].Detection != "d1" || misses[1].Detection != "d2" || misses[0].Attribution != "none" {
		t.Fatalf("misses: %+v", misses)
	}
	// Counts agree with the score in event mode.
	m := metrics(Score(rows, preds))
	if int(m["detection_recall"]*3+0.5) != 1 || len(misses) != 2 {
		t.Fatalf("recall %v", m["detection_recall"])
	}
	if _, misses := Explain(rows, preds, Options{Match: MatchEvent, Detections: []string{"d2"}}); len(misses) != 1 || misses[0].Detection != "d2" {
		t.Fatalf("filtered misses: %+v", misses)
	}
	out := RenderExplain(fps, misses, 1)
	for _, s := range []string{"FALSE POSITIVES  1 of 1 shown", "  e2  d1  scenario=baseline  incident=baseline  source=x  attribution=repo:o/r@main",
		"MISSES  1 of 2 shown", "  e4  d1  "} {
		if !strings.Contains(out, s) {
			t.Fatalf("missing %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "e4  d2") {
		t.Fatalf("cap of 1 not applied:\n%s", out)
	}

	// Incident mode: an expected detection that fired anywhere in its incident is not a miss; a baseline alert is
	// a false positive; a miss is listed once per incident.
	inc := "inc-1"
	rows[0].Incident, rows[4].Incident = &inc, &inc // e1 (d1) and e4 (d1, d2)
	rows[1].Incident = &inc                         // the duplicate of e1
	preds = []Prediction{{EventID: sp("e4"), Detections: []string{"d1"}}, {EventID: sp("e2"), Detections: []string{"d2"}}}
	fps, misses = Explain(rows, preds, Options{Match: MatchIncident})
	if len(fps) != 1 || fps[0].EventID != "e2" || fps[0].Detection != "d2" {
		t.Fatalf("incident false positives: %+v", fps)
	}
	if len(misses) != 1 || misses[0].EventID != "e4" || misses[0].Detection != "d2" || misses[0].Incident != inc {
		t.Fatalf("incident misses: %+v", misses)
	}
}

// score checks the predicted confidence band (design-v1 §5 gives each attribution rule its band, and the M1 metric
// counts writes attributed at medium or above). The drift audit found the score byte-identical when every
// predicted confidence was none (D13). Band errors are reported apart, so attribution_accuracy keeps its meaning.
func TestScoreChecksConfidence(t *testing.T) {
	m := metrics(Score(truth(), perfect(truth())))
	if m["confidence_accuracy"] != 1 || m["confidence_errors"] != 0 {
		t.Fatalf("perfect: %v", m)
	}
	allNone := perfect(truth())
	for i := range allNone {
		allNone[i].Attribution.Confidence = "none"
	}
	r := Score(truth(), allNone)
	n := metrics(r)
	cf := r["attribution"].(map[string]any)["confidence"].(map[string]any)
	// 5 events, all with the right actor; e4's truth band is none, so 4 band errors, and attribution is unchanged
	if n["confidence_errors"] != 4 || n["confidence_accuracy"] != 0.2 || n["attribution_accuracy"] != m["attribution_accuracy"] ||
		cf["checked"] != 5 || cf["confusion"].(map[string]any)["high"].(map[string]any)["none"] != 3 {
		t.Fatalf("all none: %v %v", n, cf)
	}
	if !strings.Contains(Render(r), "band right") {
		t.Fatal("the text report does not show the band")
	}
	unstated := perfect(truth())
	for i := range unstated {
		unstated[i].Attribution.Confidence = ""
	}
	u := Score(truth(), unstated)
	if _, ok := metrics(u)["confidence_accuracy"]; ok || u["attribution"].(map[string]any)["confidence"].(map[string]any)["unstated"] != 5 {
		t.Fatalf("no band given: %v", u["attribution"])
	}
	if got := metrics(u)["confidence_unstated"]; got != 5 {
		t.Fatalf("confidence_unstated = %v, want 5", got)
	}
	if got := metrics(Score(truth(), perfect(truth())))["confidence_unstated"]; got != 0 {
		t.Fatalf("confidence_unstated with every band given = %v, want 0", got)
	}
	for _, m := range []string{"confidence_errors", "confidence_unstated"} {
		if !slices.Contains(LowerIsBetter, m) {
			t.Fatalf("%s is gated with --fail-over", m)
		}
	}
}
