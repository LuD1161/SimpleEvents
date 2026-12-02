package score

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// A SIEM export writes one row per (alert, event): an event two rules hit arrives as two rows. Their detections must
// be merged, not the second row dropped, or recall falls for a detector that found everything.
func TestRepeatedRowsMergeDetections(t *testing.T) {
	truth := []core.Label{
		incLab("e1", "s-1", "d1", "d2"),
		incLab("e2", "s-2", "d1"),
	}
	preds := []Prediction{
		{EventID: sp("e1"), Detections: []string{"d1"}},
		{EventID: sp("e2"), Detections: []string{"d1"}},
		{EventID: sp("e1"), Detections: []string{"d2"}},
		{EventID: sp("e1"), Detections: []string{"d1"}}, // already there: no second true positive
	}
	for _, m := range MatchModes {
		r := ScoreMode(truth, preds, m)
		mi := sub(sub(r, "detections"), "micro")
		if mi["recall"] != 1.0 || mi["precision"] != 1.0 {
			t.Errorf("%s: micro = %v, want recall and precision 1", m, mi)
		}
		if r["repeated_prediction_rows"].(int) != 2 || r["missing_predictions"].(int) != 0 {
			t.Errorf("%s: repeated %v missing %v", m, r["repeated_prediction_rows"], r["missing_predictions"])
		}
		if fps, misses := Explain(truth, preds, Options{Match: m}); len(fps)+len(misses) != 0 {
			t.Errorf("%s: explain fps %v misses %v", m, fps, misses)
		}
	}
	// The caller's slices are not changed by the merge.
	if len(preds[0].Detections) != 1 {
		t.Fatalf("merge appended to the input row: %v", preds[0].Detections)
	}
}

func TestRepeatedRowsMergeAttributionAndFlags(t *testing.T) {
	truth := []core.Label{lab("e1", "person", "a@example.com", "high", true, true)}
	attr := &struct {
		Kind  string  `json:"kind"`
		Value *string `json:"value"`
	}{"person", sp("a@example.com")}
	other := &struct {
		Kind  string  `json:"kind"`
		Value *string `json:"value"`
	}{"repo", sp("o/r@main")}
	// The first row says nothing about attribution; the second gives it, the third disagrees and is ignored.
	preds := []Prediction{
		{EventID: sp("e1")},
		{EventID: sp("e1"), Attribution: attr, Clickops: true, saidClickops: true},
		{EventID: sp("e1"), Attribution: other, ActorIsPlatform: true},
	}
	predBy, repeated, unknown := mergePredictions(map[string]core.Label{"e1": truth[0]}, preds)
	p := predBy["e1"]
	if repeated != 2 || unknown != 0 {
		t.Fatalf("repeated %d unknown %d", repeated, unknown)
	}
	if p.Attribution != attr || !p.Clickops || !p.saidClickops || !p.ActorIsPlatform {
		t.Fatalf("merged = %+v", p)
	}
	m := metrics(Score(truth, preds))
	if m["attribution_accuracy"] != 1 || m["clickops_recall"] != 1 {
		t.Fatalf("metrics = %v", m)
	}
}

func TestReportNamesRepeatedRows(t *testing.T) {
	truth := []core.Label{lab("e1", "person", "a@example.com", "high", false, false, "d1")}
	r := Score(truth, []Prediction{{EventID: sp("e1")}, {EventID: sp("e1"), Detections: []string{"d1"}}})
	if out := Render(r); !strings.Contains(out, "repeated rows for one event_id:      1") || strings.Contains(out, "double") {
		t.Fatalf("report:\n%s", out)
	}
}

// Background noise (label noise, for example credential stuffing) is neither a hit nor a false positive, in both
// match modes, and is counted in detections.neutral_alerts.
func TestNoiseAlertsAreNeutral(t *testing.T) {
	noise := baseLab("n1")
	noise.Noise = "credential_stuffing"
	noise2 := baseLab("n2")
	noise2.Noise = "credential_stuffing"
	truth := []core.Label{incLab("e1", "s-1", "d1"), baseLab("b1"), noise, noise2}
	preds := []Prediction{
		{EventID: sp("e1"), Detections: []string{"d1"}},
		{EventID: sp("b1"), Detections: []string{"d1"}},
		{EventID: sp("n1"), Detections: []string{"d1", "d2"}},
	}
	for _, m := range MatchModes {
		r := ScoreMode(truth, preds, m)
		d := sub(r, "detections")
		if mi := sub(d, "micro"); mi["tp"].(int) != 1 || mi["fp"].(int) != 1 || mi["fn"].(int) != 0 {
			t.Errorf("%s: micro = %v, want tp 1 fp 1 (b1 only) fn 0", m, mi)
		}
		if _, ok := sub(d, "per_id")["d2"]; ok {
			t.Errorf("%s: d2 fired only on noise and must not be scored: %v", m, sub(d, "per_id"))
		}
		na := sub(d, "neutral_alerts")
		if na["total"].(int) != 2 || na["noise_events"].(int) != 2 || na["by_id"].(map[string]any)["d2"] != 1 {
			t.Errorf("%s: neutral_alerts = %v", m, na)
		}
		if lf := sub(d, "lookalike_false_positives"); lf["total"].(int) != 0 {
			t.Errorf("%s: lookalike FPs = %v", m, lf)
		}
		if r["schema_version"].(int) != 1 {
			t.Errorf("%s: an added key keeps schema_version 1", m)
		}
		if out := Render(r); !strings.Contains(out, "alerts on background noise: 2, neither true nor false positives (2 noise events") {
			t.Errorf("%s: report:\n%s", m, out)
		}
		fps, _ := Explain(truth, preds, Options{Match: m})
		if len(fps) != 1 || fps[0].EventID != "b1" {
			t.Errorf("%s: explain fps = %v, want b1 only", m, fps)
		}
	}
	// No noise in the truth: the key is there with zeros and the report says nothing.
	r := Score([]core.Label{baseLab("b1")}, []Prediction{{EventID: sp("b1"), Detections: []string{"d1"}}})
	if na := sub(sub(r, "detections"), "neutral_alerts"); na["total"].(int) != 0 || na["noise_events"].(int) != 0 {
		t.Fatalf("neutral_alerts = %v", na)
	}
	if strings.Contains(Render(r), "background noise") {
		t.Fatal("report mentions noise with none in the truth")
	}
}
