package score

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// mfaTruth is one okta_mfa_factor_reset incident (the reset carries the detection, the re-enrolment is its
// anchor) and a helpdesk lookalike reset in the baseline.
func mfaTruth() []core.Label {
	reset := incLab("reset", "okta_mfa_factor_reset-1", "okta_mfa_factor_reset")
	enrol := incLab("enrol", "okta_mfa_factor_reset-1")
	enrol.AnchorFor = []string{"okta_mfa_factor_reset"}
	signin := incLab("signin", "okta_mfa_factor_reset-1")
	look := baseLab("helpdesk")
	look.Lookalike = "helpdesk_mfa_reset"
	return []core.Label{reset, enrol, signin, look, baseLab("b1")}
}

func alerts(det string, ids ...string) []Prediction {
	out := make([]Prediction, len(ids))
	for i := range ids {
		out[i] = Prediction{EventID: sp(ids[i]), Detections: []string{det}}
	}
	return out
}

func micro(r Result) map[string]any { return sub(sub(r, "detections"), "micro") }

func TestEventModeAcceptsAnchorEvents(t *testing.T) {
	const d = "okta_mfa_factor_reset"
	naive := alerts(d, "reset", "helpdesk")
	correct := alerts(d, "enrol")
	for _, mode := range []string{MatchEvent, MatchIncident} {
		n, c := micro(ScoreMode(mfaTruth(), naive, mode)), micro(ScoreMode(mfaTruth(), correct, mode))
		if c["tp"] != 1 || c["fp"] != 0 || c["fn"] != 0 {
			t.Errorf("%s: an alert on the anchor must be the hit: %v", mode, c)
		}
		if n["tp"] != 1 || n["fp"] != 1 || n["f1"].(float64) >= c["f1"].(float64) {
			t.Errorf("%s: the naive rule must not outscore the correct one: naive %v correct %v", mode, n, c)
		}
	}
	// An alert on a step that is not an anchor stays a false positive plus a miss in event mode.
	if m := micro(ScoreMode(mfaTruth(), alerts(d, "signin"), MatchEvent)); m["tp"] != 0 || m["fp"] != 1 || m["fn"] != 1 {
		t.Fatalf("non-anchor step: %v", m)
	}
	// Alerts on the labelled step and its anchor are one hit, not a hit and a false positive.
	if m := micro(ScoreMode(mfaTruth(), alerts(d, "reset", "enrol"), MatchEvent)); m["tp"] != 1 || m["fp"] != 0 || m["fn"] != 0 {
		t.Fatalf("labelled step plus anchor: %v", m)
	}
	// An anchor closes misses of its own incident only.
	other := incLab("other", "okta_mfa_factor_reset-2", d)
	rows := append(mfaTruth(), other)
	if m := micro(ScoreMode(rows, alerts(d, "enrol"), MatchEvent)); m["tp"] != 1 || m["fn"] != 1 || m["fp"] != 0 {
		t.Fatalf("anchor across incidents: %v", m)
	}
	// The --detections filter applies to anchors too.
	if m := micro(ScoreOpts(rows, alerts(d, "enrol"), Options{Match: MatchEvent, Detections: []string{d}})); m["tp"] != 1 {
		t.Fatalf("filtered anchor: %v", m)
	}

	fps, misses := Explain(mfaTruth(), alerts(d, "enrol", "signin"), Options{Match: MatchEvent})
	if len(fps) != 1 || fps[0].EventID != "signin" || len(misses) != 0 {
		t.Fatalf("explain with an anchor: fps %+v misses %+v", fps, misses)
	}
	if _, misses := Explain(rows, alerts(d, "enrol"), Options{Match: MatchEvent}); len(misses) != 1 || misses[0].EventID != "other" {
		t.Fatalf("explain keeps the other incident's miss: %+v", misses)
	}
}

func TestDefaultMatchIsIncident(t *testing.T) {
	r := ScoreOpts(mfaTruth(), alerts("okta_mfa_factor_reset", "signin"), Options{})
	if r["match"] != MatchIncident || DefaultMatch != MatchIncident || MatchModes[0] != DefaultMatch {
		t.Fatalf("default match %v, modes %v", r["match"], MatchModes)
	}
	if m := micro(r); m["tp"] != 1 || m["fp"] != 0 {
		t.Fatalf("an alert anywhere in the incident is a hit by default: %v", m)
	}
	if fps, misses := Explain(mfaTruth(), alerts("okta_mfa_factor_reset", "signin"), Options{}); len(fps)+len(misses) != 0 {
		t.Fatalf("explain follows the default: %+v %+v", fps, misses)
	}
}

func TestLookalikeFalsePositivesAreCounted(t *testing.T) {
	const d = "okta_mfa_factor_reset"
	for _, mode := range []string{MatchEvent, MatchIncident} {
		r := ScoreMode(mfaTruth(), alerts(d, "reset", "helpdesk", "b1"), mode)
		lf := sub(sub(r, "detections"), "lookalike_false_positives")
		if lf["total"] != 1 || lf["lookalike_events"] != 1 || lf["by_id"].(map[string]any)[d] != 1 {
			t.Fatalf("%s: %v", mode, lf)
		}
		if out := Render(r); !strings.Contains(out, "FPs on lookalikes: 1 of 2 false positives were on planted benign lookalikes (1 lookalike events in the truth)") {
			t.Fatalf("%s: report:\n%s", mode, out)
		}
	}
	// No lookalike in the truth: no line.
	if out := Render(Score(truth(), perfect(truth()))); strings.Contains(out, "FPs on lookalikes") {
		t.Fatalf("lookalike line without lookalikes:\n%s", out)
	}
	fps, _ := Explain(mfaTruth(), alerts(d, "reset", "helpdesk", "b1"), Options{Match: MatchEvent})
	if LookalikeFPs(fps) != 1 || fps[0].Lookalike != "helpdesk_mfa_reset" {
		t.Fatalf("explain rows: %+v", fps)
	}
	out := RenderExplain(fps, nil, 5)
	for _, s := range []string{"  helpdesk  okta_mfa_factor_reset  scenario=baseline  incident=baseline  source=x  attribution=person:b@example.com  LOOKALIKE=helpdesk_mfa_reset",
		"MISSES  none: every expected detection fired"} {
		if !strings.Contains(out, s) {
			t.Fatalf("missing %q:\n%s", s, out)
		}
	}
	// The lookalike count is in the report (Render), not repeated under the explain rows.
	if strings.Contains(out, "FPs on lookalikes") {
		t.Fatalf("explain repeats the lookalike line:\n%s", out)
	}
	if b, _ := json.Marshal(fps[1]); strings.Contains(string(b), "lookalike") {
		t.Fatalf("lookalike must be omitted when empty: %s", b)
	}
}

func TestSchemaVersionAndSmallDenominators(t *testing.T) {
	r := ScoreMode(mfaTruth(), alerts("okta_mfa_factor_reset", "reset"), MatchIncident)
	if r["schema_version"] != ResultSchemaVersion {
		t.Fatalf("schema_version %v", r["schema_version"])
	}
	small := r["small_denominators"].(map[string]int)
	for _, k := range []string{"detection_recall", "detection_precision.okta_mfa_factor_reset", "incident_recall"} {
		if small[k] != 1 {
			t.Fatalf("%s: %v", k, small)
		}
	}
	if out := Render(r); !strings.Contains(out, "small samples: ratios of 1 detection id rest on fewer than 10 events or incidents (as few as 1)") ||
		!strings.Contains(out, "Raise --per-scenario (30 or more)") {
		t.Fatalf("report:\n%s", out)
	}
	// Enough positives: nothing flagged, no note.
	var rows []core.Label
	var ids []string
	for i := range SmallSample {
		id := "e" + string(rune('a'+i))
		rows = append(rows, incLab(id, "s-"+id, "d"))
		ids = append(ids, id)
	}
	big := ScoreMode(rows, alerts("d", ids...), MatchIncident)
	if len(big["small_denominators"].(map[string]int)) != 0 || strings.Contains(Render(big), "small samples") {
		t.Fatalf("no small denominators expected: %v", big["small_denominators"])
	}
	// Only reported ratios are checked: a precision with no alerts is n/a, not small.
	none := ScoreMode(rows[:1], nil, MatchEvent)
	if _, ok := none["small_denominators"].(map[string]int)["detection_precision"]; ok {
		t.Fatal("precision over no alerts is n/a, not small")
	}
	if note := smallNote(map[string]int{"incident_recall": 3}); !strings.HasPrefix(note, "1 reported ratios rest on fewer than 10") {
		t.Fatal(note)
	}
}
