package score

import (
	"fmt"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

// ExplainRow is one false positive or one miss, with what the truth label says about the event, so a reader can see
// why an alert was wrong without joining the two files by hand. Labels carry no event name; the source and scenario
// are the closest they have.
type ExplainRow struct {
	EventID     string `json:"event_id"`
	Detection   string `json:"detection"`
	Scenario    string `json:"scenario"`
	Incident    string `json:"incident"` // "baseline" for ordinary traffic
	Source      string `json:"source"`
	Attribution string `json:"attribution"`         // kind, or kind:value
	Lookalike   string `json:"lookalike,omitempty"` // the planted benign lookalike the event belongs to, if any
}

func explainRow(id, d string, t core.Label) ExplainRow {
	r := ExplainRow{EventID: id, Detection: d, Scenario: t.Scenario, Incident: "baseline", Source: t.Source, Attribution: none,
		Lookalike: t.Lookalike}
	if t.Incident != nil {
		r.Incident = *t.Incident
	}
	if a := t.Attribution; a != nil && a.Kind != "" {
		r.Attribution = a.Kind
		if a.Value != "" {
			r.Attribution += ":" + a.Value
		}
	}
	return r
}

// Explain lists every false positive and every miss behind the detection scores, in truth-file order, with the same
// rules as ScoreOpts (match mode and --detections filter included). In incident mode a false positive is an alert
// the event's incident does not expect (or any alert on baseline traffic), and a miss is an expected detection that
// fired nowhere in its incident, shown on the first event that carries it. In event mode an alert on an anchor
// event of the incident (anchor_for) is not a false positive, and it clears one miss of that detection there. An
// alert on background noise (label noise, for example credential_stuffing) is not a false positive in either mode.
func Explain(truthRows []core.Label, preds []Prediction, opts Options) (fps, misses []ExplainRow) {
	keep := keeper(opts.Detections)
	truth := map[string]core.Label{}
	var order []string
	for _, t := range truthRows {
		if t.NoEvent != nil || t.Poison != "" || t.EventID == nil {
			continue
		}
		if _, ok := truth[*t.EventID]; !ok {
			truth[*t.EventID] = t
			order = append(order, *t.EventID)
		}
	}
	predBy, _, _ := mergePredictions(truth, preds) // repeated rows for one id are merged, as in ScoreOpts

	if opts.Match == MatchEvent {
		// Alerts on anchor events close misses of the same detection in the same incident, first misses first,
		// as in ScoreOpts; they are never false positives.
		anchorHits := map[string]int{}
		for _, id := range order {
			t := truth[id]
			if t.Incident == nil {
				continue
			}
			pd, anchors := keep(set(predBy[id].Detections)), keep(set(t.AnchorFor))
			for d := range pd {
				if anchors[d] && !slices.Contains(t.Detections, d) {
					anchorHits[*t.Incident+"\x00"+d]++
				}
			}
		}
		for _, id := range order {
			t := truth[id]
			pd, td, anchors := keep(set(predBy[id].Detections)), keep(set(t.Detections)), keep(set(t.AnchorFor))
			for _, d := range sortedKeys(pd) {
				if !td[d] && (t.Incident == nil || !anchors[d]) && t.Noise == "" {
					fps = append(fps, explainRow(id, d, t))
				}
			}
			for _, d := range sortedKeys(td) {
				if pd[d] {
					continue
				}
				if t.Incident != nil {
					if k := *t.Incident + "\x00" + d; anchorHits[k] > 0 {
						anchorHits[k]--
						continue
					}
				}
				misses = append(misses, explainRow(id, d, t))
			}
		}
		return fps, misses
	}

	incTruth, incPred := map[string]map[string]bool{}, map[string]map[string]bool{}
	add := func(m map[string]map[string]bool, inc string, ds map[string]bool) {
		if m[inc] == nil {
			m[inc] = map[string]bool{}
		}
		for d := range ds {
			m[inc][d] = true
		}
	}
	for _, id := range order {
		if t := truth[id]; t.Incident != nil {
			add(incTruth, *t.Incident, keep(set(t.Detections)))
			add(incPred, *t.Incident, keep(set(predBy[id].Detections)))
		}
	}
	reported := map[string]bool{} // incident + detection, so a miss is listed once per incident
	for _, id := range order {
		t := truth[id]
		var expected map[string]bool
		if t.Incident != nil {
			expected = incTruth[*t.Incident]
		}
		for _, d := range sortedKeys(keep(set(predBy[id].Detections))) {
			if !expected[d] && t.Noise == "" { // an alert on background noise is not a false positive
				fps = append(fps, explainRow(id, d, t))
			}
		}
		if t.Incident == nil {
			continue
		}
		for _, d := range sortedKeys(keep(set(t.Detections))) {
			key := *t.Incident + "\x00" + d
			if !incPred[*t.Incident][d] && !reported[key] {
				reported[key] = true
				misses = append(misses, explainRow(id, d, t))
			}
		}
	}
	return fps, misses
}

// LookalikeFPs counts the false positives that fell on planted benign lookalike events.
func LookalikeFPs(fps []ExplainRow) int {
	n := 0
	for _, r := range fps {
		if r.Lookalike != "" {
			n++
		}
	}
	return n
}

// RenderExplain prints up to n false positives and n misses, one line each. A false positive on a planted benign
// lookalike is marked LOOKALIKE and names it: that is the alert a discriminating rule must not raise. The count of
// false positives on lookalikes is in the report above it (Render), so it is not repeated here. An empty section
// is one line saying so.
func RenderExplain(fps, misses []ExplainRow, n int) string {
	var out []string
	section := func(title, what, none string, rows []ExplainRow) {
		if len(rows) == 0 {
			out = append(out, title+"  none: "+none)
			return
		}
		shown := min(n, len(rows))
		out = append(out, fmt.Sprintf("%s  %s of %s shown (%s)", title, telemetry.Comma(int64(shown)), telemetry.Comma(int64(len(rows))), what))
		for _, r := range rows[:shown] {
			mark := ""
			if r.Lookalike != "" {
				mark = "  LOOKALIKE=" + r.Lookalike
			}
			out = append(out, fmt.Sprintf("  %s  %s  scenario=%s  incident=%s  source=%s  attribution=%s%s",
				r.EventID, r.Detection, r.Scenario, r.Incident, r.Source, r.Attribution, mark))
		}
	}
	section("FALSE POSITIVES", "the detection fired, but the truth does not expect it here", "no alert fell where the truth expects none", fps)
	out = append(out, "")
	section("MISSES", "the truth expects the detection here, but it did not fire", "every expected detection fired", misses)
	return strings.Join(out, "\n")
}
