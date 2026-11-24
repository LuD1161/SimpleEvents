// Package score scores a module's predictions against the ground-truth labels written by `generate --labels`.
//
// Predictions are JSONL, one object per logical event:
//
//	{"event_id": ..., "attribution": {"kind", "value"?, "confidence"?}, "clickops": bool,
//	 "detections": [ids], "actor_is_platform": bool}
//
// Every field except event_id is optional; an absent field means "the module said nothing" (no attribution, not
// ClickOps, no detections). A module must emit one row per event_id: a second row for an id already seen is a
// double count, which is exactly what the exactly-once check reports.
//
// Poison labels (poison != "") are not logical events and are skipped on the truth side.
//
// NoEvent labels (no_event present, event_id null) are real changes that left no audit record. No module can see
// them, so they are not events to find: they are left out of every metric, misses and recall included, and
// reported apart as visibility_gap, counted by reason.
package score

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

var bands = []string{"high", "low", "none"}

const none = "none"

// LowerIsBetter lists the metrics gated with --fail-over instead of --fail-under.
var LowerIsBetter = []string{"platform_alerts", "duplicates_double_counted", "unknown_predictions", "missing_predictions"}

// Match modes. MatchEvent scores detections per labelled event (the default). MatchIncident aggregates truth and
// predictions to the incident level first: a detection id counts as found when it fires on ANY event of the
// incident that should trigger it, so an alert on an unlabelled step of the same attack is a hit, not a false
// positive plus a miss. Attribution, clickops and platform metrics stay per event in both modes.
const (
	MatchEvent    = "event"
	MatchIncident = "incident"
)

// MatchModes lists the accepted --match values in documentation order.
var MatchModes = []string{MatchEvent, MatchIncident}

// Prediction is one row of a predictions file.
type Prediction struct {
	EventID     *string `json:"event_id"`
	Attribution *struct {
		Kind  string  `json:"kind"`
		Value *string `json:"value"`
	} `json:"attribution"`
	Clickops        bool     `json:"clickops"`
	Detections      []string `json:"detections"`
	ActorIsPlatform bool     `json:"actor_is_platform"`
}

// ReadTruth reads a labels file.
func ReadTruth(r io.Reader, name string) ([]core.Label, error) {
	var out []core.Label
	err := lines(r, name, func(b []byte) error {
		var l core.Label
		if err := json.Unmarshal(b, &l); err != nil {
			return err
		}
		out = append(out, l)
		return nil
	})
	return out, err
}

// ReadPredictions reads a predictions file.
func ReadPredictions(r io.Reader, name string) ([]Prediction, error) {
	var out []Prediction
	err := lines(r, name, func(b []byte) error {
		var p Prediction
		if err := json.Unmarshal(b, &p); err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

func lines(r io.Reader, name string, fn func([]byte) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	for n := 1; ; n++ {
		b, err := br.ReadBytes('\n')
		if t := strings.TrimSpace(string(b)); t != "" {
			if ferr := fn([]byte(t)); ferr != nil {
				return fmt.Errorf("%s:%d: not valid JSON (%w)", name, n, ferr)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
	}
}

// NA is the text shown for a ratio whose denominator is 0 (nothing to find, nothing claimed). In JSON such a
// ratio is null, and it is left out of the metrics map so a --fail-under gate on it cannot pass silently.
const NA = "n/a"

// ratio returns num/den as a float64, or nil when den is 0: a ratio over nothing is not a score of 1 or 0.
func ratio(num, den int) any {
	if den == 0 {
		return nil
	}
	return float64(num) / float64(den)
}

type prf struct{ tp, fp, fn int }

func (m prf) doc() map[string]any {
	// F1 = 2tp / (2tp + fp + fn): the harmonic mean of precision and recall, and n/a only when all three are 0.
	return map[string]any{"precision": ratio(m.tp, m.tp+m.fp), "recall": ratio(m.tp, m.tp+m.fn),
		"f1": ratio(2*m.tp, 2*m.tp+m.fp+m.fn), "tp": m.tp, "fp": m.fp, "fn": m.fn}
}

// Result is the score document. It is a map so JSON output has sorted keys.
type Result map[string]any

// Score compares predictions with the truth, scoring detections per labelled event.
func Score(truthRows []core.Label, preds []Prediction) Result {
	return ScoreMode(truthRows, preds, MatchEvent)
}

// ScoreMode compares predictions with the truth in the given match mode (MatchEvent or MatchIncident).
func ScoreMode(truthRows []core.Label, preds []Prediction, match string) Result {
	truth := map[string]core.Label{}
	gap, gapTotal := map[string]int{}, 0
	var order []string
	for _, t := range truthRows {
		if t.NoEvent != nil {
			gap[t.NoEvent.Reason]++
			gapTotal++
			continue
		}
		if t.Poison != "" || t.EventID == nil {
			continue
		}
		if _, ok := truth[*t.EventID]; !ok { // a redelivered duplicate shares the original's labels
			truth[*t.EventID] = t
			order = append(order, *t.EventID)
		}
	}
	predBy := map[string]Prediction{}
	double, unknown := 0, 0
	for _, p := range preds {
		if p.EventID == nil {
			unknown++
		} else {
			if _, ok := truth[*p.EventID]; !ok {
				unknown++
			} else if _, seen := predBy[*p.EventID]; seen {
				double++
			} else {
				predBy[*p.EventID] = p
			}
		}
	}

	bandTot, bandOK := map[string]int{}, map[string]int{}
	for _, b := range bands {
		bandTot[b], bandOK[b] = 0, 0
	}
	confusion := map[string]map[string]int{}
	unexplained := 0
	var co prf
	det := map[string]*prf{}
	platformAlerts := 0
	for _, id := range order {
		t := truth[id]
		p, havePred := predBy[id]
		tk, tv, band := none, "", none
		if t.Attribution != nil {
			tk, tv = t.Attribution.Kind, t.Attribution.Value
			if t.Attribution.Confidence != "" {
				band = t.Attribution.Confidence
			}
		}
		pk, pv := none, (*string)(nil)
		if p.Attribution != nil {
			if p.Attribution.Kind != "" {
				pk = p.Attribution.Kind
			}
			pv = p.Attribution.Value
		}
		if confusion[tk] == nil {
			confusion[tk] = map[string]int{}
		}
		confusion[tk][pk]++
		if pk == none {
			unexplained++
		}
		bandTot[band]++
		if pk == tk && (tv == "" || (pv != nil && *pv == tv)) {
			bandOK[band]++
		}

		pc, tc := havePred && p.Clickops, t.Clickops
		switch {
		case pc && tc:
			co.tp++
		case pc:
			co.fp++
		case tc:
			co.fn++
		}

		pd, td := set(p.Detections), set(t.Detections)
		if match != MatchIncident { // incident mode scores detections per incident instead (see below)
			for d := range pd {
				m := det[d]
				if m == nil {
					m = &prf{}
					det[d] = m
				}
				if td[d] {
					m.tp++
				} else {
					m.fp++
				}
			}
			for d := range td {
				m := det[d]
				if m == nil {
					m = &prf{}
					det[d] = m
				}
				if !pd[d] {
					m.fn++
				}
			}
		}
		if t.ActorIsPlatform && (len(pd) > 0 || pc) {
			platformAlerts++
		}
	}

	// Incident aggregation (MatchIncident): truth and predicted detection ids are unioned per incident, so a hit
	// anywhere in the incident counts once, and an alert on a step that carries no detection id is no longer a
	// false positive plus a miss. Alerts on baseline traffic (no incident) stay false positives: firing on
	// ordinary work is noise, in either mode.
	incTotal, incHit := 0, 0
	if match == MatchIncident {
		incTruth := map[string]map[string]bool{}
		incOf := map[string]string{}
		for id := range truth {
			t := truth[id]
			if t.Incident == nil {
				continue
			}
			inc := *t.Incident
			incOf[id] = inc
			s := incTruth[inc]
			if s == nil {
				s = map[string]bool{}
				incTruth[inc] = s
			}
			for d := range set(t.Detections) {
				s[d] = true
			}
		}
		incPred := map[string]map[string]bool{}
		offIncident := map[string]*prf{} // alerts on baseline events, per detection id
		for id, p := range predBy {
			inc, ok := incOf[id]
			if !ok {
				for d := range set(p.Detections) {
					m := offIncident[d]
					if m == nil {
						m = &prf{}
						offIncident[d] = m
					}
					m.fp++
				}
				continue
			}
			s := incPred[inc]
			if s == nil {
				s = map[string]bool{}
				incPred[inc] = s
			}
			for d := range set(p.Detections) {
				s[d] = true
			}
		}
		for inc, td := range incTruth {
			pd := incPred[inc]
			for d := range pd { // alerts inside the incident that it never asks for stay false positives
				if !td[d] {
					im := det[d]
					if im == nil {
						im = &prf{}
						det[d] = im
					}
					im.fp++
				}
			}
			if len(td) == 0 {
				continue // no expected detection in this incident (nothing to catch): not in the recall denominator
			}
			incTotal++
			hit := false
			for d := range td {
				im := det[d]
				if im == nil {
					im = &prf{}
					det[d] = im
				}
				if pd[d] {
					im.tp++
					hit = true
				} else {
					im.fn++
				}
			}
			if hit {
				incHit++
			}
		}
		for d, m := range offIncident {
			im := det[d]
			if im == nil {
				im = &prf{}
				det[d] = im
			}
			im.fp += m.fp
		}
	}

	n := len(order)
	okTotal := 0
	for _, v := range bandOK {
		okTotal += v
	}
	var tot prf
	perDet := map[string]any{}
	for d, m := range det {
		tot.tp += m.tp
		tot.fp += m.fp
		tot.fn += m.fn
		perDet[d] = m.doc()
	}
	byConf := map[string]any{}
	for b, tn := range bandTot {
		if tn > 0 {
			byConf[b] = map[string]any{"accuracy": ratio(bandOK[b], tn), "events": tn}
		}
	}
	conf := map[string]any{}
	for k, row := range confusion {
		r := map[string]any{}
		for kk, v := range row {
			r[kk] = v
		}
		conf[k] = r
	}
	unexpl := 0.0
	if n > 0 {
		unexpl = 100 * float64(unexplained) / float64(n)
	}
	res := Result{
		"match":  match,
		"events": n,
		"attribution": map[string]any{
			"accuracy": ratio(okTotal, n), "accuracy_by_confidence": byConf, "unexplained_pct": unexpl, "confusion": conf,
		},
		"clickops":                  co.doc(),
		"detections":                map[string]any{"micro": tot.doc(), "per_id": perDet},
		"platform_alerts":           platformAlerts,
		"duplicates_double_counted": double,
		"unknown_predictions":       unknown,
		"missing_predictions":       n - len(predBy),
		"visibility_gap":            visibilityGap(gap, gapTotal),
	}
	if match == MatchIncident {
		res["incidents"] = map[string]any{"total": incTotal, "with_detection": incHit, "recall": ratio(incHit, incTotal)}
	}
	res["metrics"], res["metrics_na"] = flatMetrics(res)
	return res
}

// visibilityGap is the report of changes nothing could have seen. The by_reason map lists every known reason, so
// a reason with no changes reads as 0 instead of being absent.
func visibilityGap(byReason map[string]int, total int) map[string]any {
	by := map[string]any{}
	for _, r := range core.NoEventReasons {
		by[r] = byReason[r]
	}
	for r, n := range byReason { // a reason from a newer generator is kept, not dropped
		by[r] = n
	}
	return map[string]any{"total": total, "by_reason": by}
}

func set(s []string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, x := range s {
		m[x] = true
	}
	return m
}

func sub(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

// flatMetrics flattens the result into gateable metrics. A ratio with an empty denominator is not in the map; its
// name is in the returned sorted n/a list instead.
func flatMetrics(r Result) (map[string]float64, []string) {
	m := map[string]float64{}
	na := []string{}
	put := func(name string, v any) {
		if f, ok := v.(float64); ok {
			m[name] = f
		} else {
			na = append(na, name)
		}
	}
	a := sub(r, "attribution")
	put("attribution_accuracy", a["accuracy"])
	put("unexplained_pct", a["unexplained_pct"])
	for b, v := range sub(a, "accuracy_by_confidence") {
		put("attribution_accuracy_"+b, v.(map[string]any)["accuracy"])
	}
	for _, k := range []string{"precision", "recall"} {
		put("clickops_"+k, sub(r, "clickops")[k])
	}
	d := sub(r, "detections")
	for _, k := range []string{"precision", "recall", "f1"} {
		put("detection_"+k, sub(d, "micro")[k])
	}
	if inc, ok := r["incidents"]; ok {
		put("incident_recall", inc.(map[string]any)["recall"])
	}
	for id, v := range sub(d, "per_id") {
		for _, k := range []string{"precision", "recall", "f1"} {
			put("detection_"+k+"."+id, v.(map[string]any)[k])
		}
	}
	for _, k := range LowerIsBetter {
		m[k] = float64(r[k].(int))
	}
	m["visibility_gap"] = float64(sub(r, "visibility_gap")["total"].(int))
	sort.Strings(na)
	return m, na
}

// Gate is a metric=value limit.
type Gate struct {
	Name  string
	Limit float64
}

// ParseGate parses "metric=value".
func ParseGate(s string) (Gate, error) {
	name, val, ok := strings.Cut(s, "=")
	var f float64
	if _, err := fmt.Sscanf(val, "%g", &f); !ok || err != nil || name == "" {
		return Gate{}, fmt.Errorf("expected metric=value, got %q", s)
	}
	return Gate{name, f}, nil
}

// CheckGates returns human-readable failures. Unknown metric names are failures (a typo must not pass), and so is a
// gate on a metric listed in na: a ratio over nothing can neither pass nor fail a threshold.
func CheckGates(metrics map[string]float64, na []string, under, over []Gate) []string {
	var fails []string
	for _, kind := range []string{"under", "over"} {
		gates := under
		if kind == "over" {
			gates = over
		}
		for _, g := range gates {
			v, ok := metrics[g.Name]
			switch {
			case !ok && slices.Contains(na, g.Name):
				fails = append(fails, fmt.Sprintf("%s is n/a (its denominator is 0: nothing to find or nothing predicted), so it cannot be checked against %g", g.Name, g.Limit))
			case !ok:
				fails = append(fails, fmt.Sprintf("unknown metric %q", g.Name))
			case kind == "under" && v < g.Limit:
				fails = append(fails, fmt.Sprintf("%s = %.4g is under %g", g.Name, v, g.Limit))
			case kind == "over" && v > g.Limit:
				fails = append(fails, fmt.Sprintf("%s = %.4g is over %g", g.Name, v, g.Limit))
			}
		}
	}
	return fails
}

// Render prints the human-readable report.
func Render(r Result) string {
	a := sub(r, "attribution")
	var out []string
	add := func(f string, args ...any) { out = append(out, fmt.Sprintf(f, args...)) }
	add("match mode: %s", r["match"])
	add("events scored: %s   missing predictions: %s   unknown predictions: %s", telemetry.Comma(int64(r["events"].(int))),
		telemetry.Comma(int64(r["missing_predictions"].(int))), telemetry.Comma(int64(r["unknown_predictions"].(int))))
	add("")
	add("ATTRIBUTION  accuracy %s   unexplained %.1f%%", f3(a["accuracy"]), a["unexplained_pct"].(float64))
	bc := sub(a, "accuracy_by_confidence")
	for _, b := range sortedKeys(bc) {
		v := bc[b].(map[string]any)
		add("  %-18s %s   (%s events)", b+" confidence", f3(v["accuracy"]), telemetry.Comma(int64(v["events"].(int))))
	}
	conf := sub(a, "confusion")
	kindSet := map[string]bool{}
	for k, row := range conf {
		kindSet[k] = true
		for kk := range row.(map[string]any) {
			kindSet[kk] = true
		}
	}
	kinds := sortedKeys(kindSet)
	w := 8
	for _, k := range kinds {
		w = max(w, len(k))
	}
	w += 2
	add("")
	add("  confusion (rows = truth, columns = predicted)")
	hdr := "  " + strings.Repeat(" ", w)
	for _, k := range kinds {
		hdr += fmt.Sprintf("%*s", w, k)
	}
	add("%s", hdr)
	for _, t := range kinds {
		row, _ := conf[t].(map[string]any)
		line := fmt.Sprintf("  %-*s", w, t)
		for _, k := range kinds {
			v, _ := row[k].(int)
			line += fmt.Sprintf("%*d", w, v)
		}
		add("%s", line)
	}
	c := sub(r, "clickops")
	add("")
	add("CLICKOPS     precision %s   recall %s   (tp %d, fp %d, fn %d)", f3(c["precision"]), f3(c["recall"]), c["tp"], c["fp"], c["fn"])
	add("")
	d := sub(r, "detections")
	type row struct {
		name string
		v    map[string]any
	}
	rows := []row{{"(micro avg)", sub(d, "micro")}}
	pd := sub(d, "per_id")
	for _, id := range sortedKeys(pd) {
		rows = append(rows, row{id, pd[id].(map[string]any)})
	}
	dw := 0
	for _, x := range rows {
		dw = max(dw, len(x.name))
	}
	add("%-*s precision  recall      f1     tp    fp    fn", dw+2, "DETECTIONS")
	for _, x := range rows {
		add("  %-*s  %7s %7s %7s %6d %5d %5d", dw, x.name, f3(x.v["precision"]), f3(x.v["recall"]), f3(x.v["f1"]), x.v["tp"], x.v["fp"], x.v["fn"])
	}
	if inc, ok := r["incidents"]; ok {
		add("")
		add("INCIDENTS    %d of %s incidents had at least one expected detection fire   recall %s   (match mode incident)",
			inc.(map[string]any)["with_detection"].(int), telemetry.Comma(int64(inc.(map[string]any)["total"].(int))), f3(inc.(map[string]any)["recall"]))
	}
	add("")
	if vg := sub(r, "visibility_gap"); vg["total"].(int) > 0 {
		by := sub(vg, "by_reason")
		var parts []string
		for _, k := range sortedKeys(by) {
			parts = append(parts, fmt.Sprintf("%s %d", k, by[k]))
		}
		add("VISIBILITY GAP  %d real changes left no audit record (not misses, not in recall): %s", vg["total"], strings.Join(parts, ", "))
		add("")
	}
	add("alerts on actor_is_platform events: %d   (must be 0)", r["platform_alerts"])
	add("duplicates double-counted:          %d   (must be 0)", r["duplicates_double_counted"])
	return strings.Join(out, "\n")
}

// f3 formats a ratio with three decimals, or NA when it has none.
func f3(v any) string {
	if f, ok := v.(float64); ok {
		return fmt.Sprintf("%.3f", f)
	}
	return NA
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
