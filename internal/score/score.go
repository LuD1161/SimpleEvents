// Package score scores a module's predictions against the ground-truth labels written by `generate --labels`.
//
// Predictions are JSONL, one object per logical event:
//
//	{"event_id": ..., "attribution": {"kind", "value"?, "confidence"?}, "clickops": bool,
//	 "detections": [ids], "actor_is_platform": bool}
//
// Every field except event_id is optional; an absent field means "the module said nothing" (no attribution, not
// ClickOps, no detections). A module should emit one row per event_id. Several rows for the same id (a SIEM export
// writes one row per alert and event, so an event two rules hit has two rows) are merged into one prediction: the
// union of their detections, clickops or actor_is_platform when any row says so, and the first attribution given.
// The rows after the first are counted as repeated_prediction_rows, which an exactly-once check can gate on.
//
// Poison labels (poison != "") are not logical events and are skipped on the truth side.
//
// Noise labels (noise != "", for example credential_stuffing) are hostile background traffic no scenario plants. An
// alert on one is neither a true nor a false positive: it is counted in detections.neutral_alerts.
//
// NoEvent labels (no_event present, event_id null) are real changes that left no audit record. No module can see
// them, so they are not events to find: they are left out of every metric, misses and recall included, and
// reported apart as visibility_gap, counted by reason.
package score

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
	"github.com/LuD1161/SimpleEvents/internal/ui"
)

var bands = []string{"high", "medium", "low", "none"}

const none = "none"

// MetricNames lists every name a --fail-under or --fail-over gate can check, as `score --json` reports them under
// "metrics". "ID" stands for a detection id; incident_recall exists only with --match incident. A test keeps this
// list equal to what Score produces.
var MetricNames = []string{
	"detection_f1", "detection_precision", "detection_recall",
	"detection_f1.ID", "detection_precision.ID", "detection_recall.ID", "incident_recall",
	"attribution_accuracy", "attribution_accuracy_high", "attribution_accuracy_medium", "attribution_accuracy_low", "attribution_accuracy_none",
	"confidence_accuracy", "confidence_errors", "confidence_unstated",
	"unexplained_pct", "clickops_precision", "clickops_recall",
	"platform_alerts", "repeated_prediction_rows", "unknown_predictions", "missing_predictions", "visibility_gap",
}

// LowerIsBetter lists the metrics gated with --fail-over instead of --fail-under.
var LowerIsBetter = []string{"platform_alerts", "repeated_prediction_rows", "unknown_predictions", "missing_predictions", "confidence_errors", "confidence_unstated"}

// Match modes. MatchIncident (the default) aggregates truth and predictions to the incident level first: a
// detection id counts as found when it fires on ANY event of the incident that should trigger it, so an alert on
// an unlabelled step of the same attack is a hit, not a false positive plus a miss. MatchEvent scores detections
// per labelled event: each event that carries a detection id is one positive, found when the alert is on that
// event or on one of the incident's anchor events for the id (Label.AnchorFor); an alert on any other step of
// the incident is a false positive. Attribution, clickops and platform metrics stay per event in both modes.
const (
	MatchEvent    = "event"
	MatchIncident = "incident"
)

// DefaultMatch is the match mode used when none is given. Incident mode is the default because a correct rule
// often fires on a different step than the labelled one (a correlation or sequence rule fires on the step that
// completes the pattern), and event mode would grade it worse than a naive rule on the labelled step.
const DefaultMatch = MatchIncident

// MatchModes lists the accepted --match values in documentation order, the default first.
var MatchModes = []string{MatchIncident, MatchEvent}

// ResultSchemaVersion is the version of the `score --json` document ("schema_version"). A minor release may add
// keys; renaming or removing a key, or changing its type or meaning, raises it.
const ResultSchemaVersion = 1

// SmallSample is the denominator below which a reported ratio is flagged as noisy: with 3 positives, recall can
// only be 0, 0.33, 0.67 or 1.
const SmallSample = 10

// PredictedAttribution is a prediction's actor: kind, value and confidence band. Kind and value are scored by
// attribution_accuracy; the band (high, medium, low, none) by confidence_accuracy, on events whose actor is right.
type PredictedAttribution struct {
	Kind       string  `json:"kind"`
	Value      *string `json:"value"`
	Confidence string  `json:"confidence"`
}

// Prediction is one row of a predictions file.
type Prediction struct {
	EventID         *string               `json:"event_id"`
	Attribution     *PredictedAttribution `json:"attribution"`
	Clickops        bool                  `json:"clickops"`
	Detections      []string              `json:"detections"`
	ActorIsPlatform bool                  `json:"actor_is_platform"`

	saidClickops bool // the row has a clickops field, true or false
}

// UnmarshalJSON records whether the row has a clickops field at all: `"clickops": false` is a claim, a row
// without the field is not.
func (p *Prediction) UnmarshalJSON(b []byte) error {
	type plain Prediction // no methods, so no recursion
	var v struct {
		plain
		Clickops *bool `json:"clickops"` // shadows plain.Clickops
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*p = Prediction(v.plain)
	p.Clickops = v.Clickops != nil && *v.Clickops
	p.saidClickops = v.Clickops != nil
	return nil
}

// claimsAttribution reports whether the row carries a field the attribution or ClickOps metrics read.
func (p Prediction) claimsAttribution() bool {
	return p.Attribution != nil || p.Clickops || p.saidClickops
}

// NotScored is the reason given when no prediction carries an attribution or clickops field: a detection-only
// file. Attribution and ClickOps ratios are then n/a, not 0, and the report says so in one line.
const NotScored = "no prediction carries an attribution or clickops field"

// ReadTruth reads a labels file.
func ReadTruth(r io.Reader, name string) ([]core.Label, error) {
	var out []core.Label
	other := 0
	err := lines(r, name, func(b []byte) error {
		var l core.Label
		if err := json.Unmarshal(b, &l); err != nil {
			return err
		}
		// Every label row names its scenario ("baseline" for background traffic). A row without one is not a
		// label: an events or predictions file passed as --truth. Such a file yields no labels, which the caller
		// refuses.
		if l.Scenario == "" {
			other++
			return nil
		}
		out = append(out, l)
		return nil
	})
	if err == nil && other > 0 && len(out) > 0 {
		err = fmt.Errorf("%s mixes %d label rows with %d rows that have no \"scenario\" field; a labels file from `generate --labels` has a scenario on every row", name, len(out), other)
	}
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

// lines calls fn for every non-blank line of r. A gzip stream (the .gz labels `generate --labels x.gz` writes)
// is recognised by its magic bytes, whatever the file is called, and a UTF-8 byte order mark at the start (some
// Windows tools write one) is skipped.
func lines(r io.Reader, name string, fn func([]byte) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		defer func() { _ = zr.Close() }()
		br = bufio.NewReaderSize(zr, 1<<20)
	}
	if bom, _ := br.Peek(3); bytes.Equal(bom, []byte("\xef\xbb\xbf")) {
		_, _ = br.Discard(3)
	}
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

// Score compares predictions with the truth, scoring detections per labelled event (MatchEvent).
func Score(truthRows []core.Label, preds []Prediction) Result {
	return ScoreMode(truthRows, preds, MatchEvent)
}

// ScoreMode compares predictions with the truth in the given match mode (MatchEvent or MatchIncident).
func ScoreMode(truthRows []core.Label, preds []Prediction, match string) Result {
	return ScoreOpts(truthRows, preds, Options{Match: match})
}

// Options are the inputs of ScoreOpts besides the truth and the predictions.
type Options struct {
	Match string // MatchIncident (DefaultMatch, used when empty) or MatchEvent
	// Detections, when not empty, restricts detection scoring (per-id rows, micro average, incident recall) to these
	// ids. Attribution, ClickOps and platform alerts are scored as without it.
	Detections []string
}

// keeper returns a function that drops the detection ids outside only from a set, or leaves the set as it is when
// only is empty.
func keeper(only []string) func(map[string]bool) map[string]bool {
	if len(only) == 0 {
		return func(s map[string]bool) map[string]bool { return s }
	}
	allowed := set(only)
	return func(s map[string]bool) map[string]bool {
		out := make(map[string]bool, len(s))
		for d := range s {
			if allowed[d] {
				out[d] = true
			}
		}
		return out
	}
}

// mergePredictions joins the prediction rows of each event_id in the truth into one Prediction: the union of the
// detections in row order, clickops and actor_is_platform when any row sets them, and the first attribution given.
// It returns the merged rows by id, the number of rows after the first for an id (repeated), and the number of rows
// whose event_id is null or not in the truth (unknown).
func mergePredictions(truth map[string]core.Label, preds []Prediction) (predBy map[string]Prediction, repeated, unknown int) {
	predBy = map[string]Prediction{}
	for _, p := range preds {
		if p.EventID == nil {
			unknown++
			continue
		}
		if _, ok := truth[*p.EventID]; !ok {
			unknown++
			continue
		}
		have, seen := predBy[*p.EventID]
		if !seen {
			p.Detections = slices.Clone(p.Detections)
			predBy[*p.EventID] = p
			continue
		}
		repeated++
		for _, d := range p.Detections {
			if !slices.Contains(have.Detections, d) {
				have.Detections = append(have.Detections, d)
			}
		}
		if have.Attribution == nil {
			have.Attribution = p.Attribution
		}
		have.Clickops = have.Clickops || p.Clickops
		have.saidClickops = have.saidClickops || p.saidClickops
		have.ActorIsPlatform = have.ActorIsPlatform || p.ActorIsPlatform
		predBy[*p.EventID] = have
	}
	return predBy, repeated, unknown
}

// ScoreOpts compares predictions with the truth with the given options.
func ScoreOpts(truthRows []core.Label, preds []Prediction, opts Options) Result {
	match := opts.Match
	if match == "" {
		match = DefaultMatch
	}
	keep := keeper(opts.Detections)
	truthIDs := map[string]bool{} // detection ids the truth expects somewhere, after the --detections filter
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
	attributed := false
	for _, p := range preds {
		attributed = attributed || p.claimsAttribution()
	}
	predBy, repeated, unknown := mergePredictions(truth, preds)

	bandTot, bandOK := map[string]int{}, map[string]int{}
	for _, b := range bands {
		bandTot[b], bandOK[b] = 0, 0
	}
	confusion := map[string]map[string]int{}
	// Confidence is scored apart from attribution_accuracy, so that number stays comparable with earlier runs:
	// on each event whose actor is right (kind and value), the predicted band must be the truth's (design-v1 §5
	// sets the band of each attribution rule). A prediction that gives no band is counted as unstated.
	confChecked, confErrors, confUnstated := 0, 0, 0
	confConfusion := map[string]map[string]int{}
	unexplained := 0
	var co prf
	det := map[string]*prf{}
	get := func(d string) *prf {
		m := det[d]
		if m == nil {
			m = &prf{}
			det[d] = m
		}
		return m
	}
	lookFP := map[string]int{} // false positives on planted lookalike events, per detection id
	lookalikes := 0            // truth events that belong to a lookalike sequence
	// Alerts on hostile background noise (Label.Noise, for example credential stuffing): neither true nor false
	// positives, per detection id, and the noise events in the truth.
	neutral, noiseEvents := map[string]int{}, 0
	// Event mode: misses still open per incident and detection, and alerts on the incident's anchor events for
	// the detection that may close them (incident + "\x00" + detection id).
	pending, anchorHits := map[string]int{}, map[string]int{}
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
			switch pc := ""; {
			case p.Attribution != nil && p.Attribution.Confidence != "":
				pc = p.Attribution.Confidence
				confChecked++
				if pc != band {
					confErrors++
				}
				if confConfusion[band] == nil {
					confConfusion[band] = map[string]int{}
				}
				confConfusion[band][pc]++
			default:
				confUnstated++
			}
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
		if t.ActorIsPlatform && (len(pd) > 0 || pc) { // every alert counts here, whatever --detections says
			platformAlerts++
		}
		pd, td = keep(pd), keep(td)
		for d := range td {
			truthIDs[d] = true
		}
		if t.Lookalike != "" {
			lookalikes++
		}
		if t.Noise != "" {
			noiseEvents++
		}
		if match != MatchIncident { // incident mode scores detections per incident instead (see below)
			inc := ""
			if t.Incident != nil {
				inc = *t.Incident
			}
			anchors := keep(set(t.AnchorFor))
			for d := range pd {
				switch {
				case td[d]:
					get(d).tp++
				case inc != "" && anchors[d]:
					anchorHits[inc+"\x00"+d]++ // settled below: closes a miss of d in this incident, never an FP
				case t.Noise != "":
					neutral[d]++ // background noise: neither a hit nor a false positive
				default:
					get(d).fp++
					if t.Lookalike != "" {
						lookFP[d]++
					}
				}
			}
			for d := range td {
				if pd[d] {
					continue
				}
				if inc != "" {
					pending[inc+"\x00"+d]++
				} else {
					get(d).fn++
				}
			}
		}
	}
	// Each alert on an anchor event closes one open miss of the same detection in the same incident; anchor
	// alerts beyond that are neither hits nor false positives, so positives stay one per labelled event.
	for k, n := range pending {
		_, d, _ := strings.Cut(k, "\x00")
		fill := min(n, anchorHits[k])
		get(d).tp += fill
		get(d).fn += n - fill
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
			for d := range keep(set(t.Detections)) {
				s[d] = true
			}
		}
		incPred := map[string]map[string]bool{}
		offIncident := map[string]*prf{} // alerts on baseline events, per detection id
		for id, p := range predBy {
			inc, ok := incOf[id]
			if !ok {
				for d := range keep(set(p.Detections)) {
					if truth[id].Noise != "" {
						neutral[d]++ // background noise: neither a hit nor a false positive
						continue
					}
					m := offIncident[d]
					if m == nil {
						m = &prf{}
						offIncident[d] = m
					}
					m.fp++
					if truth[id].Lookalike != "" {
						lookFP[d]++
					}
				}
				continue
			}
			s := incPred[inc]
			if s == nil {
				s = map[string]bool{}
				incPred[inc] = s
			}
			for d := range keep(set(p.Detections)) {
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
	for _, m := range det {
		tot.tp += m.tp
		tot.fp += m.fp
		tot.fn += m.fn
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
	cc := map[string]any{}
	for b, row := range confConfusion {
		m := map[string]any{}
		for pb, v := range row {
			m[pb] = v
		}
		cc[b] = m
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
			"confidence": map[string]any{"checked": confChecked, "errors": confErrors, "unstated": confUnstated,
				"accuracy": ratio(confChecked-confErrors, confChecked), "confusion": cc},
		},
		"clickops":                 co.doc(),
		"detections":               detectionsDoc(tot, det, truthIDs, opts.Detections, lookFP, lookalikes, neutral, noiseEvents),
		"schema_version":           ResultSchemaVersion,
		"platform_alerts":          platformAlerts,
		"repeated_prediction_rows": repeated,
		"unknown_predictions":      unknown,
		"missing_predictions":      n - len(predBy),
		"visibility_gap":           visibilityGap(gap, gapTotal),
	}
	if match == MatchIncident {
		res["incidents"] = map[string]any{"total": incTotal, "with_detection": incHit, "recall": ratio(incHit, incTotal)}
	}
	// An empty file (--allow-empty-predictions) is not detection-only: it said nothing at all, so every event
	// stays a missing prediction and attribution is scored as such.
	if !attributed && len(preds) > 0 {
		// Every key stays, so scripts keep working; the ratios become null (n/a), as for an empty denominator.
		a := res["attribution"].(map[string]any)
		a["accuracy"], a["unexplained_pct"] = nil, nil
		sub(a, "confidence")["accuracy"] = nil
		for _, v := range byConf {
			v.(map[string]any)["accuracy"] = nil
		}
		c := res["clickops"].(map[string]any)
		c["precision"], c["recall"], c["f1"] = nil, nil, nil
		res["attribution_not_scored"] = NotScored
	}
	res["metrics"], res["metrics_na"] = flatMetrics(res)
	res["small_denominators"] = smallDenominators(res)
	return res
}

// detectionsDoc is the "detections" part of the result: the micro average, the per-id rows, the --detections
// filter (null when absent), how many detection ids the truth expects, and which of those no prediction names.
// Those last two explain a low micro average: an id nobody wrote a rule for still counts all its misses.
func detectionsDoc(tot prf, det map[string]*prf, truthIDs map[string]bool, only []string, lookFP map[string]int, lookalikes int,
	neutral map[string]int, noiseEvents int) map[string]any {
	perDet := map[string]any{}
	for d, m := range det {
		perDet[d] = m.doc()
	}
	silent := []string{}
	for _, d := range sortedKeys(truthIDs) {
		if m := det[d]; m == nil || m.tp+m.fp == 0 {
			silent = append(silent, d)
		}
	}
	var filter any // null in JSON when no filter is given
	if len(only) > 0 {
		f := slices.Clone(only)
		sort.Strings(f)
		filter = f
	}
	byID, lookTotal := map[string]any{}, 0
	for d, n := range lookFP {
		byID[d] = n
		lookTotal += n
	}
	neutralByID, neutralTotal := map[string]any{}, 0
	for d, n := range neutral {
		neutralByID[d] = n
		neutralTotal += n
	}
	return map[string]any{"micro": tot.doc(), "per_id": perDet, "filter": filter,
		"truth_ids": len(truthIDs), "truth_ids_without_predictions": silent,
		"lookalike_false_positives": map[string]any{"total": lookTotal, "by_id": byID, "lookalike_events": lookalikes},
		"neutral_alerts":            map[string]any{"total": neutralTotal, "by_id": neutralByID, "noise_events": noiseEvents}}
}

// smallDenominators maps every reported detection ratio whose denominator is above 0 but under SmallSample to
// that denominator: the positives (tp + fn) for recall and F1, the alerts (tp + fp) for precision, the incidents
// for incident_recall. Such ratios move in large steps, so a gate on them is mostly noise.
func smallDenominators(r Result) map[string]int {
	out := map[string]int{}
	put := func(name string, den int) {
		if den > 0 && den < SmallSample {
			out[name] = den
		}
	}
	both := func(suffix string, v map[string]any) {
		tp, fp, fn := v["tp"].(int), v["fp"].(int), v["fn"].(int)
		put("detection_recall"+suffix, tp+fn)
		put("detection_f1"+suffix, tp+fn)
		put("detection_precision"+suffix, tp+fp)
	}
	d := sub(r, "detections")
	both("", sub(d, "micro"))
	for id, v := range sub(d, "per_id") {
		both("."+id, v.(map[string]any))
	}
	if inc, ok := r["incidents"]; ok {
		put("incident_recall", inc.(map[string]any)["total"].(int))
	}
	return out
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
	put("confidence_accuracy", sub(a, "confidence")["accuracy"])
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
		if v, ok := r[k].(int); ok {
			m[k] = float64(v)
		}
	}
	m["confidence_errors"] = float64(sub(a, "confidence")["errors"].(int))
	// right actors with no band: reported beside confidence_accuracy, which only checks stated bands, so a tool
	// that leaves the band out cannot look accurate by saying less
	m["confidence_unstated"] = float64(sub(a, "confidence")["unstated"].(int))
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
	if !ok || strings.TrimSpace(name) == "" {
		return Gate{}, fmt.Errorf("expected METRIC=VALUE, got %q", s)
	}
	if strings.Contains(val, ",") {
		return Gate{}, fmt.Errorf("one gate per flag: repeat the flag for each metric instead of joining them with commas (%q)", s)
	}
	// The whole value must be a finite number: a NaN gate could never fail, and trailing text is a typo.
	f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || strings.Contains(val, "_") {
		return Gate{}, fmt.Errorf("%s: value %q is not a finite number", name, val)
	}
	return Gate{strings.TrimSpace(name), f}, nil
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
				fails = append(fails, fmt.Sprintf("unknown metric %q; metrics are %s (ID is a detection id)", g.Name, strings.Join(MetricNames, ", ")))
			case kind == "under" && v < g.Limit:
				fails = append(fails, fmt.Sprintf("%s = %.4g is under %g", g.Name, v, g.Limit))
			case kind == "over" && v > g.Limit:
				fails = append(fails, fmt.Sprintf("%s = %.4g is over %g", g.Name, v, g.Limit))
			}
		}
	}
	return fails
}

// Render prints the human-readable report, unstyled and unwrapped.
func Render(r Result) string { return RenderStyled(r, ui.Plain, nil, nil) }

// RenderStyled prints the report for a person: section titles bold, column headers and notes dim, notes wrapped to
// st.Width. A metric with a gate (under or over) is green when it passes and red when it fails; a metric resting on
// a small sample is yellow, because neither verdict can be trusted. With st.Color false only the colour goes.
func RenderStyled(r Result, st ui.Style, under, over []Gate) string {
	rp := &report{st: st, r: r, gates: gateVerdicts(r, under, over)}
	a := sub(r, "attribution")
	rp.add("%s %s   %s %s   %s %s", st.Dim("match mode:"), r["match"], st.Dim("events scored:"), telemetry.Comma(int64(r["events"].(int))),
		st.Dim("unknown predictions:"), rp.mustBeZero(r["unknown_predictions"].(int)))
	if _, ok := r["attribution_not_scored"].(string); !ok {
		rp.out[len(rp.out)-1] += fmt.Sprintf("   %s %s", st.Dim("missing predictions:"), telemetry.Comma(int64(r["missing_predictions"].(int))))
	}
	if reason, ok := r["attribution_not_scored"].(string); ok {
		rp.add("")
		rp.wrapped(st.Bold("ATTRIBUTION")+"  ", fmt.Sprintf("not scored: %s, so attribution, ClickOps and missing predictions are left out", reason))
		rp.add("")
		rp.detections()
		return rp.String()
	}
	rp.add("")
	rp.add("%s  accuracy %s   unexplained %.1f%%", st.Bold("ATTRIBUTION"), rp.metric("attribution_accuracy", a["accuracy"]), a["unexplained_pct"].(float64))
	bc := sub(a, "accuracy_by_confidence")
	for _, b := range sortedKeys(bc) {
		v := bc[b].(map[string]any)
		rp.add("  %s %s   (%s events)", ui.PadRight(b+" confidence", 18), rp.metric("attribution_accuracy_"+b, v["accuracy"]), telemetry.Comma(int64(v["events"].(int))))
	}
	cf := sub(a, "confidence")
	rp.add("  %s %s   (%s errors of %s right actors with a band; %s with none)", ui.PadRight("band right", 18), rp.metric("confidence_accuracy", cf["accuracy"]),
		telemetry.Comma(int64(cf["errors"].(int))), telemetry.Comma(int64(cf["checked"].(int))), telemetry.Comma(int64(cf["unstated"].(int))))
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
	rp.add("")
	rp.add("  confusion (rows = truth, columns = predicted)")
	hdr := "  " + strings.Repeat(" ", w)
	for _, k := range kinds {
		hdr += fmt.Sprintf("%*s", w, k)
	}
	rp.add("%s", st.Dim(hdr))
	for _, t := range kinds {
		row, _ := conf[t].(map[string]any)
		line := fmt.Sprintf("  %-*s", w, t)
		for _, k := range kinds {
			v, _ := row[k].(int)
			cell := fmt.Sprintf("%*d", w, v)
			if k == t && v > 0 {
				cell = st.Bold(cell)
			}
			line += cell
		}
		rp.add("%s", line)
	}
	c := sub(r, "clickops")
	rp.add("")
	rp.add("%s     precision %s   recall %s   (tp %d, fp %d, fn %d)", st.Bold("CLICKOPS"), rp.metric("clickops_precision", c["precision"]),
		rp.metric("clickops_recall", c["recall"]), c["tp"], c["fp"], c["fn"])
	rp.add("")
	rp.detections()
	return rp.String()
}

// report collects the lines of a rendered report and the notes that go after its tables.
type report struct {
	st    ui.Style
	r     Result
	gates map[string]bool // metric name: true when its gate passes
	out   []string
	notes []string
}

func (rp *report) add(f string, args ...any) { rp.out = append(rp.out, fmt.Sprintf(f, args...)) }

// wrapped adds text after head, wrapped to the width with later lines indented under the text's start.
func (rp *report) wrapped(head, text string) {
	indent := ui.VisibleLen(head)
	width := 0
	if rp.st.Width > 0 {
		width = max(rp.st.Width-indent, 30)
	}
	for i, ln := range ui.Wrap(text, width) {
		if i == 0 {
			rp.out = append(rp.out, head+ln)
		} else {
			rp.out = append(rp.out, strings.Repeat(" ", indent)+ln)
		}
	}
}

// note queues a sentence of context for after the tables: dim, and wrapped with a hanging indent.
func (rp *report) note(f string, args ...any) { rp.notes = append(rp.notes, fmt.Sprintf(f, args...)) }

func (rp *report) String() string {
	out := rp.out
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	if len(rp.notes) > 0 {
		out = append(out, "")
	}
	for _, n := range rp.notes {
		for i, ln := range ui.Wrap(n, rp.st.Width-6) {
			if i == 0 {
				out = append(out, rp.st.Dim("note: "+ln))
			} else {
				out = append(out, rp.st.Dim("      "+ln))
			}
		}
	}
	return strings.Join(out, "\n")
}

// metric formats a ratio by its meaning: green or red against its gate, yellow on a small sample, else plain.
func (rp *report) metric(name string, v any) string {
	s := f3(v)
	if pass, gated := rp.gates[name]; gated {
		if pass {
			return rp.st.Green(s)
		}
		return rp.st.Red(s)
	}
	if small, _ := rp.r["small_denominators"].(map[string]int); small != nil {
		if _, ok := small[name]; ok && s != NA {
			return rp.st.Yellow(s)
		}
	}
	return s
}

// mustBeZero formats a count that should be 0: green when it is, red when it is not.
func (rp *report) mustBeZero(n int) string {
	s := telemetry.Comma(int64(n))
	if n == 0 {
		return rp.st.Green(s)
	}
	return rp.st.Red(s)
}

// gateVerdicts maps each gated metric to whether it passes. A gate on a metric that is n/a or unknown is left out:
// CheckGates reports it.
func gateVerdicts(r Result, under, over []Gate) map[string]bool {
	m := map[string]bool{}
	metrics, _ := r["metrics"].(map[string]float64)
	verdict := func(name string, pass bool) {
		if prev, ok := m[name]; ok {
			pass = pass && prev // two gates on one metric: it passes only if both do
		}
		m[name] = pass
	}
	for _, g := range under {
		if v, ok := metrics[g.Name]; ok {
			verdict(g.Name, v >= g.Limit)
		}
	}
	for _, g := range over {
		if v, ok := metrics[g.Name]; ok {
			verdict(g.Name, v <= g.Limit)
		}
	}
	return m
}

// detections adds the detections table and everything after it.
func (rp *report) detections() {
	st, r := rp.st, rp.r
	d := sub(r, "detections")
	type row struct {
		name, metric string // metric: the prefix suffix of the metric names, "" for the micro average
		v            map[string]any
	}
	rows := []row{{"(micro avg)", "", sub(d, "micro")}}
	pd := sub(d, "per_id")
	for _, id := range sortedKeys(pd) {
		rows = append(rows, row{id, "." + id, pd[id].(map[string]any)})
	}
	dw := len("DETECTION ID")
	for _, x := range rows {
		dw = max(dw, len(x.name))
	}
	rp.add("%s", st.Bold("DETECTIONS"))
	rp.add("%s", st.Dim(fmt.Sprintf("  %-*s  %9s  %6s  %5s  %4s  %4s  %4s", dw, "DETECTION ID", "PRECISION", "RECALL", "F1", "TP", "FP", "FN")))
	for _, x := range rows {
		name := x.name
		if x.metric == "" {
			name = st.Dim(name)
		}
		rp.add("  %s  %s  %s  %s  %4d  %4d  %4d", ui.PadRight(name, dw),
			ui.PadLeft(rp.metric("detection_precision"+x.metric, x.v["precision"]), 9),
			ui.PadLeft(rp.metric("detection_recall"+x.metric, x.v["recall"]), 6),
			ui.PadLeft(rp.metric("detection_f1"+x.metric, x.v["f1"]), 5), x.v["tp"], x.v["fp"], x.v["fn"])
	}
	if silent, _ := d["truth_ids_without_predictions"].([]string); len(silent) > 0 {
		n, _ := d["truth_ids"].(int)
		ids := fmt.Sprintf("all %d detection ids", n)
		if n == 1 {
			ids = "the 1 detection id"
		}
		if d["filter"] != nil {
			rp.note("micro avg covers %s given with --detections; ids with no prediction count as misses.", strings.TrimPrefix(ids, "all "))
		} else {
			rp.note("micro avg covers %s in the truth file; ids with no prediction count as misses. Use --detections to score only some.", ids)
		}
	}
	// Notes only say something when there is something to say: no lookalike line without false positives, no noise
	// line without alerts on noise.
	if lf, ok := d["lookalike_false_positives"].(map[string]any); ok && lf["lookalike_events"].(int) > 0 && sub(d, "micro")["fp"].(int) > 0 {
		fp := sub(d, "micro")["fp"].(int)
		rp.note("FPs on lookalikes: %d of %d false positives were on planted benign lookalikes (%s lookalike events in the truth)",
			lf["total"].(int), fp, telemetry.Comma(int64(lf["lookalike_events"].(int))))
	}
	if na, ok := d["neutral_alerts"].(map[string]any); ok && na["noise_events"].(int) > 0 && na["total"].(int) > 0 {
		rp.note("alerts on background noise: %d, neither true nor false positives (%s noise events in the truth, such as credential stuffing)",
			na["total"].(int), telemetry.Comma(int64(na["noise_events"].(int))))
	}
	if small, _ := r["small_denominators"].(map[string]int); len(small) > 0 {
		rp.note("small samples: %s", smallNote(small))
	}
	if inc, ok := r["incidents"]; ok {
		im := inc.(map[string]any)
		rp.add("")
		rp.add("%s    %d of %s incidents had at least one expected detection fire   recall %s", st.Bold("INCIDENTS"),
			im["with_detection"].(int), telemetry.Comma(int64(im["total"].(int))), rp.metric("incident_recall", im["recall"]))
	}
	rp.add("")
	if vg := sub(r, "visibility_gap"); vg["total"].(int) > 0 {
		by := sub(vg, "by_reason")
		var parts []string
		for _, k := range sortedKeys(by) {
			parts = append(parts, fmt.Sprintf("%s %d", k, by[k]))
		}
		rp.wrapped(st.Bold("VISIBILITY GAP")+"  ", fmt.Sprintf("%d real changes left no audit record (not misses, not in recall): %s", vg["total"], strings.Join(parts, ", ")))
		rp.add("")
	}
	rp.add("alerts on actor_is_platform events:  %s   %s", rp.mustBeZero(r["platform_alerts"].(int)), st.Dim("(must be 0)"))
	rp.add("repeated rows for one event_id:      %d   %s", r["repeated_prediction_rows"], st.Dim("(merged: detections joined, first attribution kept)"))
}

// GateLines are the gate verdicts for a person, one line each and in the order given: a check mark and the metric
// with its value and limit, green when it passes and red when it fails, or the reason it could not be checked.
func GateLines(r Result, under, over []Gate, st ui.Style) []string {
	metrics, _ := r["metrics"].(map[string]float64)
	var out []string
	line := func(g Gate, op string, pass bool) {
		v, ok := metrics[g.Name]
		switch {
		case !ok:
			// CheckGates words the reason (n/a or unknown); the line only marks the gate as failed.
			out = append(out, st.Red(fmt.Sprintf("FAIL  %s cannot be checked against %g", g.Name, g.Limit)))
		case pass:
			out = append(out, st.Green(fmt.Sprintf("pass  %s %.3f %s %g", g.Name, v, op, g.Limit)))
		default:
			out = append(out, st.BoldRed(fmt.Sprintf("FAIL  %s %.3f, want %s %g", g.Name, v, op, g.Limit)))
		}
	}
	for _, g := range under {
		line(g, ">=", metrics[g.Name] >= g.Limit)
	}
	for _, g := range over {
		line(g, "<=", metrics[g.Name] <= g.Limit)
	}
	return out
}

// smallNote summarises the ratios with small denominators in one sentence.
func smallNote(small map[string]int) string {
	lo := SmallSample
	ids := map[string]bool{}
	for name, den := range small {
		lo = min(lo, den)
		if _, id, ok := strings.Cut(name, "."); ok {
			ids[id] = true
		}
	}
	what := fmt.Sprintf("%d reported ratios", len(small))
	switch {
	case len(ids) == 1:
		what = "ratios of 1 detection id"
	case len(ids) > 1:
		what = fmt.Sprintf("ratios of %d detection ids", len(ids))
	}
	return fmt.Sprintf("%s rest on fewer than %d events or incidents (as few as %d), so one event moves them by %.2f or more. Raise --per-scenario (30 or more) or score several seeds before gating on them.",
		what, SmallSample, lo, 1/float64(lo))
}

// UnknownDetection is a detection id that predictions name but no truth label carries, with the number of
// prediction rows that name it.
type UnknownDetection struct {
	Name string
	Rows int
}

// UnknownDetections lists the detection ids in preds that never appear in the truth labels, most rows first, and
// the sorted ids the truth does carry. Such an id can only score as false positives, and the detection it was
// meant to be as misses, so the caller warns about it; the scores themselves are unchanged.
func UnknownDetections(truthRows []core.Label, preds []Prediction) ([]UnknownDetection, []string) {
	known := map[string]bool{}
	for _, t := range truthRows {
		for _, d := range t.Detections {
			known[d] = true
		}
	}
	rows := map[string]int{}
	for _, p := range preds {
		for d := range set(p.Detections) {
			if !known[d] {
				rows[d]++
			}
		}
	}
	out := make([]UnknownDetection, 0, len(rows))
	for d, n := range rows {
		out = append(out, UnknownDetection{d, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rows != out[j].Rows {
			return out[i].Rows > out[j].Rows
		}
		return out[i].Name < out[j].Name
	})
	return out, sortedKeys(known)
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
