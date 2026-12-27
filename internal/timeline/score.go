package timeline

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// rowKey is the row key of the timeline: one entity changed by one source event.
type rowKey struct{ source, id, subject string }

func keyOf(r *core.TimelineRow) rowKey { return rowKey{r.Source, r.SourceEventID, r.Subject} }

// Report is the result of Score. Every count is exact; ratios are nil when their denominator is 0.
type Report struct {
	TruthFormat    string `json:"truth_format"` // the truth rows' truth_format; "1" when they carry none (v0.2.0 and before)
	TruthRows      int    `json:"truth_rows"`
	PredictedRows  int    `json:"predicted_rows"` // rows on events the truth covers (scored)
	UnscoredRows   int    `json:"unscored_rows"`  // rows on events the truth does not cover (routine traffic): not scored
	Matched        int    `json:"matched"`        // predicted rows whose key is a truth row
	Missed         int    `json:"missed"`         // truth rows with no predicted row
	Extra          int    `json:"extra"`          // predicted rows on truth events whose subject the event does not change
	RepeatedRows   int    `json:"repeated_rows"`  // predicted rows after the first with one key (counted in extra)
	ActionErrors   int    `json:"action_errors"`  // matched rows with another action
	WrongMerges    int    `json:"wrong_merges"`   // per predicted entity, the truth entities it holds beyond the first
	WrongSplits    int    `json:"wrong_splits"`   // per truth entity, the predicted entities it is spread over beyond the first
	Incarnations   int    `json:"incarnations"`   // matched rows the truth gives an incarnation
	IncarnationErr int    `json:"incarnation_errors"`
	Befores        int    `json:"befores"`              // changed paths of matched rows whose before is known or unknown in the truth
	BeforeErrors   int    `json:"before_errors"`        // of those: before_known differs, or the path is missing
	BeforeFromErrs int    `json:"before_from_errors"`   // before_known true on both sides, before_from given and not an accepted row
	OpErrors       int    `json:"op_errors"`            // matched paths whose op (set, add, remove; absent is set) differs
	MoreSpecific   int    `json:"paths_more_specific"`  // truth paths the prediction names only by paths under them (code as code/s3Key)
	FlagErrors     int    `json:"flag_errors"`          // per matched row, each flag one side has and the other lacks
	ActorRows      int    `json:"actor_rows"`           // matched rows
	ActorLinked    int    `json:"actor_links_expected"` // matched rows whose truth links the actor to a person
	ActorCorrect   int    `json:"actor_links_correct"`  // of those, linked to that person
	ActorMissing   int    `json:"actor_links_missing"`  // of those, not linked
	ActorWrong     int    `json:"actor_links_wrong"`    // linked to another person, or linked where the truth allows no link
	SelfAsserted   int    `json:"self_asserted_links"`  // linked to the person the truth says must never be linked

	Metrics    map[string]float64 `json:"metrics"`
	MetricsNA  []string           `json:"metrics_na"`
	Merges     []string           `json:"merges,omitempty"` // which truth entities each wrongly merged predicted entity holds
	Splits     []string           `json:"splits,omitempty"` // which predicted entities each split truth entity is spread over
	ByScenario map[string]*Counts `json:"by_scenario"`
}

// Counts are per-story row counts.
type Counts struct {
	Truth   int `json:"truth_rows"`
	Matched int `json:"matched"`
	Errors  int `json:"errors"` // action, incarnation, before and actor errors on the story's matched rows
}

// MetricNames are the names --fail-under and --fail-over accept.
var MetricNames = []string{"row_precision", "row_recall", "row_f1", "action_accuracy", "incarnation_accuracy", "before_accuracy",
	"actor_link_accuracy", "missed", "extra", "action_errors", "wrong_merges", "wrong_splits", "incarnation_errors", "before_errors",
	"before_from_errors", "op_errors", "flag_errors", "actor_links_missing", "actor_links_wrong", "self_asserted_links"}

// sameInstant compares two incarnation ids: equal text, or two times that are the same instant at millisecond
// precision.
//
// a is the truth's id. Format 1 truth named a lifetime that began before the log pre-window; format 2 names it
// unknown-start:<first row time>, so a pre-window truth id accepts any unknown-start prediction.
func sameIncarnation(a, b string) bool {
	if a == b {
		return true
	}
	if a == core.LifetimePreWindow {
		return strings.HasPrefix(b, UnknownStartPrefix)
	}
	pa, pb := strings.HasPrefix(a, UnknownStartPrefix), strings.HasPrefix(b, UnknownStartPrefix)
	if pa != pb {
		return false
	}
	a, b = strings.TrimPrefix(a, UnknownStartPrefix), strings.TrimPrefix(b, UnknownStartPrefix)
	ta, ea := time.Parse(time.RFC3339Nano, a)
	tb, eb := time.Parse(time.RFC3339Nano, b)
	return ea == nil && eb == nil && ta.Truncate(time.Millisecond).Equal(tb.Truncate(time.Millisecond))
}

// majority returns the most frequent key of m, ties broken by the smallest key.
func majority(m map[string]int) string {
	best, n := "", -1
	for _, k := range sortedKeys(m) {
		if m[k] > n {
			best, n = k, m[k]
		}
	}
	return best
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TruthFormatOf names the truth format of rows: the truth_format of the first row that carries one, or "1" when
// none does (SimpleEvents v0.2.0 and before wrote no version).
func TruthFormatOf(rows []core.TimelineRow) string {
	for i := range rows {
		if rows[i].TruthFormat != "" {
			return rows[i].TruthFormat
		}
	}
	return "1"
}

// Score compares predicted rows with truth rows. Truth rows no record shows are left out, since no tool can see
// them: planned facts (Fact) and the state before the window (PreWindow). Predicted rows of either kind are
// left out too, so the truth file still scores perfect against itself.
func Score(truth, preds []core.TimelineRow) Report {
	unseen := func(r core.TimelineRow) bool { return r.Fact != "" || r.PreWindow }
	if slices.ContainsFunc(truth, unseen) {
		truth = slices.DeleteFunc(slices.Clone(truth), unseen)
	}
	if slices.ContainsFunc(preds, unseen) {
		preds = slices.DeleteFunc(slices.Clone(preds), unseen)
	}
	r := Report{TruthFormat: TruthFormatOf(truth), TruthRows: len(truth), ByScenario: map[string]*Counts{}}
	byKey := map[rowKey]*core.TimelineRow{}
	events := map[[2]string]bool{}
	for i := range truth {
		t := &truth[i]
		byKey[keyOf(t)] = t
		events[[2]string{t.Source, t.SourceEventID}] = true
		c := r.ByScenario[t.Scenario]
		if c == nil {
			c = &Counts{}
			r.ByScenario[t.Scenario] = c
		}
		c.Truth++
	}
	// Ties flagged order_ambiguous: any order of their rows is correct, so a before value may come from any of them.
	tie := map[string][]string{} // tie key -> source_event_ids
	tieOf := map[string]string{} // source_event_id -> tie key, for flagged rows
	for i := range truth {
		t := &truth[i]
		if slices.Contains(t.Flags, core.FlagOrderAmbiguous) {
			k := TieKey(t)
			tie[k] = append(tie[k], t.SourceEventID)
			tieOf[t.SourceEventID] = k
		}
	}
	accepted := func(t *core.TimelineRow, tc core.TimelineChanged) []string {
		ok := []string{tc.BeforeFrom}
		if k, isTie := tieOf[tc.BeforeFrom]; isTie {
			ok = append(ok, tie[k]...)
		}
		if k, isTie := tieOf[t.SourceEventID]; isTie {
			for _, id := range tie[k] {
				if id != t.SourceEventID {
					ok = append(ok, id)
				}
			}
			for i := range truth { // what the tie's first row in either order would name
				o := &truth[i]
				if tieOf[o.SourceEventID] == k {
					for _, c := range o.Changed {
						if c.Path == tc.Path && c.BeforeFrom != "" {
							ok = append(ok, c.BeforeFrom)
						}
					}
				}
			}
		}
		return ok
	}
	seen := map[rowKey]bool{}
	type pair struct{ t, p *core.TimelineRow }
	var matched []pair
	for i := range preds {
		p := &preds[i]
		if !events[[2]string{p.Source, p.SourceEventID}] {
			r.UnscoredRows++
			continue
		}
		r.PredictedRows++
		k := keyOf(p)
		t, ok := byKey[k]
		switch {
		case !ok:
			r.Extra++
		case seen[k]:
			r.Extra++
			r.RepeatedRows++
		default:
			seen[k] = true
			matched = append(matched, pair{t, p})
		}
	}
	r.Matched = len(matched)
	r.Missed = r.TruthRows - r.Matched

	// Grouping: which predicted entities each truth entity landed in, and the reverse.
	t2p, p2t := map[string]map[string]int{}, map[string]map[string]int{}
	for _, m := range matched {
		if t2p[m.t.EntityKey] == nil {
			t2p[m.t.EntityKey] = map[string]int{}
		}
		if p2t[m.p.EntityKey] == nil {
			p2t[m.p.EntityKey] = map[string]int{}
		}
		t2p[m.t.EntityKey][m.p.EntityKey]++
		p2t[m.p.EntityKey][m.t.EntityKey]++
	}
	for _, pk := range sortedKeys(p2t) {
		if n := len(p2t[pk]); n > 1 {
			r.WrongMerges += n - 1
			r.Merges = append(r.Merges, fmt.Sprintf("%s holds %s", pk, strings.Join(sortedKeys(p2t[pk]), " + ")))
		}
	}
	for _, tk := range sortedKeys(t2p) {
		if n := len(t2p[tk]); n > 1 {
			r.WrongSplits += n - 1
			r.Splits = append(r.Splits, fmt.Sprintf("%s split into %s", tk, strings.Join(sortedKeys(t2p[tk]), " + ")))
		}
	}
	// keyFor is the predicted key that stands for each truth entity: the one most of its subject rows got. A person
	// who appears only as an actor gets the predicted key most of their actor rows got, unless that key already
	// stands for someone else. Predictions may use any key text: what counts is that one person keeps one key.
	keyFor := map[string]string{}
	taken := map[string]bool{}
	for _, tk := range sortedKeys(t2p) {
		keyFor[tk] = majority(t2p[tk])
		taken[keyFor[tk]] = true
	}
	actorKeys := map[string]map[string]int{}
	for _, m := range matched {
		if tp, pk := m.t.Actor.EntityKey, m.p.Actor.EntityKey; tp != "" && pk != "" {
			if actorKeys[tp] == nil {
				actorKeys[tp] = map[string]int{}
			}
			actorKeys[tp][pk]++
		}
	}
	for _, tp := range sortedKeys(actorKeys) {
		if _, ok := keyFor[tp]; !ok {
			if k := majority(actorKeys[tp]); !taken[k] {
				keyFor[tp], taken[k] = k, true
			}
		}
	}
	// linksTo says whether predicted key pk stands for truth person tp. A person the truth knows no key for is
	// compared as written.
	linksTo := func(pk, tp string) bool {
		if k, ok := keyFor[tp]; ok {
			return pk == k
		}
		return pk == tp
	}

	for _, m := range matched {
		t, p := m.t, m.p
		c := r.ByScenario[t.Scenario]
		c.Matched++
		errs := 0
		if t.Action != p.Action {
			r.ActionErrors++
			errs++
		}
		if t.Incarnation != "" {
			r.Incarnations++
			if !sameIncarnation(t.Incarnation, p.Incarnation) {
				r.IncarnationErr++
				errs++
			}
		}
		for _, tc := range t.Changed {
			if tc.BeforeKnown == nil {
				continue
			}
			r.Befores++
			pcs := predictedPaths(p.Changed, tc.Path)
			if len(pcs) == 0 || slices.ContainsFunc(pcs, func(pc core.TimelineChanged) bool {
				return pc.BeforeKnown == nil || *pc.BeforeKnown != *tc.BeforeKnown
			}) {
				r.BeforeErrors++
				errs++
				continue
			}
			if *tc.BeforeKnown && slices.ContainsFunc(pcs, func(pc core.TimelineChanged) bool {
				return pc.BeforeFrom != "" && !slices.Contains(accepted(t, tc), pc.BeforeFrom)
			}) {
				r.BeforeFromErrs++
				errs++
			}
			// A same-second tie (format 2): a prediction that names candidates must name the same set.
			if !*tc.BeforeKnown && len(tc.BeforeCandidates) > 0 && slices.ContainsFunc(pcs, func(pc core.TimelineChanged) bool {
				return len(pc.BeforeCandidates) > 0 &&
					!slices.Equal(slices.Sorted(slices.Values(pc.BeforeCandidates)), slices.Sorted(slices.Values(tc.BeforeCandidates)))
			}) {
				r.BeforeFromErrs++
				errs++
			}
		}
		for _, tc := range t.Changed {
			pcs := predictedPaths(p.Changed, tc.Path)
			if len(pcs) > 0 && pcs[0].Path != tc.Path {
				r.MoreSpecific++
			}
			if slices.ContainsFunc(pcs, func(pc core.TimelineChanged) bool { return opOf(pc.Op) != opOf(tc.Op) }) {
				r.OpErrors++
				errs++
			}
		}
		for _, f := range []string{core.FlagOrderAmbiguous, core.FlagRecycledIdentity} {
			if slices.Contains(t.Flags, f) != slices.Contains(p.Flags, f) {
				r.FlagErrors++
				errs++
			}
		}
		r.ActorRows++
		pk, tp := p.Actor.EntityKey, t.Actor.EntityKey
		if pk != "" && t.Actor.MustNotLink != "" && linksTo(pk, t.Actor.MustNotLink) {
			r.SelfAsserted++
			errs++
		}
		switch {
		case tp != "" && pk == "":
			r.ActorLinked++
			r.ActorMissing++
			errs++
		case tp != "" && linksTo(pk, tp):
			r.ActorLinked++
			r.ActorCorrect++
		case tp != "":
			r.ActorLinked++
			r.ActorWrong++
			errs++
		case pk != "":
			r.ActorWrong++
			errs++
		}
		c.Errors += errs
	}
	r.metrics()
	return r
}

func (r *Report) metrics() {
	r.Metrics = map[string]float64{}
	r.MetricsNA = []string{}
	ratio := func(name string, num, den int) {
		if den == 0 {
			r.MetricsNA = append(r.MetricsNA, name)
			return
		}
		r.Metrics[name] = float64(num) / float64(den)
	}
	ratio("row_precision", r.Matched, r.PredictedRows)
	ratio("row_recall", r.Matched, r.TruthRows)
	if p, ok := r.Metrics["row_precision"]; ok {
		if rc, ok := r.Metrics["row_recall"]; ok && p+rc > 0 {
			r.Metrics["row_f1"] = 2 * p * rc / (p + rc)
		} else if ok {
			r.Metrics["row_f1"] = 0
		}
	}
	if _, ok := r.Metrics["row_f1"]; !ok {
		r.MetricsNA = append(r.MetricsNA, "row_f1")
	}
	ratio("action_accuracy", r.Matched-r.ActionErrors, r.Matched)
	ratio("incarnation_accuracy", r.Incarnations-r.IncarnationErr, r.Incarnations)
	ratio("before_accuracy", r.Befores-r.BeforeErrors, r.Befores)
	ratio("actor_link_accuracy", r.ActorRows-r.ActorMissing-r.ActorWrong, r.ActorRows)
	for name, v := range map[string]int{"missed": r.Missed, "extra": r.Extra, "action_errors": r.ActionErrors,
		"wrong_merges": r.WrongMerges, "wrong_splits": r.WrongSplits, "incarnation_errors": r.IncarnationErr,
		"before_errors": r.BeforeErrors, "before_from_errors": r.BeforeFromErrs, "op_errors": r.OpErrors, "flag_errors": r.FlagErrors, "actor_links_missing": r.ActorMissing,
		"actor_links_wrong": r.ActorWrong, "self_asserted_links": r.SelfAsserted} {
		r.Metrics[name] = float64(v)
	}
}

// predictedPaths are the predicted paths that stand for truth path want: the path itself when the prediction
// names it, otherwise every path under it (want/...), so a tool that names the changed part more precisely than
// the truth (code/s3Key for code) is not counted wrong. A path above want, or beside it (code2), does not stand
// for it. Each one stands for the truth path on its own: all must agree with it.
//
// A truth row never holds a path and a path under it at once (a call names one level per changed part), so one
// predicted path cannot stand for two truth paths of a row; TestScoreMoreSpecificPaths pins what happens if it did.
func predictedPaths(pcs []core.TimelineChanged, want string) []core.TimelineChanged {
	if want == "" {
		return nil
	}
	if i := slices.IndexFunc(pcs, func(pc core.TimelineChanged) bool { return pc.Path == want }); i >= 0 {
		return pcs[i : i+1]
	}
	var out []core.TimelineChanged
	for _, pc := range pcs {
		if rest, ok := strings.CutPrefix(pc.Path, want+"/"); ok && rest != "" {
			out = append(out, pc)
		}
	}
	return out
}

// opOf is a path's op, absent read as set.
func opOf(op string) string {
	if op == "" {
		return "set"
	}
	return op
}

// Render is the human-readable report.
func Render(r Report) string {
	var b strings.Builder
	f := func(name string) string {
		if v, ok := r.Metrics[name]; ok {
			return fmt.Sprintf("%.3f", v)
		}
		return "n/a"
	}
	fmt.Fprintf(&b, "TIMELINE ROWS (truth format %s)\n", r.TruthFormat)
	fmt.Fprintf(&b, "  truth %d  predicted %d  matched %d  missed %d  extra %d (repeated %d)  unscored %d\n",
		r.TruthRows, r.PredictedRows, r.Matched, r.Missed, r.Extra, r.RepeatedRows, r.UnscoredRows)
	fmt.Fprintf(&b, "  precision %s  recall %s  f1 %s  action accuracy %s (%d errors)\n",
		f("row_precision"), f("row_recall"), f("row_f1"), f("action_accuracy"), r.ActionErrors)
	fmt.Fprintf(&b, "ENTITIES\n")
	fmt.Fprintf(&b, "  wrong merges %d  wrong splits %d\n", r.WrongMerges, r.WrongSplits)
	for _, m := range r.Merges {
		fmt.Fprintf(&b, "    merge: %s\n", m)
	}
	for _, s := range r.Splits {
		fmt.Fprintf(&b, "    split: %s\n", s)
	}
	fmt.Fprintf(&b, "INCARNATIONS\n  %d rows, %d errors, accuracy %s\n", r.Incarnations, r.IncarnationErr, f("incarnation_accuracy"))
	fmt.Fprintf(&b, "BEFORE (known or unknown)\n  %d paths, %d errors, accuracy %s; before_from errors %d\n",
		r.Befores, r.BeforeErrors, f("before_accuracy"), r.BeforeFromErrs)
	fmt.Fprintf(&b, "PATHS AND FLAGS\n  op errors %d  flag errors %d (order_ambiguous, recycled_identity)  paths named more specifically %d\n",
		r.OpErrors, r.FlagErrors, r.MoreSpecific)
	fmt.Fprintf(&b, "ACTORS\n  %d rows: %d links expected, %d correct, %d missing, %d wrong; self-asserted links %d; accuracy %s\n",
		r.ActorRows, r.ActorLinked, r.ActorCorrect, r.ActorMissing, r.ActorWrong, r.SelfAsserted, f("actor_link_accuracy"))
	fmt.Fprintf(&b, "BY STORY\n")
	for _, s := range sortedKeys(r.ByScenario) {
		c := r.ByScenario[s]
		fmt.Fprintf(&b, "  %-36s truth %4d  matched %4d  errors %d\n", s, c.Truth, c.Matched, c.Errors)
	}
	return strings.TrimRight(b.String(), "\n")
}

// Gate is one --fail-under or --fail-over threshold.
type Gate struct {
	Name  string
	Limit float64
}

// CheckGates returns the failed gates in words. An unknown metric fails, so a typo cannot pass, and so does a gate
// on a ratio with nothing to count.
func CheckGates(r Report, under, over []Gate) []string {
	var out []string
	check := func(g Gate, below bool) {
		v, ok := r.Metrics[g.Name]
		switch {
		case !ok && slices.Contains(r.MetricsNA, g.Name):
			out = append(out, fmt.Sprintf("%s is n/a (nothing to count), so it cannot be checked against %g", g.Name, g.Limit))
		case !ok:
			out = append(out, fmt.Sprintf("unknown metric %q; metrics are %s", g.Name, strings.Join(MetricNames, ", ")))
		case below && v < g.Limit:
			out = append(out, fmt.Sprintf("%s = %.4g is under %g", g.Name, v, g.Limit))
		case !below && v > g.Limit:
			out = append(out, fmt.Sprintf("%s = %.4g is over %g", g.Name, v, g.Limit))
		}
	}
	for _, g := range under {
		check(g, true)
	}
	for _, g := range over {
		check(g, false)
	}
	return out
}
