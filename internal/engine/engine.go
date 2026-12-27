// Package engine mixes baseline traffic with scenario incidents and yields events in delivery order.
//
// Delivery order is event time, except for events deliberately delivered late or twice (both are normal for
// CloudTrail and audit-log pipelines, and consumers must cope with them). Memory stays flat in stream mode;
// backfill mode holds one float per baseline event for sorting.
package engine

import (
	"container/heap"
	"fmt"
	"iter"
	"math"
	"sort"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/noevent"
	"github.com/LuD1161/SimpleEvents/internal/timeline"
)

// Plan says what to generate.
type Plan struct {
	Count         int             // total events, scenario events included
	Start, End    float64         // window, epoch seconds
	Mix           []core.Weighted // source names and weights, in command-line order
	Scenarios     []string        // scenario names
	PerScenario   int
	DuplicateRate float64
	LateRate      float64
	Rate          float64 // events per second for stream mode; 0 = backfill
	Profile       string  // steady | spiky | outage (delivery timing only; labels unchanged)
	OutageMinutes float64
	// NoEventRate adds label-only NoEvent changes: about NoEventRate per emitted event (0 = none). They draw from
	// their own RNG stream, so every emitted event is identical whatever the rate.
	NoEventRate float64
	// Timeline, when set, receives the timeline truth of the planted change stories (docs/timeline-truth.md) once
	// the incidents are placed. It reads the placed events only, so the output is the same with or without it.
	Timeline *[]core.TimelineRow
	// Named says the scenarios were named on the command line: an incident whose window is too short for its
	// MinScale then fails the run instead of being left out with a warning.
	Named bool
	// StrictSubjects, with Named, also fails the run when an incident finds no free subject. Without it such an
	// incident is left out with a warning and counted in Report, as under --scenarios all.
	StrictSubjects bool
	// Lenient names scenarios whose incidents are left out with a warning even when Named is set (scenario files:
	// a file's binds may find fewer free subjects than --per-scenario asks for).
	Lenient map[string]bool
	// Report, when set, receives what placement did: incidents planted and left out.
	Report *Placement
}

// Profiles lists the valid Plan.Profile values.
var Profiles = []string{"steady", "spiky", "outage"}

type item struct {
	due float64
	seq int
	ev  *core.Ev
}

type pq []item

func (q pq) Len() int { return len(q) }
func (q pq) Less(i, j int) bool {
	if q[i].due != q[j].due {
		return q[i].due < q[j].due
	}
	return q[i].seq < q[j].seq
}
func (q pq) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *pq) Push(x any)   { *q = append(*q, x.(item)) }
func (q *pq) Pop() any {
	old := *q
	n := len(old)
	x := old[n-1]
	old[n-1] = item{}
	*q = old[:n-1]
	return x
}

type burst struct{ b0, b1, factor float64 }

func spikyStreamTimes(c *core.Ctx, n int, p Plan) iter.Seq[float64] {
	return func(yield func(float64) bool) {
		step := 1.0 / p.Rate
		span := float64(p.Count) * step
		var bursts []burst
		for i, k := 0, c.Range(3, 5); i < k; i++ {
			b0 := p.Start + c.Float()*span*0.95
			bursts = append(bursts, burst{b0, b0 + c.Uniform(60, 600), c.Uniform(10, 50)})
		}
		t := p.Start
		for i := 0; i < n; i++ {
			if !yield(t) {
				return
			}
			mult := 1.0
			for _, b := range bursts {
				if b.b0 <= t && t <= b.b1 {
					mult = b.factor
					break
				}
			}
			t += step / mult
		}
	}
}

// maxRedraws bounds how often one baseline slot is drawn again after a call that left no record.
const maxRedraws = 16

// minPeak is the peak activity below which backfill times are scaled to the window's peak (see baselineTimes).
const minPeak = 0.05

func baselineTimes(c *core.Ctx, n int, p Plan) iter.Seq[float64] {
	if p.Rate > 0 {
		if p.Profile == "spiky" {
			return spikyStreamTimes(c, n, p)
		}
		return func(yield func(float64) bool) {
			step := 1.0 / p.Rate
			for i := 0; i < n; i++ {
				if !yield(p.Start + float64(i)*step) {
					return
				}
			}
		}
	}
	return func(yield func(float64) bool) {
		span := p.End - p.Start
		out := make([]float64, 0, n)
		// Rejection sampling: times when more people are in their local working hours are busier. A window where
		// nobody is active at all (peak 0) gets uniform times instead of a loop that never ends, and a nearly idle
		// one (peak under minPeak, over 20 draws per event) is scaled to its peak. Above that the acceptance is
		// the activity itself, so ordinary windows keep their exact output.
		scale := c.World.ActivityPeak(p.Start, p.End)
		if scale >= minPeak {
			scale = 1
		}
		for len(out) < n {
			t := p.Start + c.Float()*span
			if scale <= 0 || c.Float()*scale < c.World.Activity(t) {
				out = append(out, t)
			}
		}
		sort.Float64s(out)
		if p.Profile == "spiky" && len(out) > 0 {
			// Move ~45% of the events into 3-5 short burst windows (10-50x density), like real workday pile-ups.
			var bursts [][2]float64
			for i, k := 0, c.Range(3, 5); i < k; i++ {
				b0 := p.Start + c.Float()*span*0.95
				bursts = append(bursts, [2]float64{b0, b0 + c.Uniform(60, 600)})
			}
			for _, i := range c.RNG.Perm(len(out))[:int(float64(len(out))*0.45)] {
				b := core.Pick(c, bursts)
				out[i] = b[0] + c.Float()*(b[1]-b[0])
			}
			sort.Float64s(out)
		}
		for _, t := range out {
			if !yield(t) {
				return
			}
		}
	}
}

// retime moves an incident event, keeping every timestamp inside the record consistent.
func retime(reg *core.Registry, e *core.Ev, ts float64) {
	delta := ts - e.TS
	e.TS = ts
	if src, ok := reg.ByKind(e.Source); ok {
		src.Retime(e, ts, delta)
	}
}

// CountTooSmallError reports a plan whose planted scenario events alone exceed its event count.
type CountTooSmallError struct {
	Count, ScenarioEvents, PerScenario, Scenarios int
}

func (e *CountTooSmallError) Error() string {
	return fmt.Sprintf("--count %d is smaller than the %d scenario events (%d scenarios, --per-scenario %d); raise -n to at least %d, lower --per-scenario or choose fewer --scenarios",
		e.Count, e.ScenarioEvents, e.Scenarios, e.PerScenario, e.ScenarioEvents)
}

// Generate returns the events of plan in delivery order as (delivery time, event) pairs: plan.Count events plus
// any duplicates. Incidents are placed before iteration starts, so a plan that cannot fit fails here.
func Generate(reg *core.Registry, c *core.Ctx, p Plan) (iter.Seq2[float64, *core.Ev], error) {
	if p.OutageMinutes == 0 {
		p.OutageMinutes = 10
	}
	c.Start, c.End = p.Start, p.End // clock-driven planners count what they plan inside the window
	if len(p.Mix) == 0 {
		return nil, fmt.Errorf("no sources in the mix")
	}
	srcs := make([]core.Source, len(p.Mix))
	weights := make([]float64, len(p.Mix))
	total := 0.0
	for i, m := range p.Mix {
		s, ok := reg.ByName(m.Name)
		if !ok {
			return nil, fmt.Errorf("unknown source %q; choose from %v", m.Name, reg.Names())
		}
		srcs[i] = s
		total += m.Weight
		weights[i] = total
	}
	if total <= 0 {
		return nil, fmt.Errorf("source weights must add up to more than zero")
	}

	span := p.End - p.Start
	h := &pq{}
	seq := 0
	// Late delivery is 1-15 minutes, scaled down to at most 5% of the span for short windows. That scaling alone
	// does not keep a stream on time (a late event near the end lands up to 5% past it), so in stream mode
	// (Rate > 0) deliver also clamps every delivery to End and the run finishes at count/rate. Backfill is not
	// paced and keeps its delivery times unclamped.
	lateHi := math.Min(900, span*0.05)
	lateLo := math.Min(60, lateHi/2)
	// Outage profile: no deliveries during the outage window; the backlog floods out right after it, compressed
	// into ~20% of the outage duration (delivery time only: event times are untouched).
	var o0, o1 float64
	outage := p.Profile == "outage"
	if outage {
		o0 = p.Start + span*0.2 + c.Float()*span*0.5
		o1 = math.Min(o0+p.OutageMinutes*60, p.End-math.Max(1, span*0.02))
	}
	catchupN, catchupGap, haveGap := 0, 0.0, false

	// deliver queues e for delivery at due. In stream mode nothing is delivered after End: clamped events arrive
	// together at End. Event times and labels (late, duplicate) are untouched.
	deliver := func(due float64, e *core.Ev) {
		if p.Rate > 0 && due > p.End {
			due = p.End
		}
		heap.Push(h, item{due, seq, e})
		seq++
	}
	push := func(e *core.Ev) {
		due := e.TS
		if p.LateRate > 0 && c.Float() < p.LateRate {
			due += c.Uniform(lateLo, lateHi)
			e.Label.DeliveredLate = true
		}
		if outage && o0 <= due && due < o1 {
			if !haveGap {
				est := float64(p.Count) * ((o1 - o0) / math.Max(span, 1e-9))
				if p.Rate > 0 {
					est += (o1 - o0) * p.Rate
				}
				catchupGap, haveGap = (o1-o0)*0.2/math.Max(1, est), true
			}
			due = o1 + float64(catchupN)*catchupGap
			catchupN++
		}
		deliver(due, e)
		// Ground truth must match delivery: clamping can leave a late event with less than the minimum delay (down to
		// none), and then it was not late. Cleared before the duplicate copy is taken, so the copy agrees.
		if e.Label.DeliveredLate && p.Rate > 0 && due > p.End && p.End-e.TS < lateLo {
			e.Label.DeliveredLate = false
		}
		if p.DuplicateRate > 0 && c.Float() < p.DuplicateRate {
			dup := *e
			dup.Label.Duplicate = true
			// Re-delivery lands shortly after (up to 5% of the span for short windows); stream mode clamps it to End.
			after := c.Uniform(0, math.Min(120, math.Max(span*0.05, 1)))
			deliver(due+after, &dup)
		}
	}

	// Incidents are placed first so the baseline fills the rest of the count exactly: every incident gets its slot,
	// then every Plan runs on the credential plan, the plan is frozen, and only then is any incident generated.
	lb, users := lifecycleBuilder(c, srcs, p.Start, p.End, c.World.Identities.LifecycleSettings())
	incs, err := place(reg, c, p, span)
	if err != nil {
		return nil, err
	}
	for i := range incs {
		in := &incs[i]
		if in.left != "" || in.sc.Plan == nil {
			continue
		}
		h, err := in.sc.Plan(core.NewPlanner(c, lb, i+1, in.slot.Incident), in.slot)
		if err != nil {
			in.left = leftNoSubject
			continue
		}
		in.h = h
	}
	l := core.NewLifecycle(lb.Freeze())
	c.Lifecycle = l
	if err := leaveOut(p, incs); err != nil {
		return nil, err
	}
	var injected, quiet []*core.Ev
	for i := range incs {
		in := &incs[i]
		if in.left != "" {
			continue
		}
		evs, err := generate(reg, c, p, span, in)
		if err != nil {
			return nil, err
		}
		for j := range evs {
			e := &evs[j]
			if e.NoEvent { // a label only (a rejected call): never late, duplicated or counted toward -n
				quiet = append(quiet, e)
			} else {
				injected = append(injected, e)
			}
		}
	}
	// Lifecycle records are pinned at their planned times, never moved, and count toward -n like incidents.
	pinned, preWindow := renderLifecycle(c, users, l, p.Start, p.End)
	if len(injected)+len(pinned) > p.Count {
		return nil, &CountTooSmallError{Count: p.Count, ScenarioEvents: len(injected) + len(pinned), PerScenario: p.PerScenario, Scenarios: len(p.Scenarios)}
	}
	// Truth rows are built from the planted events now. A run that stops a CloudTrail trail is built again once the
	// whole stream is out, because whether a stop window is a coverage gap depends on what was delivered inside it
	// (timeline.Gaps); an interrupted run keeps the first build.
	var truthIn []*core.Ev
	var gaps *timeline.Gaps
	setTruth := func() {
		rows := timeline.RowsWithGaps(truthIn, gaps)
		*p.Timeline = append(append(make([]core.TimelineRow, 0, len(preWindow)+len(rows)), preWindow...), rows...)
	}
	if p.Timeline != nil {
		truthIn = append(append([]*core.Ev(nil), injected...), pinned...)
		gaps = timeline.NewGaps(truthIn)
		setTruth()
	}
	injected = append(injected, pinned...)
	for _, e := range injected {
		push(e)
	}
	for _, e := range quiet {
		heap.Push(h, item{e.TS, seq, e})
		seq++
	}
	// NoEvent changes skip push: they are never late, duplicated or held back by an outage, because nothing is
	// delivered. That is also what keeps a delivery_gap from double counting with late or duplicate delivery.
	if n := noevent.Count(p.NoEventRate, p.Count); n > 0 {
		noEvs := noevent.Events(c.Derive(noevent.Stream), n, p.Start, p.End)
		for i := range noEvs {
			heap.Push(h, item{noEvs[i].TS, seq, &noEvs[i]})
			seq++
		}
	}

	return func(yield func(float64, *core.Ev) bool) {
		pop := func() item {
			it := heap.Pop(h).(item)
			gaps.Observe(it.ev) // a read only, and one length check when no trail was stopped
			return it
		}
		routineTruth := false
		for t := range baselineTimes(c, p.Count-len(injected), p) {
			for h.Len() > 0 && (*h)[0].due <= t {
				it := pop()
				if !yield(it.due, it.ev) {
					return
				}
			}
			r := c.Float() * total
			k := sort.Search(len(weights), func(i int) bool { return r < weights[i] })
			if k == len(srcs) {
				k = len(srcs) - 1
			}
			e := srcs[k].Baseline(c, t)
			// A call the source could not log (a dead credential) is a label only: it is delivered as it is, and
			// the slot is drawn again so the event count stays exact. A source whose every call at t is dead would
			// redraw forever, so after maxRedraws the slot stays empty (one event fewer).
			for i := 0; e.NoEvent; i++ {
				ne := e
				if !yield(t, &ne) {
					return
				}
				if i == maxRedraws {
					break
				}
				e = srcs[k].Baseline(c, t)
			}
			if !e.NoEvent {
				// A routine change that declares its timeline truth (the gcp source declares one for every
				// write) joins the truth; the rows are built again once the stream is out.
				if p.Timeline != nil && len(e.Changes) > 0 {
					truthIn = append(truthIn, truthOnly(&e))
					routineTruth = true
				}
				push(&e)
			}
		}
		for h.Len() > 0 {
			it := pop()
			if !yield(it.due, it.ev) {
				return
			}
		}
		if gaps.Rebuild() || routineTruth {
			setTruth()
		}
	}, nil
}

// truthOnly is the part of a routine event the truth builder reads (timeline.RowsWithGaps and timeline.Gaps): time,
// source, account, the label's event id, incident, scenario, lookalike and duplicate flag, and the changes. Of a
// CloudTrail record it keeps the fields the builder reads (cloudTrailTruthFields: the account, the trail calls
// and the Identity Center context of the caller); every other record is dropped. A long run then holds a few
// fields per routine change until the stream is out, not the whole event.
func truthOnly(e *core.Ev) *core.Ev {
	s := &core.Ev{TS: e.TS, Source: e.Source, Account: e.Account, Changes: e.Changes,
		Label: core.Label{EventID: e.Label.EventID, Incident: e.Label.Incident, Scenario: e.Label.Scenario, Duplicate: e.Label.Duplicate,
			Lookalike: e.Label.Lookalike}}
	if rec, ok := e.Record.(map[string]any); ok && e.Source == "aws.cloudtrail" {
		slim := map[string]any{}
		for _, k := range cloudTrailTruthFields {
			if v, ok := rec[k]; ok {
				slim[k] = v
			}
		}
		if p, ok := rec["requestParameters"].(map[string]any); ok && p["name"] != nil {
			slim["requestParameters"] = map[string]any{"name": p["name"]} // the trail a CloudTrail control call names
		}
		if ui, ok := rec["userIdentity"].(map[string]any); ok && ui["onBehalfOf"] != nil {
			slim["userIdentity"] = map[string]any{"onBehalfOf": ui["onBehalfOf"]} // the evidence of a person link
		}
		s.Record = slim
	}
	return s
}

// cloudTrailTruthFields are the top-level CloudTrail fields the truth builder reads (timeline.Gaps, linkEvidenced).
var cloudTrailTruthFields = []string{"eventName", "eventID", "recipientAccountId", "readOnly", "errorCode", "managementEvent", "resources"}
