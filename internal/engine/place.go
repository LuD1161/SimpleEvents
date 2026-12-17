package engine

import (
	"fmt"
	"math"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Why an incident was left out (LeftOut.Reason).
const (
	leftFloor     = "min_scale"  // the window is too short for the scenario's MinScale
	leftNoSubject = "no_subject" // the scenario's Plan found no subject it may use
)

// LeftOut is one incident the engine did not plant.
type LeftOut struct {
	Incident string  // "<name>-<n>"
	Scenario string  // scenario name
	Reason   string  // min_scale or no_subject
	Scale    float64 // the scale the window allowed (min_scale only)
	MinScale float64 // the scenario's floor (min_scale only)
}

// Placement is what Generate reports about incident placement, read once when the run starts. Counters only.
type Placement struct {
	Placed  int       // incidents planted
	LeftOut []LeftOut // incidents left out, in placement order
}

// LeftOutError reports incidents left out of a run whose scenarios were named: the caller asked for exactly them.
type LeftOutError struct{ LeftOut []LeftOut }

func (e *LeftOutError) Error() string {
	var parts []string
	for _, l := range e.LeftOut {
		parts = append(parts, l.Text())
	}
	return "cannot plant " + strings.Join(parts, "; ")
}

// Text says why l was left out, for warnings and errors.
func (l LeftOut) Text() string {
	if l.Reason == leftFloor {
		return fmt.Sprintf("%s: the window allows scale %.3g, below the scenario's minimum %.3g; lengthen the window (--days or --start)", l.Incident, l.Scale, l.MinScale)
	}
	return fmt.Sprintf("%s: no subject is free for it (every candidate is used by another incident or has no usable key at that time)", l.Incident)
}

// incident is one placed incident: its scenario, slot, what its Plan secured, and why it was left out ("" when
// it was not).
type incident struct {
	sc   core.Scenario
	slot core.Slot
	h    core.Handles
	left string
}

// place gives every incident of p its slot, in scenario order, drawing only the start time from the main stream.
// A scenario on Gen is fitted whole: its scale is min(1, half the window over its MaxSpan), and its start is
// pulled back so At+MaxSpan*Scale ends inside the window. A scenario on GenAt keeps the drawn time; it is fitted
// after generation, as before.
func place(reg *core.Registry, c *core.Ctx, p Plan, span float64) ([]incident, error) {
	margin := math.Min(3600, span/10)
	var out []incident
	for _, name := range p.Scenarios {
		sc, ok := reg.Scenario(name)
		if !ok {
			return nil, fmt.Errorf("unknown scenario %q", name)
		}
		for i := 0; i < p.PerScenario; i++ {
			t := p.Start + c.Float()*math.Max(1, span-margin)
			in := incident{sc: sc, slot: core.Slot{At: t, Until: t, Scale: 1, Incident: fmt.Sprintf("%s-%d", name, i+1)}}
			if sc.Gen != nil {
				length := sc.SpanOf(c.World)
				if length > 0 {
					in.slot.Scale = math.Min(1, span*0.5/length)
				}
				in.slot.At = math.Min(t, p.End-length*in.slot.Scale)
				in.slot.Until = in.slot.At + length*in.slot.Scale
				if in.slot.Scale < sc.MinScale {
					in.left = leftFloor
				}
			}
			out = append(out, in)
		}
	}
	return out, nil
}

// leaveOut records the incidents left out in p.Report. It fails when the scenarios were named and an incident did
// not fit the window (min_scale), or found no free subject while p.StrictSubjects is set. Without it, a named
// incident with no free subject is left out like any other: whether a subject is free depends on the seed.
func leaveOut(p Plan, incs []incident) error {
	var left []LeftOut
	for _, in := range incs {
		if in.left != "" {
			left = append(left, LeftOut{Incident: in.slot.Incident, Scenario: in.sc.Name, Reason: in.left, Scale: in.slot.Scale, MinScale: in.sc.MinScale})
		}
	}
	if p.Report != nil {
		*p.Report = Placement{Placed: len(incs) - len(left), LeftOut: left}
	}
	var strict []LeftOut
	for _, l := range left {
		if !p.Lenient[l.Scenario] && (l.Reason != leftNoSubject || p.StrictSubjects) {
			strict = append(strict, l)
		}
	}
	if len(strict) > 0 && p.Named {
		return &LeftOutError{LeftOut: strict}
	}
	return nil
}

// slack is how far past its slot an event of an incident on Gen may fall: float rounding of At plus scaled gaps.
const slack = 1e-6

// generate builds the events of one placed incident with its technique and class stamped. An incident on Gen is
// generated at its final times and never moved: generate fails if an event lies outside the slot (a MaxSpan that
// is too small) and checks that nothing moved an event afterwards. One on GenAt is squeezed and retimed as before.
func generate(reg *core.Registry, c *core.Ctx, p Plan, span float64, in *incident) ([]core.Ev, error) {
	sc := in.sc
	var tech *core.Technique
	if sc.Stratus != "" || sc.Attack != "" {
		tech = &core.Technique{Stratus: sc.Stratus, Attack: sc.Attack}
	}
	stamp := func(e *core.Ev) {
		if tech != nil && e.Label.Technique == nil && !e.NoEvent {
			t := *tech
			e.Label.Technique = &t
		}
		core.StampScenario(e, sc) // class and anchor_for, from the scenario's declaration
	}
	if sc.Gen == nil {
		evs := sc.GenAt(c, in.slot.At, in.slot.Incident)
		if len(evs) == 0 {
			return nil, nil
		}
		// Incidents span seconds to minutes. Squeeze any that are long relative to the window, then pull each one
		// back so it ends inside the window (short live streams end on time).
		base, length := evs[0].TS, 0.0
		offsets := make([]float64, len(evs))
		for j := range evs {
			offsets[j] = evs[j].TS - base
			length = math.Max(length, offsets[j])
		}
		squeeze := 1.0
		if length > 0 {
			squeeze = math.Min(1, span*0.5/length)
		}
		begin := math.Min(base, p.End-length*squeeze)
		for j := range evs {
			stamp(&evs[j])
			retime(reg, &evs[j], begin+offsets[j]*squeeze)
		}
		return evs, nil
	}
	evs := sc.Gen(c, in.slot, in.h)
	at := make([]float64, len(evs))
	for j := range evs {
		e := &evs[j]
		if e.TS < in.slot.At-slack || e.TS > in.slot.Until+slack || e.TS < evs[0].TS {
			return nil, fmt.Errorf("scenario %s: event %d of %s at %.6f lies outside its slot [%.6f, %.6f] or before its first event; its MaxSpan is too small",
				sc.Name, j, in.slot.Incident, e.TS, in.slot.At, in.slot.Until)
		}
		at[j] = e.TS
		stamp(e)
	}
	// The "no event moved after Gen" assert: every time is recorded right after Gen, and only labels were stamped
	// since. Nothing in placement may move an incident on Gen (late delivery changes the delivery time, never
	// TS), so a difference here is an engine bug, reported instead of shipped.
	for j := range evs {
		if evs[j].TS != at[j] {
			return nil, fmt.Errorf("scenario %s: event %d of %s moved after Gen", sc.Name, j, in.slot.Incident)
		}
	}
	return evs, nil
}
