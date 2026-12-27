package timeline

import (
	"math"
	"strings"
	"unicode"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Gaps holds the coverage gaps a stopped CloudTrail trail opens, and the evidence that clears them (hub ADR-0002,
// "Known limits": a stopped trail is a gap only when nothing shows the account was still recorded). A window runs
// from a trail's StopLogging or DeleteTrail to its next StartLogging, open when there is none. It is a gap for every
// entity of the account unless:
//
//  1. another trail of the account was logging over the whole window: its StartLogging is at or before the stop,
//     and no stop or delete of it comes before the window ends;
//  2. the stream delivered events of the account strictly inside the window, in whole seconds (an event in the
//     stop's or the start's own second may have run before the stop or after the start, so it does not count); or
//  3. the stopped trail's CreateTrail is in the log, the stream delivered events of the account before that
//     creation, and no other trail of the account was stopped or deleted between the latest such event and the
//     window's end.
//
// A before across a gap window, or touching it, is unknown, and a gap takes precedence over a same-second tie.
// The windows and the trail calls come from the planted events; the evidence of 2 and 3 also from every delivered
// event, which Observe takes as the run streams them out. All times are whole seconds, as CloudTrail records them.
//
// Gaps also keeps, for each entity whose lifetime began before the log (core.LifetimePreWindow), the first
// successful write the stream delivered on it that has no timeline truth of its own. Most AWS writes carry their
// own rows now (a Terraform apply, a hand change), and fillBefore chains those like any other row; a write
// without truth (a key-set API-run call, a call exempt from truth) can still come before the entity's first truth
// row, and then the lifetime is named by that first change (unknown-start, ADR-0002). See FirstWrite.
type Gaps struct {
	windows []*gapWindow
	byAcct  map[string][]*gapWindow
	// writes maps the entity key of every pre-window lifetime among the planted changes to the first successful
	// write delivered on it; earlier is set once a write comes before the entity's first planted change.
	writes  map[string]*firstWrite
	earlier bool
	// prior maps the source_event_id of every planted pre-window change to the latest unplanned write of the same
	// call or its counterpart on the same entity before it, which set the value the change replaces; byEntity indexes prior.
	prior    map[string]*priorWrite
	byEntity map[string][]*priorWrite
}

// firstWrite is the first successful write the stream delivered on one entity, and the time of the entity's first
// planted change.
type firstWrite struct {
	ts, planted float64 // epoch seconds; ts is +Inf until a write is seen
	at          string  // ts as the timeline writes it (OccurredAt)
}

// priorWrite is a planted change (call name and time) and the latest unplanned write of the same call, or of its
// counterpart (a detach before an attach), on the same entity before it, when the stream delivered one.
type priorWrite struct {
	name   string
	ts     float64
	seenTS float64 // -Inf until a write is seen
	seenID string  // the write's eventID
}

type gapWindow struct {
	account, trail string
	stop, start    int64 // start is math.MaxInt64 when the trail is never restarted
	created        int64 // the stopped trail's CreateTrail second, or -1 when it is not in the log
	inside         bool  // a delivered event of the account lies strictly inside the window
	lastBefore     int64 // the latest delivered event of the account before created, or -1
	otherLogging   bool  // evidence 1
	otherStops     []int64
}

// trailCall is one CloudTrail control call of a planted event.
type trailCall struct {
	account, trail, name string
	at                   int64
}

func second(ts float64) int64 { return int64(math.Floor(ts)) }

// trailName is the trail a CloudTrail control record names: requestParameters.name, an ARN or a bare name.
func trailName(rec map[string]any) string {
	p, _ := rec["requestParameters"].(map[string]any)
	n, _ := p["name"].(string)
	if _, after, ok := strings.Cut(n, ":trail/"); ok {
		return after
	}
	return n
}

// account is the AWS account e's record belongs to.
func account(e *core.Ev) string {
	if e.Account != "" {
		return e.Account
	}
	rec, _ := e.Record.(map[string]any)
	a, _ := rec["recipientAccountId"].(string)
	return a
}

// NewGaps finds the trail stop windows of evs, the planted events, and takes evs as the first part of the stream.
func NewGaps(evs []*core.Ev) *Gaps {
	var calls []trailCall
	for _, e := range evs {
		if e.Source != "aws.cloudtrail" || e.NoEvent || e.Label.Duplicate {
			continue
		}
		rec, _ := e.Record.(map[string]any)
		name, _ := rec["eventName"].(string)
		if _, failed := rec["errorCode"]; failed {
			continue
		}
		switch name {
		case "StopLogging", "StartLogging", "DeleteTrail", "CreateTrail":
			calls = append(calls, trailCall{account(e), trailName(rec), name, second(e.TS)})
		}
	}
	g := &Gaps{byAcct: map[string][]*gapWindow{}}
	for _, e := range evs {
		if e.Label.Duplicate || e.Label.EventID == nil {
			continue
		}
		for _, ch := range e.Changes {
			if ch.Lifetime != core.LifetimePreWindow {
				continue
			}
			if g.writes == nil {
				g.writes, g.prior, g.byEntity = map[string]*firstWrite{}, map[string]*priorWrite{}, map[string][]*priorWrite{}
			}
			pw := &priorWrite{name: ch.SourceAction, ts: e.TS, seenTS: math.Inf(-1)}
			g.prior[*e.Label.EventID] = pw
			g.byEntity[ch.Entity] = append(g.byEntity[ch.Entity], pw)
			if w, ok := g.writes[ch.Entity]; !ok {
				g.writes[ch.Entity] = &firstWrite{ts: math.Inf(1), planted: e.TS}
			} else if e.TS < w.planted {
				w.planted = e.TS
			}
		}
	}
	for _, c := range calls {
		if c.name != "StopLogging" && c.name != "DeleteTrail" {
			continue
		}
		w := &gapWindow{account: c.account, trail: c.trail, stop: c.at, start: math.MaxInt64, created: -1, lastBefore: -1}
		for _, d := range calls {
			if d.account == c.account && d.trail == c.trail && d.name == "StartLogging" && d.at >= c.at && d.at < w.start {
				w.start = d.at
			}
		}
		for _, d := range calls {
			if d.account == c.account && d.trail == c.trail && d.name == "CreateTrail" && d.at <= c.at && d.at > w.created {
				w.created = d.at
			}
		}
		// evidence 1: another trail of the account started at or before the stop and not stopped before the end
		started := map[string]bool{}
		for _, d := range calls {
			if d.account != c.account || d.trail == c.trail {
				continue
			}
			switch d.name {
			case "StartLogging":
				if d.at <= c.at {
					started[d.trail] = true
				}
			case "StopLogging", "DeleteTrail":
				w.otherStops = append(w.otherStops, d.at)
			}
		}
		for t := range started {
			stopped := false
			for _, d := range calls {
				// a stop or delete of it from its last start up to the window's end leaves part of the window
				// unrecorded
				if d.account == c.account && d.trail == t && (d.name == "StopLogging" || d.name == "DeleteTrail") &&
					d.at >= lastStart(calls, c.account, t, c.at) && d.at <= w.start {
					stopped = true
				}
			}
			if !stopped {
				w.otherLogging = true
			}
		}
		g.windows = append(g.windows, w)
		g.byAcct[c.account] = append(g.byAcct[c.account], w)
	}
	for _, e := range evs {
		g.Observe(e)
	}
	return g
}

// lastStart is the latest StartLogging of trail in account at or before t.
func lastStart(calls []trailCall, acct, trail string, t int64) int64 {
	last := int64(-1)
	for _, d := range calls {
		if d.account == acct && d.trail == trail && d.name == "StartLogging" && d.at <= t && d.at > last {
			last = d.at
		}
	}
	return last
}

// Rebuild reports whether the truth built from the planted events alone is out of date once the stream is out: a
// trail stop window needs the stream's evidence, or ordinary traffic wrote to a pre-window entity before one of its
// planted changes.
func (g *Gaps) Rebuild() bool { return g.Any() || (g != nil && g.earlier) }

// FirstWrite returns the time (as the timeline writes it) of the first successful write the stream delivered on
// entity, when entity has a lifetime that began before the log and that write came before its first planted change.
func (g *Gaps) FirstWrite(entity string) (string, bool) {
	if g == nil {
		return "", false
	}
	w := g.writes[entity]
	if w == nil || !(w.ts < w.planted) {
		return "", false
	}
	return w.at, true
}

// PriorWrite returns the eventID and second of the latest write ordinary traffic made with the same call, or its
// counterpart (DetachRolePolicy for AttachRolePolicy), on the same entity before the planted pre-window change id, when the stream delivered one. That write set the value
// the change replaces, unless a planted row set it later.
func (g *Gaps) PriorWrite(id string) (string, int64, bool) {
	if g == nil {
		return "", 0, false
	}
	pw := g.prior[id]
	if pw == nil || pw.seenID == "" {
		return "", 0, false
	}
	return pw.seenID, second(pw.seenTS), true
}

// observeWrite records e as a write on a watched entity when it is one: a successful, non-read-only CloudTrail
// management event without timeline truth of its own (a write with truth is already a row) naming the entity's
// ARN in resources. Most events are reads, so readOnly is checked first.
func (g *Gaps) observeWrite(e *core.Ev) {
	rec, _ := e.Record.(map[string]any)
	if ro, _ := rec["readOnly"].(bool); ro || e.Label.Duplicate || len(e.Changes) > 0 {
		return
	}
	if _, failed := rec["errorCode"]; failed {
		return
	}
	if m, ok := rec["managementEvent"].(bool); ok && !m {
		return
	}
	res, _ := rec["resources"].([]any)
	for _, r := range res {
		m, _ := r.(map[string]any)
		arn, _ := m["ARN"].(string)
		if arn == "" {
			continue
		}
		key := "aws:" + arn
		w := g.writes[key]
		if w == nil {
			continue
		}
		if e.TS < w.ts {
			w.ts, w.at = e.TS, OccurredAt(e)
			if w.ts < w.planted {
				g.earlier = true
			}
		}
		name, _ := rec["eventName"].(string)
		id, _ := rec["eventID"].(string)
		for _, pw := range g.byEntity[key] {
			if (pw.name == name || pw.name == counterpart(name)) && e.TS < pw.ts && e.TS > pw.seenTS && id != "" {
				pw.seenTS, pw.seenID = e.TS, id
				g.earlier = true
			}
		}
	}
}

// counterVerbs pairs the CloudTrail verbs whose calls write one field of an entity from opposite sides: a
// DetachRolePolicy changes the attachedPolicies an AttachRolePolicy changes, a DeleteBucketTagging the Tagging a
// PutBucketTagging sets.
var counterVerbs = [][2]string{{"Attach", "Detach"}, {"Put", "Delete"}, {"Add", "Remove"}, {"Authorize", "Revoke"},
	{"Enable", "Disable"}, {"Associate", "Disassociate"}}

// counterpart is the call that writes the same field as name from the other side (DetachRolePolicy for
// AttachRolePolicy), or "" when name starts with none of counterVerbs.
func counterpart(name string) string {
	for _, p := range counterVerbs {
		for i, v := range p {
			// the rest must start a new word: Disassociate is not Dis+associate's pair, nor Deleted Delete's
			if rest, ok := strings.CutPrefix(name, v); ok && rest != "" && unicode.IsUpper(rune(rest[0])) {
				return p[1-i] + rest
			}
		}
	}
	return ""
}

// Any reports whether the run has a trail stop window, so the stream needs observing.
func (g *Gaps) Any() bool { return g != nil && len(g.windows) > 0 }

// Observe takes one delivered event as evidence. It only reads e, and costs one length check when the run stopped
// no trail.
func (g *Gaps) Observe(e *core.Ev) {
	if g == nil || e.NoEvent || e.Source != "aws.cloudtrail" {
		return
	}
	if len(g.writes) > 0 {
		g.observeWrite(e)
	}
	if !g.Any() {
		return
	}
	ws := g.byAcct[account(e)]
	if len(ws) == 0 {
		return
	}
	s := second(e.TS)
	for _, w := range ws {
		if s > w.stop && s < w.start {
			w.inside = true
		}
		if w.created >= 0 && s < w.created && s > w.lastBefore {
			w.lastBefore = s
		}
	}
}

// open reports whether w is a gap: none of the evidence clears it.
func (w *gapWindow) open() bool {
	if w.otherLogging || w.inside {
		return false
	}
	if w.created >= 0 && w.lastBefore >= 0 {
		for _, s := range w.otherStops {
			if s >= w.lastBefore && s <= w.start {
				return true
			}
		}
		return false
	}
	return true
}

// Across reports whether a before taken from a row at second from, for a row of account at second to, spans or
// touches a gap window.
func (g *Gaps) Across(acct string, from, to int64) bool {
	if !g.Any() {
		return false
	}
	for _, w := range g.byAcct[acct] {
		if from <= w.start && to >= w.stop && w.open() {
			return true
		}
	}
	return false
}
