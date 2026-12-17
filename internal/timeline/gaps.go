package timeline

import (
	"math"
	"strings"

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
type Gaps struct {
	windows []*gapWindow
	byAcct  map[string][]*gapWindow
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

// Any reports whether the run has a trail stop window, so the stream needs observing.
func (g *Gaps) Any() bool { return g != nil && len(g.windows) > 0 }

// Observe takes one delivered event as evidence. It only reads e, and costs one length check when the run stopped
// no trail.
func (g *Gaps) Observe(e *core.Ev) {
	if !g.Any() || e.NoEvent || e.Source != "aws.cloudtrail" {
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
