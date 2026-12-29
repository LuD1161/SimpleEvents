// Package timeline turns the change stories' planted truth (core.Ev.Changes) into the rows a perfect
// change-timeline tool would write, and scores a tool's rows against them (docs/timeline-truth.md).
//
// The rules here are mechanics only: which incarnation a row belongs to, and whether the value before a change
// is known, follow from the rows themselves and the total order (occurred_at, source, source_event_id). The
// stories decide what happens; this package never invents a change.
package timeline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// UnknownStartPrefix starts the incarnation id of a lifetime that began inside a coverage gap.
const UnknownStartPrefix = "unknown-start:"

// secondSources record event time to the second; every other source to the millisecond.
var secondSources = map[string]bool{"aws.cloudtrail": true}

// OccurredAt is e's event time as its source records it.
func OccurredAt(e *core.Ev) string {
	if secondSources[e.Source] {
		return core.ISO(e.TS, false)
	}
	return core.ISOMillis(e.TS)
}

// parseTime reads an RFC 3339 time; an unreadable one sorts first.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Less is the timeline's total order: occurred_at, then source, then source_event_id.
func Less(a, b *core.TimelineRow) bool {
	ta, tb := parseTime(a.OccurredAt), parseTime(b.OccurredAt)
	if !ta.Equal(tb) {
		return ta.Before(tb)
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.SourceEventID != b.SourceEventID {
		return a.SourceEventID < b.SourceEventID
	}
	return a.Subject < b.Subject
}

func cmp(a, b *core.TimelineRow) int {
	switch {
	case Less(a, b):
		return -1
	case Less(b, a):
		return 1
	}
	return 0
}

// Rows builds the truth rows of evs: one per Change of every event that carries any, re-deliveries left out.
// The result is sorted in the total order and is a pure function of evs. Trail stop windows and their evidence
// come from evs alone; RowsWithGaps takes evidence from the whole delivered stream.
func Rows(evs []*core.Ev) []core.TimelineRow { return RowsWithGaps(evs, NewGaps(evs)) }

// RowsWithGaps is Rows with the coverage gaps g (NewGaps over evs, then Observe over every delivered event).
func RowsWithGaps(evs []*core.Ev, g *Gaps) []core.TimelineRow {
	type life struct{ incident, entity, token string }
	type src struct {
		ch core.Change
		e  *core.Ev
	}
	var all []src
	creates := map[life]string{}
	for _, e := range evs {
		if e.Label.Duplicate || e.Label.EventID == nil {
			continue
		}
		for _, ch := range e.Changes {
			all = append(all, src{ch, e})
			if ch.Action == "create" && ch.Lifetime != "" && ch.Lifetime != core.LifetimePreWindow {
				inc := ""
				if e.Label.Incident != nil && !strings.HasPrefix(ch.Lifetime, core.LifetimeByID) {
					inc = *e.Label.Incident
				}
				creates[life{inc, ch.Entity, ch.Lifetime}] = OccurredAt(e)
			}
		}
	}
	// tagged remembers, until the ids are fixed, whether a row's lifetime began before the log.
	type tagged struct {
		row       core.TimelineRow
		preWindow bool
		account   string
	}
	tag := make([]tagged, 0, len(all))
	for _, s := range all {
		inc := ""
		if s.e.Label.Incident != nil {
			inc = *s.e.Label.Incident
		}
		link := s.ch.ActorEntity
		if link != "" && s.ch.ActorSession == "" && !linkEvidenced(s.e) {
			link = "" // a role or session name alone is no evidence of a person (ADR-0002): no link
		}
		r := core.TimelineRow{Source: s.e.Source, SourceEventID: *s.e.Label.EventID, Subject: s.ch.Subject, EntityKey: s.ch.Entity,
			OccurredAt: OccurredAt(s.e), Action: s.ch.Action, SourceAction: s.ch.SourceAction,
			Actor:    core.TimelineActor{RawIdentity: s.ch.ActorRaw, EntityKey: link, MustNotLink: s.ch.ActorNot},
			Scenario: s.e.Label.Scenario, Incident: inc, Cause: s.ch.Cause, Kind: rowKind(s.e, s.ch), TruthFormat: core.TruthFormat}
		preWindow := false
		switch s.ch.Lifetime {
		case "":
		case core.LifetimePreWindow:
			// The lifetime began before the oldest log: the log cannot tell that from a create lost in a coverage
			// gap, so it is named by its first row like any lifetime whose create is missing (ADR-0002).
			r.Incarnation, preWindow = UnknownStartPrefix+r.OccurredAt, true
		default:
			lk := life{inc, s.ch.Entity, s.ch.Lifetime}
			if strings.HasPrefix(s.ch.Lifetime, core.LifetimeByID) {
				lk.incident = "" // a lifetime named by a run-wide id: its create may come from another incident or the plan
			}
			if t, ok := creates[lk]; ok {
				r.Incarnation = t
			} else {
				// The lifetime's create is not in the stream (it fell in a coverage gap): the first row seen names it.
				r.Incarnation = UnknownStartPrefix + r.OccurredAt
			}
		}
		for _, p := range s.ch.Paths {
			op := p.Op
			if op == "" {
				op = "set"
			}
			r.Changed = append(r.Changed, core.TimelineChanged{Path: p.Path, Known: p.Known, After: p.After, Op: op})
		}
		r.Flags = slices.Clone(s.ch.Flags)
		r.Related = slices.Clone(s.ch.Related)
		acct := ""
		if s.e.Source == "aws.cloudtrail" {
			acct = account(s.e)
		}
		tag = append(tag, tagged{r, preWindow, acct})
	}
	slices.SortStableFunc(tag, func(a, b tagged) int { return cmp(&a.row, &b.row) })
	// An unknown-start lifetime is named by its first row in the total order; fix the id now that rows are sorted.
	// An entity has at most one lifetime that began before the log, so all its pre-window rows share one id,
	// whether ordinary activity or an incident wrote them. A lifetime whose create fell in a coverage gap is
	// known only within the incident that wrote it, so it stays keyed by incident and entity.
	first := map[string]string{}
	rows := make([]core.TimelineRow, len(tag))
	accts := make([]string, len(tag))
	for i := range tag {
		accts[i] = tag[i].account
		r := &tag[i].row
		if strings.HasPrefix(r.Incarnation, UnknownStartPrefix) {
			k := "gap\x00" + r.Incident + "\x00" + r.EntityKey
			if tag[i].preWindow {
				k = "pre-window\x00" + r.EntityKey
			}
			if f, ok := first[k]; ok {
				r.Incarnation = f
			} else {
				if at, ok := g.FirstWrite(r.EntityKey); ok && tag[i].preWindow {
					// ordinary traffic changed the entity before any planted change: the log names the lifetime
					// by that write
					r.Incarnation = UnknownStartPrefix + at
				}
				first[k] = r.Incarnation
			}
		}
		rows[i] = *r
	}
	flagAmbiguous(rows)
	fillBefore(rows, accts, g)
	return rows
}

// rowKind is what made a change: the label says when it is planted (a story or another scenario), a lookalike or
// the credential plan; otherwise the source's own kind, or routine.
func rowKind(e *core.Ev, ch core.Change) string {
	switch sc := e.Label.Scenario; {
	case strings.HasPrefix(sc, "change."):
		return core.KindStory
	case sc != "" && sc != "baseline":
		return core.KindScenario
	case ch.Cause != "":
		return core.KindCredentialPlan
	case e.Label.Lookalike != "":
		return core.KindLookalike
	case ch.Kind != "":
		return ch.Kind
	}
	return core.KindRoutine
}

// linkEvidenced reports whether e's record carries evidence ADR-0002 accepts for a high-confidence person link.
// For CloudTrail that is an IAM Identity Center user context: userIdentity.onBehalfOf with both userId and
// identityStoreArn. A role name starting AWSReservedSSO_ or a session name is chosen by whoever creates the role
// or the session, so it is not evidence. Other sources name the person directly (an Okta user id, an email).
func linkEvidenced(e *core.Ev) bool {
	if e.Source != "aws.cloudtrail" {
		return true
	}
	rec, _ := e.Record.(map[string]any)
	ui, _ := rec["userIdentity"].(map[string]any)
	obo, _ := ui["onBehalfOf"].(map[string]any)
	uid, _ := obo["userId"].(string)
	store, _ := obo["identityStoreArn"].(string)
	return uid != "" && store != ""
}

// BeforeUnknown is the before_candidates entry for a value the log does not carry.
const BeforeUnknown = "unknown"

// tiedPath is one path written by rows of one second, entity and source: the ids of the rows, in total order,
// whether they tie (ADR-0002: adds commute with adds and removes with removes; anything else ties), and whether a
// whole-entity (*) row is in the tie, which leaves the path unknown afterwards.
type tiedPath struct {
	ids  []string
	tie  bool
	star bool
}

// pathTies groups the non-create rows of each second that write one path, keyed by tieKey, incarnation and path.
// A whole-entity change (path *) ties with every path written in its second: its row joins each path's group, and
// every other row of the second joins the * group.
func pathTies(rows []core.TimelineRow) map[string]*tiedPath {
	type grp struct {
		ids []string
		ops map[string]bool
	}
	type second struct {
		paths map[string]*grp
		order []string
	}
	secs := map[string]*second{}
	var secOrder []string
	for i := range rows {
		r := &rows[i]
		if r.Action == "create" {
			continue
		}
		sk := TieKey(r) + "\x00" + r.Incarnation
		sec := secs[sk]
		if sec == nil {
			sec = &second{paths: map[string]*grp{}}
			secs[sk] = sec
			secOrder = append(secOrder, sk)
		}
		for _, c := range r.Changed {
			g := sec.paths[c.Path]
			if g == nil {
				g = &grp{ops: map[string]bool{}}
				sec.paths[c.Path] = g
				sec.order = append(sec.order, c.Path)
			}
			op := c.Op
			if op == "" || c.Path == "*" {
				op = "set"
			}
			g.ids = append(g.ids, r.SourceEventID)
			g.ops[op] = true
		}
	}
	out := map[string]*tiedPath{}
	for _, sk := range secOrder {
		sec := secs[sk]
		var star []string
		if g := sec.paths["*"]; g != nil {
			star = g.ids
		}
		for _, path := range sec.order {
			g := sec.paths[path]
			ids := slices.Clone(g.ids)
			withStar := false
			if path == "*" {
				for _, other := range sec.order {
					for _, id := range sec.paths[other].ids {
						if !slices.Contains(ids, id) {
							ids = append(ids, id)
						}
					}
				}
				withStar = len(ids) > 1
			} else {
				for _, id := range star {
					if !slices.Contains(ids, id) {
						ids, withStar = append(ids, id), true
					}
				}
			}
			commute := !withStar && len(g.ops) == 1 && (g.ops["add"] || g.ops["remove"])
			out[sk+"\x00"+path] = &tiedPath{ids: ids, tie: len(ids) > 1 && !commute, star: withStar}
		}
	}
	return out
}

// fillBefore sets before_known, before_from and before_candidates on rows sorted in the total order. A path's
// before value is known when an earlier row of the same entity, incarnation and source set it with a known value,
// or that source created the entity (its initial state is then known); the latest such row is the one named.
// Paths are the source's own fields, so one source's row never gives another source's before (a person's Okta
// status is not their Workspace status). A create row has no before.
//
// Rows of one second that write one path and tie (pathTies) cannot be ordered from the log: each before is one of
// the value before that second and the other writes (before_known false, before_candidates), and the next write's
// before is one of the tied writes. When a whole-entity (*) row is in the tie, the path is unknown afterwards.
//
// A before taken across a coverage gap of the row's account, or touching one, is unknown with no candidates (g;
// accts[i] is row i's AWS account, "" for other sources): a change inside the gap may have been missed. The gap
// takes precedence over a tie, and counts only from a row that set the value (hub ADR-0002).
func fillBefore(rows []core.TimelineRow, accts []string, g *Gaps) {
	type key struct{ entity, inc, source string }
	type last struct {
		id    string
		known bool
		cands []string // set when the value is one of several tied writes
		at    int64    // the second of the row that set the value
		set   bool     // a row set the value (not only a tie with a whole-entity change)
	}
	type made struct {
		id string
		at int64
	}
	ties := pathTies(rows)
	prior := map[string][]string{} // tied group -> candidates for the value before its second
	priorGap := map[string]bool{}  // tied group -> the value before its second is across a coverage gap
	created := map[key]made{}
	set := map[key]map[string]last{}
	for i := range rows {
		r := &rows[i]
		k := key{r.EntityKey, r.Incarnation, r.Source}
		if set[k] == nil {
			set[k] = map[string]last{}
		}
		at := parseTime(r.OccurredAt).Unix()
		if r.Action == "create" {
			created[k] = made{r.SourceEventID, at}
			for _, c := range r.Changed {
				set[k][c.Path] = last{id: r.SourceEventID, known: c.Known, at: at, set: true}
			}
			continue
		}
		after := map[string]last{}
		for j := range r.Changed {
			c := &r.Changed[j]
			known, from, cands := false, "", []string(nil)
			gap := false
			setterAt := int64(-1) // the second of the latest planted row that set the path, -1 when none did
			if l, ok := set[k][c.Path]; ok {
				setterAt = l.at
				switch {
				case l.cands != nil:
					cands = l.cands
				case l.known:
					known, from = true, l.id
				}
				gap = l.set && g.Across(accts[i], l.at, at)
			} else if m, ok := created[k]; ok {
				known, from = true, m.id
				gap = g.Across(accts[i], m.at, at)
				setterAt = m.at
			}
			// Ordinary traffic made the same call, or its counterpart, on the entity after the last planted row that set
			// the path: that write set the value this change replaces (both calls write the same path).
			if id, s, ok := g.PriorWrite(r.SourceEventID); ok && s >= setterAt {
				known, from, cands = true, id, nil
				gap = g.Across(accts[i], s, at)
			}
			after[c.Path] = last{id: r.SourceEventID, known: c.Known, at: at, set: true}
			gk := TieKey(r) + "\x00" + r.Incarnation + "\x00" + c.Path
			if t := ties[gk]; t != nil && t.tie {
				p, ok := prior[gk]
				if ok {
					gap = priorGap[gk] // the tie's rows share the value before their second, and so its gap
				} else {
					priorGap[gk] = gap
					switch {
					case cands != nil:
						p = cands
					case known:
						p = []string{from}
					default:
						p = []string{BeforeUnknown}
					}
					prior[gk] = p
				}
				cs := slices.Clone(p)
				for _, id := range t.ids {
					if id != r.SourceEventID && !slices.Contains(cs, id) {
						cs = append(cs, id)
					}
				}
				slices.Sort(cs)
				known, from, cands = false, "", cs
				after[c.Path] = last{cands: slices.Sorted(slices.Values(t.ids)), at: at, set: true}
				if t.star {
					after[c.Path] = last{at: at} // a whole-entity change in the same second: the path is unknown afterwards
				}
			}
			if gap {
				known, from, cands = false, "", nil // a coverage gap: unknown, and it takes precedence over a tie
			}
			c.BeforeKnown, c.BeforeFrom, c.BeforeCandidates = &known, from, cands
		}
		for p, l := range after {
			set[k][p] = l
		}
	}
}

// Write writes rows as JSON Lines. A row whose action is not one of core.ChangeActions is an error: hub ADR-0002
// allows only create, update and delete, and the truth must use exactly the verbs a correct tool writes.
func Write(w io.Writer, rows []core.TimelineRow) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	for i := range rows {
		if !slices.Contains(core.ChangeActions, rows[i].Action) {
			return fmt.Errorf("timeline row %s %s: action %q is not one of %v", rows[i].Source, rows[i].SourceEventID, rows[i].Action, core.ChangeActions)
		}
		if err := enc.Encode(&rows[i]); err != nil {
			return fmt.Errorf("write timeline row: %w", err)
		}
	}
	return bw.Flush()
}

// WriteFile writes rows to path.
func WriteFile(path string, rows []core.TimelineRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := Write(f, rows); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Read reads a timeline JSONL file (truth or predictions). Blank lines are skipped; a line that is not a row is
// an error naming the line.
func Read(path string) ([]core.TimelineRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadFrom(f, path)
}

// ReadFrom reads timeline rows from r; name is used in errors.
func ReadFrom(r io.Reader, name string) ([]core.TimelineRow, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	var out []core.TimelineRow
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row core.TimelineRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return nil, fmt.Errorf("%s:%d: not a timeline row: %w", name, n, err)
		}
		if row.Source == "" || row.SourceEventID == "" || row.Subject == "" {
			return nil, fmt.Errorf("%s:%d: a timeline row needs source, source_event_id and subject", name, n)
		}
		out = append(out, row)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// TieKey groups rows that tie in time: one entity and source, the same occurred_at.
func TieKey(r *core.TimelineRow) string {
	return r.EntityKey + "\x00" + r.Source + "\x00" + r.OccurredAt
}

// flagAmbiguous flags order_ambiguous on every row of a tie, whoever made the rows: the log cannot say which came
// first, and a single actor's same-second writes are no more ordered than two actors' (ADR-0002).
func flagAmbiguous(rows []core.TimelineRow) {
	n := map[string]int{}
	for i := range rows {
		n[TieKey(&rows[i])]++
	}
	for i := range rows {
		if n[TieKey(&rows[i])] > 1 && !slices.Contains(rows[i].Flags, core.FlagOrderAmbiguous) {
			rows[i].Flags = append(rows[i].Flags, core.FlagOrderAmbiguous)
			slices.Sort(rows[i].Flags)
		}
	}
}
