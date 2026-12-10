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
// The result is sorted in the total order and is a pure function of evs.
func Rows(evs []*core.Ev) []core.TimelineRow {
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
				if e.Label.Incident != nil {
					inc = *e.Label.Incident
				}
				creates[life{inc, ch.Entity, ch.Lifetime}] = OccurredAt(e)
			}
		}
	}
	rows := make([]core.TimelineRow, 0, len(all))
	for _, s := range all {
		inc := ""
		if s.e.Label.Incident != nil {
			inc = *s.e.Label.Incident
		}
		r := core.TimelineRow{Source: s.e.Source, SourceEventID: *s.e.Label.EventID, Subject: s.ch.Subject, EntityKey: s.ch.Entity,
			OccurredAt: OccurredAt(s.e), Action: s.ch.Action, SourceAction: s.ch.SourceAction,
			Actor:    core.TimelineActor{RawIdentity: s.ch.ActorRaw, EntityKey: s.ch.ActorEntity, MustNotLink: s.ch.ActorNot},
			Scenario: s.e.Label.Scenario, Incident: inc}
		switch s.ch.Lifetime {
		case "":
		case core.LifetimePreWindow:
			r.Incarnation = core.LifetimePreWindow
		default:
			if t, ok := creates[life{inc, s.ch.Entity, s.ch.Lifetime}]; ok {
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
			r.Changed = append(r.Changed, core.TimelineChanged{Path: p.Path, Known: p.Known, Op: op})
		}
		r.Flags = slices.Clone(s.ch.Flags)
		rows = append(rows, r)
	}
	slices.SortStableFunc(rows, func(a, b core.TimelineRow) int { return cmp(&a, &b) })
	// An unknown-start lifetime is named by its first row in the total order; fix the id now that rows are sorted.
	first := map[string]string{}
	for i := range rows {
		r := &rows[i]
		if strings.HasPrefix(r.Incarnation, UnknownStartPrefix) {
			k := r.Incident + "\x00" + r.EntityKey
			if f, ok := first[k]; ok {
				r.Incarnation = f
			} else {
				first[k] = r.Incarnation
			}
		}
	}
	flagAmbiguous(rows)
	fillBefore(rows)
	return rows
}

// fillBefore sets before_known and before_from on rows sorted in the total order. A path's before value is known
// when an earlier row of the same entity, incarnation and source set it with a known value, or that source
// created the entity (its initial state is then known); the latest such row is the one named. Paths are the
// source's own fields, so one source's row never gives another source's before (a person's Okta status is not
// their Workspace status). A create row has no before.
func fillBefore(rows []core.TimelineRow) {
	type key struct{ entity, inc, source string }
	type last struct {
		id    string
		known bool
	}
	created := map[key]string{}
	set := map[key]map[string]last{}
	for i := range rows {
		r := &rows[i]
		k := key{r.EntityKey, r.Incarnation, r.Source}
		if set[k] == nil {
			set[k] = map[string]last{}
		}
		if r.Action == "create" {
			created[k] = r.SourceEventID
			for _, c := range r.Changed {
				set[k][c.Path] = last{r.SourceEventID, c.Known}
			}
			continue
		}
		for j := range r.Changed {
			c := &r.Changed[j]
			known, from := false, ""
			if l, ok := set[k][c.Path]; ok {
				known = l.known
				if known {
					from = l.id
				}
			} else if id, ok := created[k]; ok {
				known, from = true, id
			}
			c.BeforeKnown, c.BeforeFrom = &known, from
		}
		for _, c := range r.Changed {
			set[k][c.Path] = last{r.SourceEventID, c.Known}
		}
	}
}

// Write writes rows as JSON Lines.
func Write(w io.Writer, rows []core.TimelineRow) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	for i := range rows {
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

// flagAmbiguous flags order_ambiguous on every row of a tie whose rows come from different actors: the log
// cannot say which came first. A tie by one actor keeps the total order and no flag.
func flagAmbiguous(rows []core.TimelineRow) {
	actors := map[string]map[string]bool{}
	for i := range rows {
		k := TieKey(&rows[i])
		if actors[k] == nil {
			actors[k] = map[string]bool{}
		}
		actors[k][rows[i].Actor.RawIdentity] = true
	}
	for i := range rows {
		if len(actors[TieKey(&rows[i])]) > 1 && !slices.Contains(rows[i].Flags, core.FlagOrderAmbiguous) {
			rows[i].Flags = append(rows[i].Flags, core.FlagOrderAmbiguous)
			slices.Sort(rows[i].Flags)
		}
	}
}
