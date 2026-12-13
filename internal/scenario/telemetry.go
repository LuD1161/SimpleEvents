package scenario

import (
	"encoding/json"
	"time"
)

// Telemetry is what one check records: counts, the time per phase, diagnostics by id, the derived span and
// squeeze, and the SHA-256 of every file read. It is gathered in memory and written once, at the end, by the
// caller (scenarios check --telemetry).
type Telemetry struct {
	FilesCompiled  int            `json:"files_compiled"`
	Fragments      int            `json:"fragments"`
	Expansions     int            `json:"expansions"`
	Variants       int            `json:"variants"`
	EventsCompiled int            `json:"events_compiled"`
	EventsChecked  int            `json:"events_checked"`
	StatePasses    int            `json:"state_passes"`
	Phases         PhaseTimes     `json:"phase_us"`
	Diagnostics    map[string]int `json:"diagnostics"`
	MaxSpanSeconds float64        `json:"max_span_seconds"`
	MinScale       float64        `json:"min_scale"`
	Files          []FileDigest   `json:"files"`
}

// PhaseTimes is the wall time of each phase.
type PhaseTimes struct {
	Parse, Resolve, Type, Expand, Meta, Time, State, Total time.Duration
}

// MarshalJSON writes each phase in microseconds.
func (p PhaseTimes) MarshalJSON() ([]byte, error) {
	us := func(d time.Duration) int64 { return d.Microseconds() }
	return json.Marshal(map[string]int64{"parse": us(p.Parse), "resolve": us(p.Resolve), "type": us(p.Type),
		"expand": us(p.Expand), "meta": us(p.Meta), "time": us(p.Time), "state": us(p.State), "total": us(p.Total)})
}

// FileDigest identifies one file a check read.
type FileDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}
