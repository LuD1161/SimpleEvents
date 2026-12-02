// Package sanity is the public half of the record-value checks: the Rule and Violation types, the environment a
// rule sees, the helpers rules use to read a decoded record, the single-value validators, and Register, which
// lets a source folder own its rules. The runner (Check) and the cross-source rules stay internal.
//
// A source registers its rules from its own package at init:
//
//	func init() { sanity.Register("aws.cloudtrail", Rules) }
//
// Experimental: may change before v1.0.
package sanity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Rule is one value-level check.
type Rule struct {
	ID          string // stable id, "<source>.<name>", for example aws.arn_syntax
	Source      string // event source id the rule applies to (Ev.Source), or "*" for every source
	Description string
	Citation    string // URL of the documentation the pattern comes from
	// Event checks one record and returns one message per problem (nil when the record is fine). Optional.
	Event func(x *Env, r *Rec) []string
	// Run checks properties of the whole run, such as uniqueness. Optional.
	Run func(x *Env, rs []*Rec) []Violation
}

// Violation is one failed rule on one event.
type Violation struct {
	Rule    string `json:"rule"`
	EventID string `json:"event_id"`
	Source  string `json:"source"`
	Message string `json:"message"`
}

func (v Violation) String() string {
	return fmt.Sprintf("%s [%s %s]: %s", v.Rule, v.Source, v.EventID, v.Message)
}

// Env is what a rule sees besides the record.
type Env struct {
	World           *world.World
	Start, End      float64
	AllowRealValues bool
	people          map[string]world.Person // by e-mail
}

// Person returns the configured person with e-mail address email.
func (x *Env) Person(email string) (world.Person, bool) {
	p, ok := x.people[strings.ToLower(email)]
	return p, ok
}

// NewEnv builds the rule environment over w (nil means the built-in default world) for the run window
// [start, end] in epoch seconds.
func NewEnv(w *world.World, start, end float64, allowRealValues bool) *Env {
	if w == nil {
		w = world.Default()
	}
	x := &Env{World: w, Start: start, End: end, AllowRealValues: allowRealValues, people: map[string]world.Person{}}
	for _, p := range w.People {
		x.people[strings.ToLower(p.Email())] = p
	}
	return x
}

// Rec is one decoded record plus the event it came from.
type Rec struct {
	Ev *core.Ev
	ID string         // Label.EventID, "" when null
	M  map[string]any // the record as plain JSON (numbers as json.Number)
}

// Decode turns e.Record into plain JSON values. Records may hold json.RawMessage or SDK-marshalled maps, so the
// record is encoded once and decoded with numbers kept exact.
func Decode(e *core.Ev) (*Rec, error) {
	r := &Rec{Ev: e}
	if e.Label.EventID != nil {
		r.ID = *e.Label.EventID
	}
	b, err := json.Marshal(e.Record)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&r.M); err != nil {
		return nil, err
	}
	return r, nil
}

// ---------------------------------------------------------------- registration

var (
	regMu sync.Mutex
	reg   = map[string]func() []Rule{}
)

// Register records the rules of the source with event kind source. Registering a kind twice panics.
func Register(source string, rules func() []Rule) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := reg[source]; dup {
		panic("sanity: rules for " + source + " registered twice")
	}
	reg[source] = rules
}

// Registered returns every registered source's rules, sources in kind order, each source's rules in its own
// order.
func Registered() []Rule {
	regMu.Lock()
	defer regMu.Unlock()
	kinds := make([]string, 0, len(reg))
	for k := range reg {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	var out []Rule
	for _, k := range kinds {
		out = append(out, reg[k]()...)
	}
	return out
}

// RegisteredKinds lists the kinds that registered rules, sorted.
func RegisteredKinds() []string {
	regMu.Lock()
	defer regMu.Unlock()
	kinds := make([]string, 0, len(reg))
	for k := range reg {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return kinds
}

// ---------------------------------------------------------------- helpers for rules

// Get walks a dotted path through nested objects. A numeric segment indexes an array.
func Get(m any, path string) any {
	cur := m
	for _, k := range strings.Split(path, ".") {
		switch v := cur.(type) {
		case map[string]any:
			cur = v[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(v) {
				return nil
			}
			cur = v[i]
		default:
			return nil
		}
	}
	return cur
}

// Str returns the string at path, "" when absent or not a string.
func Str(m any, path string) string {
	s, _ := Get(m, path).(string)
	return s
}

// Has reports whether path is present (it may hold null).
func Has(m any, path string) bool {
	i := strings.LastIndexByte(path, '.')
	parent := m
	if i >= 0 {
		parent = Get(m, path[:i])
	}
	pm, ok := parent.(map[string]any)
	if !ok {
		return false
	}
	_, ok = pm[path[i+1:]]
	return ok
}

// Obj returns the object at path, nil when absent.
func Obj(m any, path string) map[string]any {
	o, _ := Get(m, path).(map[string]any)
	return o
}

// Arr returns the array at path, nil when absent.
func Arr(m any, path string) []any {
	a, _ := Get(m, path).([]any)
	return a
}

// Num returns the number at path and whether it is a JSON number.
func Num(m any, path string) (json.Number, bool) {
	n, ok := Get(m, path).(json.Number)
	return n, ok
}

// RFC3339UTC parses s as RFC 3339 with a literal Z and returns epoch seconds. frac is the number of fractional
// digits required, or -1 for any (including none).
func RFC3339UTC(s string, frac int) (float64, error) {
	if !strings.HasSuffix(s, "Z") {
		return 0, fmt.Errorf("%q is not UTC (no trailing Z)", s)
	}
	if frac >= 0 {
		got := 0
		if i := strings.IndexByte(s, '.'); i >= 0 {
			got = len(s) - i - 2
		}
		if got != frac {
			return 0, fmt.Errorf("%q has %d fractional digits, want %d", s, got, frac)
		}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, fmt.Errorf("%q is not RFC 3339", s)
	}
	return float64(t.UnixNano()) / 1e9, nil
}

// ISOUTC formats epoch seconds for messages.
func ISOUTC(ts float64) string { return core.ISOMillis(ts) }

// Near reports whether two epoch times agree within tol seconds.
func Near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

// UniqueBy reports, as violations of rule, every non-duplicate record whose key was already seen in the run.
// Records the engine delivers twice on purpose (Label.Duplicate) are exempt: a re-delivery repeats its id.
func UniqueBy(rule string, rs []*Rec, key func(r *Rec) string) []Violation {
	seen := map[string]string{}
	var out []Violation
	for _, r := range rs {
		if r.Ev.Label.Duplicate {
			continue
		}
		k := key(r)
		if k == "" {
			continue
		}
		if prev, ok := seen[k]; ok {
			out = append(out, Violation{rule, r.ID, r.Ev.Source, fmt.Sprintf("%q already used by event %s", k, prev)})
			continue
		}
		seen[k] = r.ID
	}
	return out
}

// Errs drops empty messages.
func Errs(msgs ...string) []string {
	var out []string
	for _, m := range msgs {
		if m != "" {
			out = append(out, m)
		}
	}
	return out
}
