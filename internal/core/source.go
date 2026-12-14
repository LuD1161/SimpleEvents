package core

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Ev is one generated record plus the truth about it.
type Ev struct {
	TS     float64 // when it happened, epoch seconds
	Source string  // event source id, Source.Kind(), for example "aws.cloudtrail"
	// Record is the record exactly as the source would produce it. It must hold plain JSON values only:
	// map[string]any, []any (or other slices of plain values), string, bool, numbers, nil, or json.RawMessage.
	// encoding/json does not know vendor conventions (a protobuf Timestamp marshals as {"seconds":..,"nanos":..}
	// instead of RFC 3339, bytes become base64, time.Time is a struct), so a source that builds records from
	// protobuf or SDK types must marshal them with the vendor's own marshaller (protojson and so on) into a
	// json.RawMessage or a decoded map[string]any before setting Record. coretest.AssertPlainJSON enforces this
	// in every source's tests.
	Record  any
	Label   Label  // ground truth, written to the labels file
	Account string // AWS account id / GCP project id (bucket layouts)
	Region  string
	Log     string // log stream within the source (GCP audit log name); bucket layouts only
	// NoEvent marks a change that left no audit record: only Label is written (to the labels stream), there is no
	// output line, and Record is nil.
	NoEvent bool
	// Changes is the timeline truth of a change story's event: one entry per entity the event changes. nil on every
	// other event. It is written only to --timeline-truth, never to the output or the labels.
	Changes []Change
}

// Scenario is a labelled incident a source (or a story spanning sources) can inject.
type Scenario struct {
	Name       string
	Source     string // Kind of the owning source, or kinds joined with "+" for a cross-source story
	Summary    string
	Detections []string
	Stratus    string // Stratus Red Team technique id, when one exists
	Attack     string // MITRE ATT&CK technique id, when it maps
	Class      string // what the scenario is for: one of Classes (attack, misconfiguration, ...); copied to every label
	// Anchors lists, per detection id, the event names (docs/events.md row ids) of other steps of the incident on
	// which an alert is as good as one on the labelled step: the step that holds the discriminating evidence, or
	// the last step a sequence rule fires on. The labelled step is always an anchor; nil adds none. The engine
	// copies matches into Label.AnchorFor.
	Anchors map[string][]string
	// MaxSpan bounds the incident's length in seconds, from the first event to the last, at full scale. The engine
	// places the incident so [At, At+MaxSpan*Scale] lies inside the window before anything is generated. nil is
	// a span of 0 (one event, or every event at one time).
	MaxSpan func(w *world.World) float64
	// MinScale is the lowest scale the incident accepts. A window too short for it leaves the incident out with a
	// warning, and fails the run only when the scenario was named. 0 (the default) shrinks as far as needed.
	MinScale float64
	// Plan, optional, runs once the incident is placed and before any event exists: it binds the keys the incident
	// signs with and schedules the lifecycle changes the incident owns, on the run's credential plan. What it
	// returns is passed to Gen. An error (ErrNoSubject) leaves the incident out, as an unmet MinScale does.
	Plan func(p *Planner, s Slot) (Handles, error)
	// Gen builds the events of one incident at their final times: the first at s.At, none after s.Until, every
	// gap drawn at full length and multiplied by s.Scale. The engine never moves them.
	Gen func(c *Ctx, s Slot, h Handles) []Ev
	// GenAt is the older contract, for sources not moved to Gen yet: it builds the events of one incident starting
	// near ts (incident is "<name>-<n>"), the first event the earliest, and the engine squeezes and retimes them
	// through Source.Retime. A scenario sets Gen or GenAt, not both.
	GenAt func(c *Ctx, ts float64, incident string) []Ev
	// OptIn scenarios are planted only when named: --scenarios all leaves them out (the change stories, which
	// test change-timeline tools rather than detections).
	OptIn bool
}

// Slot is where the engine placed one incident: its first event is at At, its last at or before Until, and its
// gaps are drawn at full length and multiplied by Scale (1 unless the window is short). Incident is
// "<name>-<n>".
type Slot struct {
	At, Until, Scale float64
	Incident         string
}

// Handles is what a scenario's Plan secured for its Gen: each scenario defines its own (for example the key it
// signs with, or a revoked key and the key it pivots to).
type Handles any

// Span returns a MaxSpan of a fixed number of seconds.
func Span(seconds float64) func(*world.World) float64 {
	return func(*world.World) float64 { return seconds }
}

// SpanOf returns the scenario's MaxSpan in w, 0 when it declares none.
func (s Scenario) SpanOf(w *world.World) float64 {
	if s.MaxSpan == nil {
		return 0
	}
	return s.MaxSpan(w)
}

// Story reports whether the scenario spans several sources.
func (s Scenario) Story() bool { return strings.Contains(s.Source, "+") }

// Source produces baseline traffic and scenarios for one event source. A source registers itself with
// Default.Register from an init function, and is linked in by importing its package from sources/all.
type Source interface {
	// Name is the key used by --sources, for example "aws".
	Name() string
	// Kind is the event source id carried in Ev.Source and labels, for example "aws.cloudtrail".
	Kind() string
	// Baseline returns one routine event at ts (an unlabelled-by-scenario background record).
	Baseline(c *Ctx, ts float64) Ev
	// Scenarios lists this source's single-source scenarios, in documentation order.
	Scenarios() []Scenario
	// Retime moves e to ts: it sets e.TS and rewrites every timestamp inside e.Record consistently.
	// delta is ts minus the old e.TS (for fields such as receive times that keep a fixed offset).
	Retime(e *Ev, ts, delta float64)
}

// Configured is implemented by sources that need a section of the configuration. A source whose section is
// missing from the configuration in effect is unavailable for that run.
type Configured interface {
	Available(w *world.World) bool
}

// Available reports whether s can run in w.
func Available(s Source, w *world.World) bool {
	if cs, ok := s.(Configured); ok {
		return cs.Available(w)
	}
	return true
}

// Renderer is implemented by sources that can re-shape a record on output (for example AWS EventBridge
// envelopes). format is the --format value; unknown formats must return e.Record unchanged.
type Renderer interface {
	Render(c *Ctx, e *Ev, format string) any
}

// Registry holds the registered sources and cross-source stories.
type Registry struct {
	sources []Source
	stories []Scenario
	// scenarios compiled from scenario files for one run, by name, and their names in the order given
	files     map[string]Scenario
	fileOrder []string
}

// Default is the registry sources register themselves with.
var Default = &Registry{}

// Register adds a source. It panics on a duplicate name or kind: that is a programming error.
func (r *Registry) Register(s Source) {
	for _, o := range r.sources {
		if o.Name() == s.Name() || o.Kind() == s.Kind() {
			panic(fmt.Sprintf("core: source %q (%s) registered twice", s.Name(), s.Kind()))
		}
	}
	r.sources = append(r.sources, s)
	sort.Slice(r.sources, func(i, j int) bool { return r.sources[i].Name() < r.sources[j].Name() })
}

// RegisterStories adds cross-source scenarios. Each Scenario.Source lists the kinds it spans joined with "+".
func (r *Registry) RegisterStories(sc ...Scenario) {
	r.stories = append(r.stories, sc...)
	sort.SliceStable(r.stories, func(i, j int) bool { return r.stories[i].Name < r.stories[j].Name })
}

// For returns a registry holding only the sources available in w, and the stories whose every source is.
func (r *Registry) For(w *world.World) *Registry {
	out := &Registry{files: r.files, fileOrder: r.fileOrder}
	for _, s := range r.sources {
		if Available(s, w) {
			out.sources = append(out.sources, s)
		}
	}
	for _, st := range r.stories {
		ok := true
		for _, k := range strings.Split(st.Source, "+") {
			if _, found := out.ByKind(k); !found {
				ok = false
			}
		}
		if ok {
			out.stories = append(out.stories, st)
		}
	}
	return out
}

// Sources returns the sources sorted by name.
func (r *Registry) Sources() []Source { return append([]Source(nil), r.sources...) }

// ByName finds a source by its --sources key.
func (r *Registry) ByName(name string) (Source, bool) {
	for _, s := range r.sources {
		if s.Name() == name {
			return s, true
		}
	}
	return nil, false
}

// ByKind finds a source by its event source id.
func (r *Registry) ByKind(kind string) (Source, bool) {
	for _, s := range r.sources {
		if s.Kind() == kind {
			return s, true
		}
	}
	return nil, false
}

// Names lists the registered source names.
func (r *Registry) Names() []string {
	out := make([]string, len(r.sources))
	for i, s := range r.sources {
		out[i] = s.Name()
	}
	return out
}

// Scenarios lists every scenario: per-source ones in source-name order, then stories sorted by name.
func (r *Registry) Scenarios() []Scenario {
	var out []Scenario
	seen := map[string]bool{}
	pick := func(s Scenario) Scenario {
		if f, ok := r.files[s.Name]; ok {
			seen[s.Name] = true
			return f
		}
		return s
	}
	for _, s := range r.sources {
		for _, x := range s.Scenarios() {
			out = append(out, pick(x))
		}
	}
	for _, x := range r.stories {
		out = append(out, pick(x))
	}
	for _, n := range r.fileOrder {
		if !seen[n] {
			out = append(out, r.files[n])
		}
	}
	return out
}

// Scenario finds a scenario by name.
func (r *Registry) Scenario(name string) (Scenario, bool) {
	for _, s := range r.Scenarios() {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

// Selectable returns the names of scenarios whose every source is in names (source names), opt-in scenarios
// left out: what `--scenarios all` selects.
func (r *Registry) Selectable(names map[string]bool) []string {
	var out []string
	for _, sc := range r.Scenarios() {
		if sc.OptIn {
			continue
		}
		ok := true
		for _, k := range strings.Split(sc.Source, "+") {
			src, found := r.ByKind(k)
			if !found || !names[src.Name()] {
				ok = false
			}
		}
		if ok {
			out = append(out, sc.Name)
		}
	}
	return out
}

// Weighted is one entry of a source mix, in command-line order.
type Weighted struct {
	Name   string
	Weight float64
}

// With returns a copy of r that also holds the scenarios sc, compiled from scenario files for one run. A file
// whose name is a built-in scenario's replaces it for that run (a port of the Go scenario), and the names it
// replaced are returned. Two files with one name are an error.
func (r *Registry) With(sc ...Scenario) (*Registry, []string, error) {
	out := &Registry{sources: slices.Clone(r.sources), stories: slices.Clone(r.stories), files: map[string]Scenario{}}
	for k, v := range r.files {
		out.files[k] = v
	}
	var replaced []string
	for _, s := range sc {
		if _, dup := out.files[s.Name]; dup {
			return nil, nil, fmt.Errorf("two scenario files are named %q", s.Name)
		}
		if _, ok := out.Scenario(s.Name); ok {
			replaced = append(replaced, s.Name)
		}
		out.files[s.Name] = s
		out.fileOrder = append(out.fileOrder, s.Name)
	}
	return out, replaced, nil
}
