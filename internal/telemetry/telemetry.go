// Package telemetry records what a `generate` run did, for `--telemetry PATH`.
//
// Rules (AGENTS.md, "Evidence and telemetry"):
//   - In-memory counters only. No I/O until the run ends, then one JSON document is written.
//   - Nothing is sent anywhere. The file is the whole record.
//   - No timer call per event. Phase timing samples one loop iteration in SampleEvery (a fixed stride, so it
//     is deterministic and never touches the generator's RNG) and extrapolates.
//   - It never changes the generated output.
//
// A Counters value belongs to the goroutine that runs the generate loop. The scalar counters are atomic so a
// reader (for example a signal handler that wants a progress line) may load them at any time; the maps and the
// phase accumulators are not safe for concurrent use and are read only after the loop has stopped.
package telemetry

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/cadence"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// Version is the telemetry document format version. Fields may be added; a rename or removal bumps it.
const Version = 1

// SampleEvery is the phase-timing stride. It must be a power of two: the hot loop tests `iteration & SampleMask`.
const (
	SampleEvery = 1024
	SampleMask  = SampleEvery - 1
)

// Counters is everything the run counts.
type Counters struct {
	// Detailed adds the per-source, per-detection and per-poison counts and enables phase sampling.
	// Without it only the counters the stderr summary needs run.
	Detailed bool

	Events     atomic.Int64 // emitted events, poison and duplicates included
	Duplicates atomic.Int64
	Late       atomic.Int64
	Iterations atomic.Int64 // loop iterations = good events yielded by the engine
	NoEvents   atomic.Int64 // label-only NoEvent changes: not in Events, nothing was written to the output
	// Planted counts emitted scenario events (not baseline, not poison) as they are written, for the progress line.
	// The summary and the document use ByScenario, read after the loop.
	Planted atomic.Int64
	// PartSkipped counts the records (events, duplicates, poison and label-only lines) a --part run generated but
	// left to the other parts; PartStoppedEarly says it stopped at the end of its slice. Written by the loop only,
	// read after it.
	PartSkipped      int64
	PartStoppedEarly bool

	ByScenario  map[string]int64
	BySource    map[string]int64
	ByDetection map[string]int64
	ByPoison    map[string]int64
	ByNoEvent   map[string]int64 // NoEvent changes by reason

	Samples    int64 // sampled iterations (rendering and sink phases)
	GenSamples int64 // sampled generation gaps
	GenNS      int64
	RenderNS   int64
	SinkNS     int64
}

// NewCounters returns empty counters.
func NewCounters(detailed bool) *Counters {
	return &Counters{Detailed: detailed, ByScenario: map[string]int64{}, BySource: map[string]int64{},
		ByDetection: map[string]int64{}, ByPoison: map[string]int64{}, ByNoEvent: map[string]int64{}}
}

// Count records one emitted event.
func (c *Counters) Count(source string, l *core.Label) {
	c.Events.Add(1)
	c.ByScenario[l.Scenario]++
	if l.Scenario != "baseline" && l.Scenario != "poison" {
		c.Planted.Add(1)
	}
	if !c.Detailed {
		return
	}
	c.BySource[source]++
	for _, d := range l.Detections {
		c.ByDetection[d]++
	}
	if l.Duplicate {
		c.Duplicates.Add(1)
	}
	if l.DeliveredLate {
		c.Late.Add(1)
	}
	if l.Poison != "" {
		c.ByPoison[l.Poison]++
	}
}

// CountNoEvent records one NoEvent label. It runs for every such label, detailed or not: the reasons are the
// point of the counter, and a map increment is as cheap as the per-event counts.
func (c *Counters) CountNoEvent(reason string) {
	c.NoEvents.Add(1)
	c.ByNoEvent[reason]++
}

// Summary is the run summary logged on stderr, derived from the same counters.
func (c *Counters) Summary(d time.Duration, nScenarios int, poison bool) string {
	sec := max(d.Seconds(), 1e-6)
	n := c.Events.Load()
	s := fmt.Sprintf("%s events in %.1fs (%s/s)", Comma(n), sec, Comma(int64(float64(n)/sec)))
	if nScenarios > 0 { // a run with nothing planted says so in its own line, not "0 from 0 scenarios"
		s += fmt.Sprintf("; %s from %d scenarios", Comma(c.planted()), nScenarios)
	}
	if poison {
		s += ", " + Comma(c.ByScenario["poison"]) + " poison"
	}
	if ne := c.NoEvents.Load(); ne > 0 {
		s += "; " + Comma(ne) + " no-event labels"
	}
	return s
}

// PlantedNote warns when planted events are over a fifth of the run, and is empty otherwise. Real streams are
// almost all baseline, so precision measured on such a run reads higher than it would in production.
func (c *Counters) PlantedNote() string {
	n, scen := c.Events.Load(), c.planted()
	if n > 0 && scen*5 > n {
		return fmt.Sprintf("%d%% of the events are planted, far more than in a real stream, so precision will read high; raise -n for a more realistic mix", scen*100/n)
	}
	return ""
}

// planted counts the scenario events: everything but baseline and poison.
func (c *Counters) planted() int64 {
	scen := int64(0)
	for k, v := range c.ByScenario {
		if k != "baseline" && k != "poison" {
			scen += v
		}
	}
	return scen
}

// Comma formats n with thousands separators.
func Comma(n int64) string {
	s := fmt.Sprint(n)
	neg := ""
	if n < 0 {
		neg, s = "-", s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return neg + s
}

// Inputs is what the run was asked to do, recorded so a number can be regenerated.
type Inputs struct {
	PackageVersion string         `json:"package_version"`
	GitCommit      *string        `json:"git_commit"`
	Seed           int64          `json:"seed"`
	Args           map[string]any `json:"args"`
	Go             string         `json:"go"`
	Platform       string         `json:"platform"`
	CPUCount       int            `json:"cpu_count"`
}

// NewInputs fills the environment fields.
func NewInputs(seed int64, args map[string]any) Inputs {
	in := Inputs{PackageVersion: version.String(), Seed: seed, Args: args, Go: runtime.Version(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH, CPUCount: runtime.NumCPU()}
	if c := version.Commit(); c != "" {
		in.GitCommit = &c
	}
	return in
}

// Phases are the estimated seconds spent per phase. A nil field means nothing was sampled.
type Phases struct {
	Generation   *float64 `json:"generation"`
	Rendering    *float64 `json:"rendering"`
	SinkWrites   *float64 `json:"sink_writes"`
	Unattributed *float64 `json:"unattributed"`
}

type Timings struct {
	WallSeconds         float64 `json:"wall_seconds"`
	CPUSeconds          float64 `json:"cpu_seconds"`
	PhaseMethod         string  `json:"phase_method"`
	PhaseSampleIters    int64   `json:"phase_sample_iterations"`
	PhasesEstimatedSecs Phases  `json:"phases_estimated_seconds"`
}

type Throughput struct {
	EventsPerSecond float64 `json:"events_per_second"`
}

type CountsDoc struct {
	Events         int64            `json:"events"`
	BySource       map[string]int64 `json:"by_source"`
	ByScenario     map[string]int64 `json:"by_scenario"`
	ByDetection    map[string]int64 `json:"by_detection"`
	ByPoisonClass  map[string]int64 `json:"by_poison_class"`
	Duplicates     int64            `json:"duplicates"`
	LateDeliveries int64            `json:"late_deliveries"`
	NoEvents       int64            `json:"no_events"`
	NoEventReasons map[string]int64 `json:"no_events_by_reason"`
}

type BytesDoc struct {
	EventsWritten int64 `json:"events_written"`
	LabelsWritten int64 `json:"labels_written"`
}

// Document is the telemetry file.
type Document struct {
	TelemetryVersion int        `json:"telemetry_version"`
	Status           string     `json:"status"` // ok | broken_pipe | interrupted | error
	Inputs           Inputs     `json:"inputs"`
	Timings          Timings    `json:"timings"`
	Throughput       Throughput `json:"throughput"`
	Counts           CountsDoc  `json:"counts"`
	Bytes            BytesDoc   `json:"bytes"`
	// Memory is the run's peak heap and peak RSS (MemSampler), read once at the end.
	Memory *MemoryDoc `json:"memory,omitempty"`
	HTTP   *HTTPDoc   `json:"http,omitempty"` // only when --out is an http(s):// URL
	// Planned is, per source, what the clock-driven planner planned inside the window, started, finished and
	// dropped, per planned object (cadence.Stats). Counted once per sequence step, read once at the end.
	Planned []cadence.Stats `json:"planned"`
	// Lifecycle describes the run's credential plan. Read once at the end.
	Lifecycle *LifecycleDoc `json:"lifecycle,omitempty"`
	// Placement says how many incidents were planted and which were left out (a window too short for a scenario's
	// minimum scale, or no free subject). Read once, before the run starts.
	Placement *PlacementDoc `json:"placement,omitempty"`
	// ScenarioFiles is what --scenario-file loaded and rendered, one entry per file; absent when none was given.
	ScenarioFiles []ScenarioFileDoc `json:"scenario_files,omitempty"`
	// Part describes the slice a --part/--parts run wrote; absent for an unsplit run.
	Part *PartDoc `json:"part,omitempty"`
}

// PartDoc is one part of a run split with --part N --parts M: which slice of the delivery times it wrote and how
// many records it left to the other parts. Counts.Events holds what it wrote.
type PartDoc struct {
	Part  int `json:"part"`
	Parts int `json:"parts"`
	// From and To bound the delivery times the part wrote (RFC 3339, From inclusive, To exclusive). The first
	// part has no From and the last no To: they also take records delivered before or after the window.
	From           *string `json:"from"`
	To             *string `json:"to"`
	SkippedRecords int64   `json:"skipped_records"` // generated, but in another part's slice
	StoppedEarly   bool    `json:"stopped_early"`   // ended at the end of its slice instead of generating the rest
}

// ScenarioFileDoc counts one scenario file: how long checking and compiling it took, how many events its
// expansion holds, and what its incidents rendered.
type ScenarioFileDoc struct {
	Path           string  `json:"path"`
	SHA256         string  `json:"sha256"`
	Scenario       string  `json:"scenario"`
	EventsCompiled int     `json:"events_compiled"` // events in the compiled file
	CheckSeconds   float64 `json:"check_seconds"`   // static check and compile, once per run
	Incidents      int64   `json:"incidents"`       // incidents generated
	Records        int64   `json:"records"`         // events written as records
	NoEvents       int64   `json:"no_events"`       // events that left no record, written as NoEvent labels
	RenderSeconds  float64 `json:"render_seconds"`  // time in the file's Gen, all incidents
}

// PlacementDoc counts the incidents placed and left out.
type PlacementDoc struct {
	Placed           int          `json:"placed"`                       // incidents planted
	LeftOut          int          `json:"left_out"`                     // incidents left out
	LeftOutIncidents []LeftOutDoc `json:"left_out_incidents,omitempty"` // which, and why
}

// LeftOutDoc is one incident left out: its id and why (min_scale or no_subject).
type LeftOutDoc struct {
	Incident string `json:"incident"`
	Reason   string `json:"reason"`
}

// LifecycleDoc is what the run's credential plan held and what it caused. The plan's sizes and build time are
// measured once when it is frozen; the two counts are plain integers the run increments off the per-event path
// (once per pinned record placed, once per dead-key call) and copies here at the end.
type LifecycleDoc struct {
	Principals    int     `json:"principals"`     // principals planned
	Segments      int     `json:"segments"`       // key rows in the plan's tables
	Transitions   int     `json:"transitions"`    // planned changes inside the window
	TableBytes    int     `json:"table_bytes"`    // bytes of the hot-path tables and interned ids
	BuildSeconds  float64 `json:"build_seconds"`  // time to build and freeze the plan
	PinnedRecords int64   `json:"pinned_records"` // lifecycle records placed inside the window (they count toward -n)
	DeadUses      int64   `json:"dead_uses"`      // calls signed with a key no longer active: NoEvent auth_rejected, no record
	Binds         int     `json:"binds"`          // keys incidents bound to sign with
	Holds         int     `json:"holds"`          // binds that postponed a planned disable to the incident's last use
	Claims        int     `json:"claims"`         // principals incidents claimed
	Revokes       int     `json:"revokes"`        // keys incidents disabled
	Deletes       int     `json:"deletes"`        // keys incidents deleted
	Refusals      int     `json:"refusals"`       // binds, claims and revokes refused (the incident tried another subject or was left out)
	// Offboarding, counted once when the plan is frozen.
	People         int `json:"people"`          // people planned
	Leaves         int `json:"leaves"`          // people who leave inside the window
	Deactivations  int `json:"deactivations"`   // IdP deactivations inside the window
	Cleanups       int `json:"cleanups"`        // principals whose offboarding cleanup deletes them inside the window
	MissedCleanups int `json:"missed_cleanups"` // offboarding cleanups due inside the window that never happen
	OwnedLeaves    int `json:"owned_leaves"`    // leaves an incident owns
}

// HTTPDoc is what the HTTP output sent and how it was limited. The counters are kept per request by the sink,
// never per event, and copied here once at the end of the run.
type HTTPDoc struct {
	Format              string  `json:"format"`
	Requests            int64   `json:"requests"`                  // POSTs sent, retries included
	Retries             int64   `json:"retries"`                   // POSTs that resent a failed one
	Responses429        int64   `json:"responses_429"`             // 429 Too Many Requests
	Responses503        int64   `json:"responses_503"`             // 503 Service Unavailable
	BytesSent           int64   `json:"bytes_sent"`                // request body bytes, every attempt counted
	BatchesSplitBySize  int64   `json:"batches_split_by_size"`     // batches sent early to stay under max_request_bytes
	BackoffSeconds      float64 `json:"backoff_seconds"`           // waiting between retries (Retry-After or backoff)
	ThrottleSeconds     float64 `json:"throttle_seconds"`          // waiting for the requests-per-second limit
	RequestsPerSecond   float64 `json:"limit_requests_per_second"` // the limits in effect
	MaxRequestBytes     int     `json:"limit_max_request_bytes"`
	MaxRetries          int     `json:"limit_max_retries"`
	MaxRetryWaitSeconds float64 `json:"limit_max_retry_wait_seconds"`
	// TimedFlushes counts partial batches sent by --http-flush-interval in stream mode (absent when 0).
	TimedFlushes int64 `json:"timed_flushes,omitempty"`
	// Elastic bulk item outcomes inside 2xx responses, present for --http-format elastic-bulk only: items answered
	// 429 or 5xx and resent, and items not indexed (rejected, or still failing when the retries ran out).
	BulkItemsRetried  *int64 `json:"bulk_items_retried,omitempty"`
	BulkItemsRejected *int64 `json:"bulk_items_rejected,omitempty"`
}

// Round6 rounds to microseconds, as every seconds value in the document is.
func Round6(f float64) float64 { return round6(f) }

func estimate(sampledNS, n, iterations int64) *float64 {
	if n == 0 {
		return nil
	}
	v := round6(float64(sampledNS) / float64(n) * float64(iterations) / 1e9)
	return &v
}

func round6(f float64) float64 { return float64(int64(f*1e6+0.5)) / 1e6 }

// Build assembles the document once the run has ended.
func (c *Counters) Build(in Inputs, status string, wall, cpu time.Duration, eventBytes, labelBytes int64) Document {
	it := c.Iterations.Load()
	gen := estimate(c.GenNS, c.GenSamples, it)
	render := estimate(c.RenderNS, c.Samples, it)
	sink := estimate(c.SinkNS, c.Samples, it)
	var unattributed *float64
	if c.Samples > 0 {
		att := 0.0
		for _, p := range []*float64{gen, render, sink} {
			if p != nil {
				att += *p
			}
		}
		u := round6(max(wall.Seconds()-att, 0))
		unattributed = &u
	}
	n := c.Events.Load()
	return Document{
		TelemetryVersion: Version, Status: status, Inputs: in,
		Timings: Timings{
			WallSeconds: round6(wall.Seconds()), CPUSeconds: round6(cpu.Seconds()),
			PhaseMethod:         fmt.Sprintf("sampled 1 in %d loop iterations with a monotonic clock, mean scaled to all iterations; no timer call on the other iterations", SampleEvery),
			PhaseSampleIters:    c.Samples,
			PhasesEstimatedSecs: Phases{gen, render, sink, unattributed},
		},
		Throughput: Throughput{EventsPerSecond: float64(int64(float64(n)/max(wall.Seconds(), 1e-6)*10)) / 10},
		Counts: CountsDoc{Events: n, BySource: c.BySource, ByScenario: c.ByScenario, ByDetection: c.ByDetection,
			ByPoisonClass: c.ByPoison, Duplicates: c.Duplicates.Load(), LateDeliveries: c.Late.Load(), NoEvents: c.NoEvents.Load(), NoEventReasons: c.ByNoEvent},
		Bytes: BytesDoc{eventBytes, labelBytes},
	}
}

// Write is the only telemetry I/O: one file, once, at exit.
func Write(path string, d Document) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("encode telemetry: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("write telemetry: %w", err)
	}
	return nil
}

var epoch = time.Now()

// Now is a monotonic nanosecond clock for phase sampling.
func Now() int64 { return int64(time.Since(epoch)) }
