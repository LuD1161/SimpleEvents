package cli

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/cadence"
	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/progress"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
	"github.com/LuD1161/SimpleEvents/internal/timeline"
	"github.com/spf13/pflag"
)

type genOpts struct {
	count                    int
	sources, scenarios       string
	perScenario              int
	days                     float64
	start, end               string
	rate                     float64
	duplicates, late, poison float64
	noEvents                 float64
	profile                  string
	outageMinutes            float64
	format, out, layout      string
	batch                    int
	httpHeaders              headerList
	httpFormat, elasticIndex string
	httpRPS                  float64
	httpMaxBytes             int
	httpTimeout, httpFlush   time.Duration
	labels                   string
	timelineTruth            string
	scenarioFiles            []string
	strictSubjects           bool
	coverageOnce             bool
	fileScenarios            []string // the scenario names --scenario-file loaded, planted next to --scenarios
	seed                     int64
	telemetry, cpuprofile    string
	config                   string
	allowReal                bool
	progress                 string
	part, parts              int
	// set reports whether a flag was given; --sources and the delivery flags default to the configuration in effect
	set func(name string) bool
}

// defaultMix is the configuration's mix (mix:) over the sources available in reg, as a --sources value.
func defaultMix(reg *core.Registry, m config.Mix) string {
	var parts []string
	for _, nw := range m.Weights() {
		if _, ok := reg.ByName(nw.Name); ok && nw.Weight > 0 {
			parts = append(parts, nw.Name+"="+strconv.FormatFloat(nw.Weight, 'g', -1, 64))
		}
	}
	return strings.Join(parts, ",")
}

func newGenerate(env *Env) *Command {
	o := &genOpts{}
	def := config.Default()
	mix := defaultMix(env.Registry, def.Mix)
	optIn := []string{}
	for _, s := range env.Registry.Sources() {
		if !strings.Contains(","+mix, ","+s.Name()+"=") {
			optIn = append(optIn, s.Name())
		}
	}
	d := def.Delivery
	ff := func(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }
	fromConfig := func(key string) string { return "; the default comes from " + key + " in the configuration" }
	srcHelp := "sources and weights, name=weight pairs separated by commas (default: mix in the configuration). Available: " + strings.Join(env.Registry.Names(), ", ")
	if len(optIn) > 0 {
		srcHelp += ". Opt-in (not in the default mix): " + strings.Join(optIn, ", ")
	}
	specs := []Spec{
		{"count", "n", "N", "100000", "events to generate, planted scenario events included; --duplicates re-deliveries and --poison records come on top. With --scenarios all and the default --per-scenario, an N too small for every incident plants fewer (a warning on stderr says so)"},
		{"sources", "", "MIX", mix, srcHelp},
		{"scenarios", "", "LIST", "none", "attack scenarios to plant: none (ordinary traffic only), all, or comma-separated scenario names (see `simple-events scenarios`). Nothing is planted unless you ask. A scenario named here is planted even when its source is not in --sources"},
		{"per-scenario", "", "N", "3", "incidents per scenario. An incident that finds no free subject (every candidate is used by another incident or has no usable key at that time) is left out with a warning on stderr and counted in the telemetry (placement.left_out); a named scenario that plants none of its incidents fails the run"},
		{"strict-subjects", "", "", "", "fail the run when an incident of a scenario named in --scenarios finds no free subject, instead of leaving it out with a warning"},
		{"coverage-once", "", "", "", "replay every captured AWS API coverage run and documented synthetic posture-write run exactly once, in sorted service order and spread over the window: sets aws.events.api_run_once and leaves out aws.events.api_run (its drawn runs). Synthetic posture writes are available only here; they are not listed by `simple-events calls --where coverage` and do not enter routine api_run. The runs take the aws source's free slots, so -n must leave it enough: a warning names any run that did not finish. Backfill only"},
		{"days", "", "D", "7", "backfill window length in days, ending at --end"},
		{"start", "", "TIME", "", "window start: RFC 3339 time (2026-11-01T00:00:00Z), a date, or `now`. The window must lie between " + windowMinText + " and " + windowMaxText + ". With --rate, a start in the future waits until then (an info line on stderr says so)"},
		{"end", "", "TIME", "now", "window end, same formats as --start"},
		{"rate", "", "N", "", "stream live at N events/second instead of backfilling"},
		{"duplicates", "", "F", ff(d.Duplicates), "fraction of events delivered twice" + fromConfig("delivery.duplicates")},
		{"late", "", "F", ff(d.Late), "fraction of events delivered 1-15 minutes late" + fromConfig("delivery.late")},
		{"poison", "", "RATE", "0", "extra labelled poison records per good event, e.g. 0.01 (0 = none)"},
		{"no-events", "", "RATE", "0", "extra label-only records per emitted event for real changes that leave no audit record, e.g. 0.01 (0 = none). They appear in --labels only, never in the output; needs --labels. See docs/scoring.md: Changes with no event"},
		{"profile", "", "NAME", d.Profile, "delivery profile: steady, spiky (3-5 bursts at 10-50x rate) or outage (no deliveries for --outage-minutes, then the backlog floods out)" + fromConfig("delivery.profile")},
		{"outage-minutes", "", "M", ff(d.OutageMinutes), "outage length for --profile outage" + fromConfig("delivery.outage_minutes")},
		{"format", "", "NAME", "raw", "record shape for sources that offer several: raw, eventbridge or lookup (AWS)"},
		{"out", "o", "PATH", "-", "`-` stdout, file.jsonl or file.jsonl.gz, a directory with --layout bucket, or an http(s):// URL"},
		{"layout", "", "NAME", "jsonl", "jsonl, or bucket for the CloudTrail S3 and GCP log-export folder layouts"},
		{"batch", "", "N", "500", "records per HTTP POST"},
		{"http-header", "", "NAME=VALUE", "", "extra header on every POST, e.g. Authorization=Splunk <token> (repeatable; Content-Type comes from --http-format)"},
		httpFormatSpec, httpRPSSpec, httpMaxBytesSpec, httpTimeoutSpec, httpFlushIntervalSpec,
		{"labels", "", "PATH", "", "write ground-truth labels (JSONL) here: one per emitted event, plus label-only no_event lines (event_id null) for changes that left no record. Join labels to events on event_id, never on line number: the no_event lines sit between them, and --layout bucket and http(s) outputs do not keep one file in emission order. See docs/scoring.md"},
		{"scenario-file", "", "PATH", "", "plant the scenario written in this scenario file (repeatable). The file is checked first, as `scenarios check` does, and any error stops the run. Its incidents are planted --per-scenario times next to the --scenarios selection; one that finds no free subject is left out with a warning, and a file that plants none of them fails the run. See docs/scenario-files.md"},
		{"timeline-truth", "", "PATH", "", "write the change-timeline ground truth here: one JSONL row per entity each change changes, for the change stories (scenarios named change.*), the other planted scenarios, the credential plan and every successful AWS and GCP write, for `simple-events score-timeline`. See docs/timeline-truth.md"},
		{"parts", "", "M", "1", "split the run into M parts by delivery time, each written by its own run with --part; 1 = the whole run. Every part generates the same run from the same seed and arguments and writes only its slice of the window, so the parts' outputs and labels concatenated in part order are byte-identical to one unsplit run. With --timeline-truth, every part writes the whole truth file, identical in each. Backfill and the jsonl layout or an http(s) URL only. See docs/sending.md: A long run in parts"},
		{"part", "", "N", "0", "which part of --parts to write, 1 to M"},
		{"seed", "", "N", "1", "same seed and same arguments give byte-identical output; pin --end (--start with --rate); both default to now"},
		{"telemetry", "", "PATH", "", "write the run telemetry document (inputs, timings, throughput, counts, bytes) as JSON at exit"},
		{"cpuprofile", "", "PATH", "", "write a pprof CPU profile of the run"},
		configSpec, allowRealSpec, progressSpec,
	}
	c := &Command{Name: "generate", Summary: "generate events (backfill by default, live with --rate)", Usage: "generate [flags]", Specs: specs}
	c.bind = func(fs *pflag.FlagSet) {
		fs.IntVar(&o.count, "count", 100000, "")
		fs.StringVar(&o.sources, "sources", mix, "")
		fs.StringVar(&o.scenarios, "scenarios", "none", "")
		fs.IntVar(&o.perScenario, "per-scenario", 3, "")
		fs.BoolVar(&o.strictSubjects, "strict-subjects", false, "")
		fs.BoolVar(&o.coverageOnce, "coverage-once", false, "")
		fs.Float64Var(&o.days, "days", 7, "")
		fs.StringVar(&o.start, "start", "", "")
		fs.StringVar(&o.end, "end", "", "")
		fs.Float64Var(&o.rate, "rate", 0, "")
		fs.Float64Var(&o.duplicates, "duplicates", d.Duplicates, "")
		fs.Float64Var(&o.late, "late", d.Late, "")
		fs.Float64Var(&o.poison, "poison", 0, "")
		fs.Float64Var(&o.noEvents, "no-events", 0, "")
		fs.StringVar(&o.profile, "profile", d.Profile, "")
		fs.Float64Var(&o.outageMinutes, "outage-minutes", d.OutageMinutes, "")
		fs.StringVar(&o.format, "format", "raw", "")
		fs.StringVar(&o.out, "out", "-", "")
		fs.StringVar(&o.layout, "layout", "jsonl", "")
		fs.IntVar(&o.batch, "batch", 500, "")
		fs.Var(&o.httpHeaders, "http-header", "")
		fs.StringVar(&o.httpFormat, "http-format", httpFormatAuto, "")
		fs.Float64Var(&o.httpRPS, "http-rps", 0, "")
		fs.IntVar(&o.httpMaxBytes, "http-max-bytes", 0, "")
		fs.DurationVar(&o.httpTimeout, "http-timeout", sinks.DefaultRequestTimeout, "")
		fs.DurationVar(&o.httpFlush, "http-flush-interval", time.Second, "")
		fs.StringVar(&o.labels, "labels", "", "")
		fs.StringVar(&o.timelineTruth, "timeline-truth", "", "")
		fs.StringArrayVar(&o.scenarioFiles, "scenario-file", nil, "")
		fs.IntVar(&o.parts, "parts", 1, "")
		fs.IntVar(&o.part, "part", 0, "")
		fs.Int64Var(&o.seed, "seed", 1, "")
		fs.StringVar(&o.telemetry, "telemetry", "", "")
		fs.StringVar(&o.cpuprofile, "cpuprofile", "", "")
		fs.StringVar(&o.config, "config", "", "")
		fs.BoolVar(&o.allowReal, "allow-real-values", false, "")
		fs.StringVar(&o.progress, "progress", progress.ModeAuto, "")
		o.set = fs.Changed
		// The telemetry records every flag, the shared logging flags included, by its long name with its typed value.
		c.captureArgs = func() map[string]any {
			m := map[string]any{}
			fs.VisitAll(func(f *pflag.Flag) { m[f.Name] = flagValue(fs, f) })
			if c.root != nil {
				pf := c.root.PersistentFlags()
				pf.VisitAll(func(f *pflag.Flag) { m[f.Name] = flagValue(pf, f) })
			}
			redactArgs(m)
			return m
		}
	}
	c.run = func(env *Env, _ []string) error { return runGenerate(env, o, c.captureArgs()) }
	return c
}

// flagValue is a flag's value with its Go type (int, int64, float64, bool, string, or a custom value's Get).
func flagValue(fs *pflag.FlagSet, f *pflag.Flag) any {
	var v any
	var err error
	switch f.Value.Type() {
	case "int":
		v, err = fs.GetInt(f.Name)
	case "int64":
		v, err = fs.GetInt64(f.Name)
	case "float64":
		v, err = fs.GetFloat64(f.Name)
	case "bool":
		v, err = fs.GetBool(f.Name)
	default:
		if g, ok := f.Value.(interface{ Get() any }); ok {
			return g.Get()
		}
		return f.Value.String()
	}
	if err != nil {
		return f.Value.String()
	}
	return v
}

func parseMix(reg *core.Registry, s string) ([]core.Weighted, error) {
	var out []core.Weighted
	for _, part := range strings.Split(s, ",") {
		name, w, hasW := strings.Cut(strings.TrimSpace(part), "=")
		if _, ok := reg.ByName(name); !ok {
			return nil, fmt.Errorf("--sources: unknown source %q; choose from %s", name, strings.Join(reg.Names(), ", "))
		}
		weight := 1.0
		if hasW {
			f, err := strconv.ParseFloat(w, 64)
			if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("bad weight in --sources %q: a weight is a finite number >= 0", part)
			}
			weight = f
		}
		out = append(out, core.Weighted{Name: name, Weight: weight})
	}
	total := 0.0
	for _, w := range out {
		total += w.Weight
	}
	if math.IsInf(total, 0) {
		return nil, fmt.Errorf("--sources %q: the weights add up to more than the largest number; use smaller weights (only their ratios matter)", s)
	}
	if total <= 0 {
		return nil, fmt.Errorf("--sources %q: the weights must add up to more than zero", s)
	}
	return out, nil
}

// The generation window is bounded so every timestamp is representable everywhere it goes: times are handled as
// int64 nanoseconds in places, which only covers 1678 to 2262, and protobuf timestamps (GCP) start at year 1.
// The bounds leave room on both sides for late delivery and incident spread.
var (
	windowMin     = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	windowMax     = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	windowMinText = "1900-01-01"
	windowMaxText = "2200-01-01"
)

// inWindow reports whether sec (Unix seconds) lies in the allowed window. NaN and infinities do not.
func inWindow(sec float64) bool {
	return sec >= float64(windowMin.Unix()) && sec <= float64(windowMax.Unix())
}

// unixSec is t as Unix seconds, without the int64 nanosecond overflow of t.UnixNano outside 1678-2262.
func unixSec(t time.Time) float64 { return float64(t.Unix()) + float64(t.Nanosecond())/1e9 }

// timeFlag parses the time flag name (--start or --end) and checks it lies in the allowed window.
func timeFlag(name, s string, now time.Time) (float64, error) {
	sec, err := parseTime(s, now)
	if err != nil {
		return 0, fmt.Errorf("--%s: %w", name, err)
	}
	if !inWindow(sec) {
		return 0, fmt.Errorf("--%s %s is outside the supported window %s to %s", name, s, windowMinText, windowMaxText)
	}
	return sec, nil
}

// parseTime accepts RFC 3339, a bare date, a time without zone (read as UTC), or "now".
func parseTime(s string, now time.Time) (float64, error) {
	if s == "now" {
		return unixSec(now), nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return unixSec(t), nil
		}
	}
	return 0, fmt.Errorf("cannot parse time %q (use 2026-11-01T00:00:00Z, 2026-11-01 or now)", s)
}

// lenient is the set of scenario files' names: an incident of a file that finds no free subject, or no room in a
// short window, is left out with a warning instead of failing the run, as under --scenarios all.
func lenient(names []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// noneOfFile reports the scenarios of kind (scenario files, or scenarios named in --scenarios) that plant no
// incident in plan: dropped from it, or every incident left out.
func noneOfFile(kind string, files []string, plan engine.Plan, placement engine.Placement) error {
	left := map[string]int{}
	for _, l := range placement.LeftOut {
		left[l.Scenario]++
	}
	var none []string
	for _, n := range files {
		if !slices.Contains(plan.Scenarios, n) || plan.PerScenario == 0 || left[n] >= plan.PerScenario {
			none = append(none, n)
		}
	}
	if len(none) == 0 {
		return nil
	}
	return fmt.Errorf("%s %s planted no incident: no subject or room was free for any of them; try another --seed, a longer window or a larger -n",
		kind, strings.Join(none, ", "))
}

// BuildPlan turns the validated flags into a Plan. Exported through tests only.
func buildPlan(env *Env, o *genOpts, now time.Time) (engine.Plan, []core.Weighted, int, error) {
	var zero engine.Plan
	mix, err := parseMix(env.Registry, o.sources)
	if err != nil {
		return zero, nil, 0, err
	}
	inMix := map[string]bool{}
	for _, m := range mix {
		inMix[m.Name] = true
	}
	var names []string
	switch o.scenarios {
	case "all":
		names = env.Registry.Selectable(inMix)
	case "none":
	default:
		names = strings.Split(o.scenarios, ",")
	}
	// A scenario file is planted next to whatever --scenarios selects ("all" included), once.
	for _, n := range o.fileScenarios {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	var unknown []string
	for _, n := range names {
		if _, ok := env.Registry.Scenario(n); !ok {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		return zero, nil, 0, fmt.Errorf("--scenarios: unknown scenario(s): %s. Run `simple-events scenarios`", strings.Join(unknown, ", "))
	}
	if !slices.Contains(engine.Profiles, o.profile) {
		return zero, nil, 0, fmt.Errorf("--profile must be one of %s, got %q", strings.Join(engine.Profiles, ", "), o.profile)
	}
	if !slices.Contains([]string{"raw", "eventbridge", "lookup"}, o.format) {
		return zero, nil, 0, fmt.Errorf("--format must be raw, eventbridge or lookup, got %q", o.format)
	}
	if o.layout != "jsonl" && o.layout != "bucket" {
		return zero, nil, 0, fmt.Errorf("--layout must be jsonl or bucket, got %q", o.layout)
	}
	if err := checkRanges(o); err != nil {
		return zero, nil, 0, err
	}
	// The window is checked before anything is generated: a timestamp outside it would be wrong or fail to encode.
	var start, end float64
	if o.rate > 0 {
		start = unixSec(now)
		if o.start != "" {
			if start, err = timeFlag("start", o.start, now); err != nil {
				return zero, nil, 0, err
			}
		}
		end = start + float64(o.count)/o.rate
		if !inWindow(end) {
			return zero, nil, 0, fmt.Errorf("--rate %v: streaming -n %d events at that rate would run past %s; raise --rate or lower -n", o.rate, o.count, windowMaxText)
		}
	} else {
		end = unixSec(now)
		if o.end != "" {
			if end, err = timeFlag("end", o.end, now); err != nil {
				return zero, nil, 0, err
			}
		}
		if o.start != "" {
			if start, err = timeFlag("start", o.start, now); err != nil {
				return zero, nil, 0, err
			}
			if start >= end {
				return zero, nil, 0, fmt.Errorf("--start %s is not before --end %s: the window is empty or reversed", o.start, cmp.Or(o.end, "now"))
			}
		} else if start = end - o.days*86400; !inWindow(start) {
			return zero, nil, 0, fmt.Errorf("--days %v reaches back before %s from --end; lower --days or set --start", o.days, windowMinText)
		}
	}
	if o.noEvents > 0 && o.labels == "" {
		return zero, nil, 0, fmt.Errorf("--no-events needs --labels: NoEvent changes are written to the labels stream only")
	}
	if o.poison > 0 && (o.layout == "bucket" || o.format != "raw") {
		return zero, nil, 0, fmt.Errorf("--poison needs --format raw and the jsonl layout: bucket files and envelopes can't carry invalid lines")
	}
	return engine.Plan{Count: o.count, Start: start, End: end, Mix: mix, Scenarios: names, PerScenario: o.perScenario, Named: o.scenarios != "all", StrictSubjects: o.strictSubjects, Lenient: lenient(o.fileScenarios),
		DuplicateRate: o.duplicates, LateRate: o.late, Rate: o.rate, Profile: o.profile, OutageMinutes: o.outageMinutes, NoEventRate: o.noEvents}, mix, len(names), nil
}

func runGenerate(env *Env, o *genOpts, args map[string]any) (err error) {
	if o.coverageOnce && o.rate > 0 {
		return usageErr("--coverage-once plans its runs over a backfill window; it cannot be used with --rate")
	}
	w, origin, err := loadWorldWith(o.config, o.allowReal, func(c *config.Config) error {
		if !o.coverageOnce {
			return nil
		}
		if c.AWS == nil {
			return fmt.Errorf("--coverage-once needs the aws section in the configuration (%s)", o.config)
		}
		c.AWS.Events.APIRun, c.AWS.Events.APIRunOnce = nil, true
		return nil
	})
	if err != nil {
		return err
	}
	// Only the sources the configuration provides for are available; the default mix follows.
	cenv := *env
	cenv.Registry = env.Registry.For(w)
	var files []loadedFile
	if len(o.scenarioFiles) > 0 {
		reg, names, loaded, err := loadScenarioFiles(&cenv, o.scenarioFiles, w.Identities.LifecycleSettings().AllowUnverifiedOutcomes)
		if err != nil {
			return err
		}
		cenv.Registry, files = reg, loaded
		o.fileScenarios = names
		args["scenario-files"] = names
	}
	given := func(name string) bool { return o.set != nil && o.set(name) }
	// Delivery flags that were not given take their values from the configuration in effect.
	if !given("late") {
		o.late = w.Delivery.Late
	}
	if !given("duplicates") {
		o.duplicates = w.Delivery.Duplicates
	}
	if !given("profile") {
		o.profile = w.Delivery.Profile
	}
	if !given("outage-minutes") {
		o.outageMinutes = w.Delivery.OutageMinutes
	}
	// The telemetry records the values in effect, not the flag defaults.
	args["late"], args["duplicates"], args["profile"], args["outage-minutes"] = o.late, o.duplicates, o.profile, o.outageMinutes
	if !given("sources") {
		o.sources = defaultMix(cenv.Registry, w.Mix)
		args["sources"] = o.sources
	} else {
		for _, part := range strings.Split(o.sources, ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			_, known := env.Registry.ByName(name)
			if _, ok := cenv.Registry.ByName(name); known && !ok {
				return fail("source %q is not available: the configuration (%s) has no section for it", name, origin.Describe()[len("config: "):])
			}
		}
	}
	if o.noEvents > 0 && (!w.HasAWS || !w.HasGCP) {
		return fail("--no-events needs the aws and gcp sections in the configuration: NoEvent changes happen to their resources")
	}
	lg := env.log()
	dupNote := ""
	if given("scenarios") && o.scenarios != "all" && o.scenarios != "none" {
		var names, dups []string
		for _, n := range strings.Split(o.scenarios, ",") {
			if slices.Contains(names, n) {
				dups = append(dups, n)
				continue
			}
			names = append(names, n)
		}
		if len(dups) > 0 {
			dupNote = "--scenarios names " + strings.Join(dups, ", ") + " more than once; each scenario is planted --per-scenario times"
			o.scenarios = strings.Join(names, ",")
			args["scenarios"] = o.scenarios
		}
	}
	now := env.Now()
	plan, mix, nScen, err := buildPlan(&cenv, o, now)
	if err != nil {
		var ee *ExitError
		if errors.As(err, &ee) {
			return err
		}
		// Every buildPlan error is a flag value it cannot use: a usage error, like an unparsable flag.
		return usageErr("%v", err)
	}
	if o.layout == "bucket" && !isURL(o.out) && (o.out == "-" || o.out == "") {
		return usageErr("--layout bucket writes a folder tree: give the directory with -o DIR")
	}
	if o.layout == "bucket" {
		// Checked before any file is written: a source without a layout would otherwise fail the run at its first
		// event, with files already on disk.
		if err := checkBucketSources(cenv.Registry, plan); err != nil {
			return err
		}
	}
	if err := checkOut("generate", o.out); err != nil {
		return err
	}
	if err := checkProgressMode("generate", o.progress); err != nil {
		return err
	}
	if o.httpFormat, o.elasticIndex, err = checkHTTPFlags("generate", o.httpFormat, o.batch, o.out); err != nil {
		return err
	}
	if err := checkHTTPLimitFlags("generate", o.httpRPS, o.httpMaxBytes, given); err != nil {
		return err
	}
	if err := checkHTTPTimingFlags("generate", o.httpTimeout, o.httpFlush); err != nil {
		return err
	}
	// The telemetry records the HTTP limits in effect (flag, else configuration, else built-in), like the delivery flags.
	httpLim := resolveHTTPLimits(o.httpFormat, w.Delivery.HTTP, o.httpRPS, o.httpMaxBytes, given)
	args["http-rps"], args["http-max-bytes"] = httpLim.RequestsPerSecond, httpLim.MaxRequestBytes
	// Every output is checked before any is opened, so a usage error never truncates or leaves behind a file.
	var outs []output
	if !isURL(o.out) && o.layout != "bucket" {
		outs = append(outs, output{"out", o.out, true})
	}
	for _, f := range []output{{"labels", o.labels, true}, {"timeline-truth", o.timelineTruth, false}, {"telemetry", o.telemetry, false}, {"cpuprofile", o.cpuprofile, false}} {
		if f.path != "" {
			outs = append(outs, f)
		}
	}
	if err := checkOutputs(outs); err != nil {
		return err
	}
	lg.Info(origin.Describe())
	if dupNote != "" {
		lg.Warn(dupNote)
	}
	// Flags that the chosen mode does not use are named, instead of being dropped silently.
	if o.rate > 0 {
		for _, name := range []string{"end", "days"} {
			if given(name) {
				lg.Warn(fmt.Sprintf("--%s is ignored with --rate: the stream starts at --start (default now) and lasts -n/--rate seconds", name))
			}
		}
		if wait := time.Duration((plan.Start - unixSec(now)) * float64(time.Second)); wait >= time.Second {
			lg.Info(fmt.Sprintf("waiting until --start %s (%s from now) before streaming", unixTime(plan.Start), wait.Round(time.Second)))
		}
	} else if given("start") && given("days") {
		lg.Warn("--days is ignored when --start is given: the window runs from --start to --end")
	}
	if !isURL(o.out) {
		warnIgnoredHTTPFlags(env, o.out, given)
	} else if !given("http-format") {
		lg.Info(fmt.Sprintf("sending to %s as %s (from the URL; --http-format overrides)", sinks.RedactURL(o.out), o.httpFormat))
	}
	args["config_sha256"] = origin.SHA256
	// newCtx returns a fresh seeded context and poison injector, so a retried plan starts from the same state.
	newCtx := func() (*core.Ctx, engine.Injector, error) {
		c := core.NewCtxWorld(o.seed, w)
		if o.poison <= 0 {
			return c, nil, nil
		}
		if engine.NewInjector == nil {
			return nil, nil, errors.New("--poison is not available in this build yet")
		}
		names := make([]string, len(mix))
		for i, m := range mix {
			names[i] = m.Name
		}
		inject, err := engine.NewInjector(c, o.poison, names)
		return c, inject, err
	}
	// A small -n with --scenarios all plants fewer incidents instead of failing. Incidents are placed before any
	// event is generated, so the plan is fitted here, before any output is opened. Named scenarios or an explicit
	// --per-scenario keep the error: the caller asked for exactly that.
	fits := func() error {
		c, _, err := newCtx()
		if err != nil {
			return err
		}
		_, err = engine.Generate(cenv.Registry, c, plan)
		return err
	}
	var small *engine.CountTooSmallError
	var leftOut *engine.LeftOutError
	if err := fits(); errors.As(err, &leftOut) {
		return usageErr("%v", err)
	} else if errors.As(err, &small) {
		// Only --scenarios all is shrunk to fit; named scenarios or an explicit --per-scenario keep the error: the
		// caller asked for exactly that.
		if o.scenarios != "all" || given("per-scenario") {
			return usageErr("%v", err)
		}
		first := *small
		var leftOut []string
		// Shrinking aims at planted events of at most half of -n, so the run still holds routine traffic to tell the
		// incidents apart from, instead of nothing but attacks.
		count := plan.Count
		plan.Count = max(count/2, 1)
		err = fits()
		for errors.As(err, &small) && plan.PerScenario > 1 {
			plan.PerScenario--
			err = fits()
		}
		// One incident each still does not fit: keep, in registry order, every scenario that still fits next to the
		// ones kept so far, so a small run plants some incidents instead of none, and a large scenario does not
		// crowd out the small ones after it. Each check generates a run this small, which takes milliseconds.
		all := plan.Scenarios
		if errors.As(err, &small) {
			var kept, left []string
			for _, name := range all {
				plan.Scenarios = append(slices.Clone(kept), name)
				if errors.As(fits(), &small) {
					left = append(left, name)
				} else {
					kept = append(kept, name)
				}
			}
			plan.Scenarios, nScen = kept, len(kept)
			if len(kept) == 0 {
				plan.PerScenario = 0
			}
			leftOut = left
		}
		plan.Count = count
		planted := "planted no scenarios"
		switch {
		case plan.PerScenario > 0 && len(plan.Scenarios) < len(all):
			// Name whichever list is shorter, so a tiny -n does not print every scenario.
			which := "left out: " + strings.Join(leftOut, ", ")
			if len(plan.Scenarios) < len(leftOut) {
				which = "only " + strings.Join(plan.Scenarios, ", ")
			}
			planted = fmt.Sprintf("planted 1 incident each of %d of the %d scenarios (%s)", len(plan.Scenarios), len(all), which)
		case plan.PerScenario > 0:
			planted = fmt.Sprintf("planted %d per scenario instead", plan.PerScenario)
		}
		lg.Warn(fmt.Sprintf("-n %d is smaller than the %d events of %d incidents per scenario, so %s; raise -n to at least %d for all of them, or set --per-scenario or --scenarios to choose",
			first.Count, first.ScenarioEvents, first.PerScenario, planted, first.ScenarioEvents))
		if len(plan.Scenarios) < len(all) {
			args["scenarios"] = strings.Join(plan.Scenarios, ",")
		}
		args["per-scenario"] = plan.PerScenario
		if plan.PerScenario == 0 {
			plan.Scenarios = nil
			args["scenarios"] = "none"
		}
	}
	// Incidents a short window or a busy subject cannot hold are left out of --scenarios all with one warning
	// (named scenarios failed above for a window too short, or for no free subject under --strict-subjects).
	// Placement is read once, from a fit of the final plan.
	var placement engine.Placement
	plan.Report = &placement
	fitErr := fits()
	if fitErr == nil && len(placement.LeftOut) > 0 {
		var parts []string
		for _, l := range placement.LeftOut {
			parts = append(parts, l.Text())
		}
		lg.Warn(fmt.Sprintf("left out %d of %d incidents: %s", len(placement.LeftOut), len(placement.LeftOut)+placement.Placed, strings.Join(parts, "; ")))
	}
	// A scenario file or a scenario the caller named must plant at least one incident: a run with none of it is not
	// what was asked. Some left out is a warning (above); all of them, or a file the -n shrink dropped, fails before
	// any output.
	if fitErr == nil {
		if err := noneOfFile("scenario file", o.fileScenarios, plan, placement); err != nil {
			return usageErr("%v", err)
		}
		if plan.Named && o.scenarios != "none" && plan.PerScenario > 0 {
			if err := noneOfFile("scenario", strings.Split(o.scenarios, ","), plan, placement); err != nil {
				return usageErr("%v", err)
			}
		}
	}
	// the fits above generated the incidents too: the report counts the real run only
	for _, f := range files {
		f.stats.Reset()
	}
	c, inject, err := newCtx()
	if err != nil {
		return fail("%v", err)
	}

	// Files this run creates are removed again if it fails before generating anything.
	var created []string
	started := false
	defer func() {
		if !started {
			removeCreated(created)
		}
	}()
	openJSONL := func(path string) (*sinks.JSONL, error) {
		if path != "-" && willCreate(path) {
			created = append(created, path)
		}
		return sinks.NewJSONL(path, env.Stdout)
	}
	// Decided before the HTTP sink takes the logger: a live progress line needs the logger to write around it.
	ps, lg := setupProgress(env, o.progress, !isURL(o.out) && o.layout != "bucket" && o.out == "-")
	var sink sinks.Sink
	switch {
	case isURL(o.out):
		var flush time.Duration
		if o.rate > 0 { // a backfill sends full batches only
			flush = o.httpFlush
		}
		sink = sinks.NewHTTPOptions(o.out, o.batch, o.httpHeaders.kv, o.httpFormat, o.elasticIndex,
			sinks.HTTPOptions{Limits: &httpLim, Seed: o.seed, Logger: lg, Ctx: env.Ctx, Timeout: o.httpTimeout, FlushInterval: flush,
				HECSourcetypes: w.Delivery.HTTP.HECSourcetypes().BySource()})
	case o.layout == "bucket":
		opt := sinks.BucketOptions{}
		if b := w.Delivery.Bucket; b != nil {
			opt = sinks.BucketOptions{LagMin: b.LagMinSeconds, LagMax: b.LagMaxSeconds, Disorder: b.Disorder}
		}
		sink = sinks.NewBucket(o.out, o.seed, opt)
	default:
		if sink, err = openJSONL(o.out); err != nil {
			return fail("%v", err)
		}
	}
	var labels sinks.Sink
	if o.labels != "" {
		if labels, err = openJSONL(o.labels); err != nil {
			closeSinks(sink, nil)
			return fail("%v", err)
		}
	}
	if o.cpuprofile != "" {
		if willCreate(o.cpuprofile) {
			created = append(created, o.cpuprofile)
		}
		f, err := os.Create(o.cpuprofile)
		if err != nil {
			closeSinks(sink, labels)
			return fail("%v", err)
		}
		defer func() { _ = f.Close() }()
		if err := pprof.StartCPUProfile(f); err != nil {
			closeSinks(sink, labels)
			return fail("%v", err)
		}
		defer pprof.StopCPUProfile()
	}

	cnt := telemetry.NewCounters(o.telemetry != "")
	format := o.format
	if o.layout == "bucket" {
		format = "raw"
	}
	// Debug detail is logged once, before the run: never per event.
	lg.Debug("run", "seed", o.seed, "count", plan.Count, "rate", o.rate, "profile", o.profile)
	lg.Debug("window", "start", unixTime(plan.Start), "end", unixTime(plan.End))
	lg.Debug("sources", "mix", o.sources)
	lg.Debug("scenarios", "per_scenario", plan.PerScenario, "count", len(plan.Scenarios), "names", strings.Join(plan.Scenarios, ","))
	lg.Debug("output", "out", shownOut(o.out), "layout", o.layout, "format", format, "labels", o.labels, "telemetry", o.telemetry)
	if isURL(o.out) {
		lg.Debug("http", "format", o.httpFormat, "batch", o.batch, "requests_per_second", httpLim.RequestsPerSecond,
			"max_request_bytes", httpLim.MaxRequestBytes, "max_retries", httpLim.MaxRetries, "max_retry_wait", httpLim.MaxRetryWait,
			"timeout", o.httpTimeout, "flush_interval", o.httpFlush)
	}
	var truthRows []core.TimelineRow
	if o.timelineTruth != "" {
		plan.Timeline = &truthRows
	}
	part := partOf(o, plan)
	if part != nil {
		lg.Debug("part", "part", o.part, "parts", o.parts, "from", partBound(part.Lo), "to", partBound(part.Hi), "stop_at_end", part.StopAtHi)
	}
	wall0, cpu0 := time.Now(), cpuTime()
	memSampler := telemetry.StartMemSampler() // its own goroutine, nothing on the loop: the peaks for the summary and telemetry
	started = true
	defer watchSecondSignal(env.Ctx)()
	// The progress reporter only loads the atomic counters the loop keeps anyway, on its own goroutine.
	rep := ps.start("events", int64(plan.Count), nScen > 0, func() (int64, int64) { return cnt.Events.Load(), cnt.Planted.Load() })
	status, runErr := engine.Run(env.Ctx, cenv.Registry, c, plan, engine.Options{
		Sink: sink, Labels: labels, Format: format, Pace: o.rate > 0, Inject: inject, Counters: cnt, Part: part})
	rep.Stop() // clears the live line before anything else is logged
	// Close even after a failure: a reader that went away makes the final flush fail the same way.
	closeErr := sink.Close()
	if labels != nil {
		closeErr = errors.Join(closeErr, labels.Close())
	}
	if closeErr != nil {
		switch {
		case errors.Is(closeErr, syscall.EPIPE):
			if status == engine.StatusOK {
				status = engine.StatusBrokenPipe
			}
		case runErr == nil && status != engine.StatusInterrupted:
			runErr, status = fmt.Errorf("close sinks: %w", closeErr), engine.StatusError
		case status == engine.StatusInterrupted:
			lg.Warn(fmt.Sprintf("after the interrupt, the last records could not be written: %v", closeErr))
		}
	}
	wall, cpu := time.Since(wall0), cpuTime()-cpu0
	mem := memSampler.Stop()
	planned := cadence.Collect(c) // read once, after the loop
	if o.telemetry != "" {
		doc := cnt.Build(telemetry.NewInputs(o.seed, args), status, wall, cpu, sink.Bytes(), labelBytes(labels))
		doc.Planned = planned
		doc.Memory = &mem
		if ls, ok := engine.StatsOf(c); ok {
			doc.Lifecycle = &telemetry.LifecycleDoc{Principals: ls.Principals, Segments: ls.Segments, Transitions: ls.Transitions,
				TableBytes: ls.TableBytes, BuildSeconds: ls.BuildTime.Seconds(), PinnedRecords: ls.Pinned, DeadUses: ls.DeadUses,
				People: ls.People, Leaves: ls.Leaves, Deactivations: ls.Deactivations, Cleanups: ls.Cleanups, MissedCleanups: ls.MissedCleanups,
				OwnedLeaves: ls.OwnedLeaves,
				Binds:       ls.Scenario.Binds, Holds: ls.Scenario.Holds, Claims: ls.Scenario.Claims, Revokes: ls.Scenario.Revokes, Deletes: ls.Scenario.Deletes, Refusals: ls.Scenario.Refusals}
		}
		doc.Placement = &telemetry.PlacementDoc{Placed: placement.Placed, LeftOut: len(placement.LeftOut)}
		for _, l := range placement.LeftOut {
			doc.Placement.LeftOutIncidents = append(doc.Placement.LeftOutIncidents, telemetry.LeftOutDoc{Incident: l.Incident, Reason: l.Reason})
		}
		for _, f := range files {
			doc.ScenarioFiles = append(doc.ScenarioFiles, f.doc())
		}
		if hs, ok := sink.(*sinks.HTTP); ok {
			doc.HTTP = httpTelemetry(hs, o.httpFormat)
		}
		if part != nil {
			doc.Part = &telemetry.PartDoc{Part: o.part, Parts: o.parts, From: partTime(part.Lo), To: partTime(part.Hi),
				SkippedRecords: cnt.PartSkipped, StoppedEarly: cnt.PartStoppedEarly}
		}
		if werr := telemetry.Write(o.telemetry, doc); werr != nil {
			if runErr == nil {
				runErr = werr // the telemetry was asked for: a run without it is a failed run
			} else {
				lg.Error(werr.Error())
			}
		}
	}
	if runErr == nil && o.labels != "" {
		runErr = writeLabelManifest(o.labels, o.seed, args, plan.Start, plan.End) // what produced the labels file
	}
	if runErr == nil && o.timelineTruth != "" {
		if runErr = timeline.WriteFile(o.timelineTruth, truthRows); runErr == nil {
			lg.Info(timelineSummary(truthRows, o.timelineTruth))
		}
	}
	if runErr != nil {
		return fail("%v", runErr)
	}
	s := cnt.Summary(wall, nScen, inject != nil) + "; " + mem.Summary()
	if o.profile != "steady" {
		s += "; profile=" + o.profile
	}
	if part != nil {
		s += fmt.Sprintf("; part %d of %d (delivered %s to %s, %s records left to the other parts)", o.part, o.parts,
			partBound(part.Lo), partBound(part.Hi), telemetry.Comma(cnt.PartSkipped))
	}
	lg.Info(s)
	if nScen == 0 && o.scenarios == "none" {
		lg.Info("no attack scenarios planted (ordinary traffic only); add --scenarios all, or names from `simple-events scenarios`")
	}
	if hs, ok := sink.(*sinks.HTTP); ok {
		lg.Info(httpSummary(hs))
	}
	if note := cnt.PlantedNote(); note != "" {
		lg.Warn(note)
	}
	if status == engine.StatusOK {
		// One warning line for the whole run; the per-source detail (which sequences, how many slots) is debug.
		if ws := cadence.Warnings(planned, plan.Count); len(ws) > 0 {
			var srcs []string
			for _, w := range ws {
				src, _, _ := strings.Cut(w, ":")
				srcs = append(srcs, src)
				lg.Debug(w)
			}
			lg.Warn(fmt.Sprintf("-n %d is too small for all the routine changes and lookalikes the configuration plans in %s, so some were left out; "+
				"raise -n, or add -v for which ones and the -n each source needs", plan.Count, strings.Join(srcs, ", ")))
		}
	}
	if status == engine.StatusInterrupted {
		return interrupted(env.Ctx, "the output holds the records written before the signal, and the labels match them")
	}
	return nil
}

// shownOut is --out as it may appear in a message: an http(s) URL with its user info and query values masked.
func shownOut(out string) string {
	if isURL(out) {
		return sinks.RedactURL(out)
	}
	return out
}

// checkBucketSources rejects a --layout bucket run whose mix or scenarios include a source the bucket layouts
// cannot place (usage error, exit 2).
func checkBucketSources(reg *core.Registry, plan engine.Plan) error {
	var bad []string
	add := func(kind string) {
		if !slices.Contains(sinks.BucketKinds, kind) && !slices.Contains(bad, kind) {
			bad = append(bad, kind)
		}
	}
	for _, m := range plan.Mix {
		if src, ok := reg.ByName(m.Name); ok && m.Weight > 0 {
			add(src.Kind())
		}
	}
	for _, n := range plan.Scenarios {
		if sc, ok := reg.Scenario(n); ok {
			for _, k := range strings.Split(sc.Source, "+") {
				add(k)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return usageErr("--layout bucket supports the aws, gcp and okta sources only; %s has no bucket export layout: leave it out of --sources and --scenarios, or write JSONL or POST HTTP instead",
		strings.Join(bad, ", "))
}

// unixTime renders a plan time (Unix seconds) as RFC 3339 UTC for the debug log.
func unixTime(sec float64) string {
	return time.Unix(0, int64(sec*1e9)).UTC().Format(time.RFC3339Nano)
}

// closeSinks closes the sinks of a run that never started; there is nothing to flush and no error to report.
func closeSinks(sink, labels sinks.Sink) {
	_ = sink.Close()
	if labels != nil {
		_ = labels.Close()
	}
}

func labelBytes(s sinks.Sink) int64 {
	if s == nil {
		return 0
	}
	return s.Bytes()
}

// usageErr is a bad flag value: exit 2, the same code as an unparsable flag.
func usageErr(format string, a ...any) error {
	return &ExitError{Code: 2, Msg: "simple-events: " + fmt.Sprintf(format, a...)}
}

// checkRanges rejects values the flag parser accepts but the generator cannot honour.
// NaN compares false with everything, so finiteness is checked before any range.
func checkRanges(o *genOpts) error {
	for _, f := range []struct {
		name string
		v    float64
	}{{"days", o.days}, {"rate", o.rate}, {"duplicates", o.duplicates}, {"late", o.late},
		{"poison", o.poison}, {"no-events", o.noEvents}, {"outage-minutes", o.outageMinutes}} {
		if math.IsNaN(f.v) || math.IsInf(f.v, 0) {
			return usageErr("--%s must be a finite number, got %v", f.name, f.v)
		}
	}
	if o.batch < 1 {
		return usageErr("--batch must be at least 1, got %d", o.batch)
	}
	if o.count < 0 || o.perScenario < 0 {
		return usageErr("--count and --per-scenario must be >= 0")
	}
	if o.rate < 0 {
		return usageErr("--rate must be >= 0 (0 = backfill)")
	}
	// Guard rails against values that would exhaust memory before any check could run: a backfill keeps every
	// event's time in memory (8 bytes each), and each planted incident is at least one event.
	if o.rate == 0 && o.count > maxBackfillCount {
		return usageErr("-n %d is too large for a backfill: at most %d (a backfill keeps every event's time in memory, about 800 MB at the limit); use --rate to stream more", o.count, maxBackfillCount)
	}
	if o.perScenario > maxPerScenario {
		return usageErr("--per-scenario %d is too large: at most %d incidents per scenario", o.perScenario, maxPerScenario)
	}
	for _, f := range []struct {
		name string
		v    float64
	}{{"duplicates", o.duplicates}, {"late", o.late}, {"poison", o.poison}, {"no-events", o.noEvents}} {
		if f.v < 0 || f.v > 1 {
			return usageErr("--%s must be in [0, 1], got %v", f.name, f.v)
		}
	}
	if o.rate == 0 && o.start == "" && o.days <= 0 { // --start fixes the window, so --days is unused
		return usageErr("--days must be > 0 when --start is not set (backfill), got %v", o.days)
	}
	if err := checkParts(o); err != nil {
		return err
	}
	if o.profile == "outage" && o.outageMinutes <= 0 {
		return usageErr("--outage-minutes must be > 0 with --profile outage, got %v", o.outageMinutes)
	}
	return nil
}

// redacted replaces a secret in the recorded run arguments.
const redacted = sinks.Redacted

// redactArgs removes secrets from the arguments recorded in run telemetry: --http-header values (they carry
// tokens such as "Authorization=Splunk ...") and any user info or query values in an --out URL. Header names and
// the URL's scheme, host and path stay, so the run is still described.
func redactArgs(m map[string]any) {
	switch h := m["http-header"].(type) {
	case map[string]string:
		r := make(map[string]string, len(h))
		for k := range h {
			r[k] = redacted
		}
		m["http-header"] = r
	case map[string]any:
		r := make(map[string]any, len(h))
		for k := range h {
			r[k] = redacted
		}
		m["http-header"] = r
	}
	if s, ok := m["out"].(string); ok && isURL(s) {
		m["out"] = redactURL(s)
	}
}

// redactURL keeps a URL's scheme, host and path and masks its user info and query values.
func redactURL(s string) string { return sinks.RedactURL(s) }

// maxBackfillCount bounds -n for a backfill run (see checkRanges).
const maxBackfillCount = 100_000_000

// maxPerScenario bounds --per-scenario so planning cannot exhaust memory before the size check runs.
const maxPerScenario = 1_000_000

// maxParts bounds --parts: every part generates the whole run, so a split finer than this costs far more than it
// saves.
const maxParts = 1000

// checkParts validates --part and --parts. A split needs a backfill (a paced stream would sleep through the other
// parts' slices) and an output whose bytes depend only on the records written: the bucket layout spreads records
// over files by its own random lag and disorder, so its files would not add up.
func checkParts(o *genOpts) error {
	if o.parts < 1 || o.parts > maxParts {
		return usageErr("--parts must be between 1 and %d, got %d", maxParts, o.parts)
	}
	if o.parts == 1 {
		if o.part != 0 && o.part != 1 {
			return usageErr("--part %d needs --parts: give the number of parts with --parts M", o.part)
		}
		return nil
	}
	if o.part < 1 || o.part > o.parts {
		return usageErr("--parts %d needs --part N, from 1 to %d, got %d", o.parts, o.parts, o.part)
	}
	if o.rate > 0 {
		return usageErr("--parts splits a backfill: it cannot be used with --rate")
	}
	if o.layout == "bucket" {
		return usageErr("--parts needs the jsonl layout or an http(s) URL: --layout bucket places records by its own random lag, so parts would not add up to one run")
	}
	return nil
}

// partOf is the delivery-time slice part --part of --parts writes, or nil for an unsplit run. The bounds split the
// window into equal spans; each part computes them the same way, so neighbouring parts meet exactly. A part stops
// at the end of its slice unless it writes the timeline truth, which needs the whole stream.
func partOf(o *genOpts, plan engine.Plan) *engine.Part {
	if o.parts <= 1 {
		return nil
	}
	bound := func(k int) float64 { return plan.Start + (plan.End-plan.Start)*float64(k)/float64(o.parts) }
	p := &engine.Part{Lo: math.Inf(-1), Hi: math.Inf(1), StopAtHi: o.timelineTruth == ""}
	if o.part > 1 {
		p.Lo = bound(o.part - 1)
	}
	if o.part < o.parts {
		p.Hi = bound(o.part)
	}
	return p
}

// partTime renders a part bound for the telemetry: nil for an open end.
func partTime(sec float64) *string {
	if math.IsInf(sec, 0) {
		return nil
	}
	s := unixTime(sec)
	return &s
}

// partBound renders a part bound for the log: an open end as "the start" or "the end".
func partBound(sec float64) string {
	switch {
	case math.IsInf(sec, -1):
		return "the start"
	case math.IsInf(sec, 1):
		return "the end"
	}
	return unixTime(sec)
}
