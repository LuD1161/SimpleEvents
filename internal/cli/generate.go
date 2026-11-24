package cli

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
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
	labels                   string
	seed                     int64
	telemetry, cpuprofile    string
	quiet                    bool
	config                   string
	allowReal                bool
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
	fromConfig := func(key string) string { return " (default: " + key + " in the configuration)" }
	srcHelp := "sources and weights, name=weight pairs separated by commas (default: mix in the configuration). Available: " + strings.Join(env.Registry.Names(), ", ")
	if len(optIn) > 0 {
		srcHelp += ". Opt-in (not in the default mix): " + strings.Join(optIn, ", ")
	}
	specs := []Spec{
		{"count", "n", "N", "100000", "events to generate, planted scenario events included; --duplicates re-deliveries and --poison records come on top. With the default --scenarios and --per-scenario, an N too small for every incident plants fewer (a note on stderr says so)"},
		{"sources", "", "MIX", mix, srcHelp},
		{"scenarios", "", "LIST", "all", "all, none, or comma-separated scenario names (see `simple-events scenarios`)"},
		{"per-scenario", "", "N", "3", "incidents per scenario"},
		{"days", "", "D", "7", "backfill window length in days, ending at --end"},
		{"start", "", "TIME", "", "window start: RFC 3339 time (2026-11-01T00:00:00Z), a date, or `now`"},
		{"end", "", "TIME", "now", "window end, same formats as --start"},
		{"rate", "", "N", "", "stream live at N events/second instead of backfilling"},
		{"duplicates", "", "F", ff(d.Duplicates), "fraction of events delivered twice" + fromConfig("delivery.duplicates")},
		{"late", "", "F", ff(d.Late), "fraction of events delivered 1-15 minutes late" + fromConfig("delivery.late")},
		{"poison", "", "RATE", "0", "extra labelled poison records per good event, e.g. 0.01 (0 = none)"},
		{"no-events", "", "RATE", "0", "extra label-only records per emitted event for real changes that leave no audit record, e.g. 0.01 (0 = none). They appear in --labels only, never in the output; needs --labels. See README: Changes with no event"},
		{"profile", "", "NAME", d.Profile, "delivery profile: steady, spiky (3-5 bursts at 10-50x rate) or outage (no deliveries for --outage-minutes, then the backlog floods out)" + fromConfig("delivery.profile")},
		{"outage-minutes", "", "M", ff(d.OutageMinutes), "outage length for --profile outage" + fromConfig("delivery.outage_minutes")},
		{"format", "", "NAME", "raw", "record shape for sources that offer several: raw, eventbridge or lookup (AWS)"},
		{"out", "o", "PATH", "-", "`-` stdout, file.jsonl or file.jsonl.gz, a directory with --layout bucket, or an http(s):// URL"},
		{"layout", "", "NAME", "jsonl", "jsonl, or bucket for the CloudTrail S3 and GCP log-export folder layouts"},
		{"batch", "", "N", "500", "records per HTTP POST"},
		{"http-header", "", "NAME=VALUE", "", "extra header on every POST when --out is an http(s):// URL, e.g. Authorization=Splunk 1234 (repeatable; Content-Type comes from --http-format)"},
		{"http-format", "", "NAME", "raw", "HTTP body shape when --out is an http(s):// URL: raw NDJSON records, splunk-hec ({\"time\", \"event\"} per record) or elastic-bulk (an index action per record)"},
		{"elastic-index", "", "NAME", "simple-events", "target index for --http-format elastic-bulk"},
		{"labels", "", "PATH", "", "write ground-truth labels (JSONL) here, one per emitted event, same order"},
		{"seed", "", "N", "1", "same seed and same arguments give byte-identical output; pin --end (--start with --rate); both default to now"},
		{"telemetry", "", "PATH", "", "write the run telemetry document (inputs, timings, throughput, counts, bytes) as JSON at exit"},
		{"cpuprofile", "", "PATH", "", "write a pprof CPU profile of the run"},
		{"quiet", "q", "", "", "no summary line on stderr"},
		configSpec, allowRealSpec,
	}
	c := &Command{Name: "generate", Summary: "generate events (backfill by default, live with --rate)", Usage: "generate [flags]", Specs: specs}
	c.bind = func(fs *flag.FlagSet) {
		fs.IntVar(&o.count, "count", 100000, "")
		fs.IntVar(&o.count, "n", 100000, "")
		fs.StringVar(&o.sources, "sources", mix, "")
		fs.StringVar(&o.scenarios, "scenarios", "all", "")
		fs.IntVar(&o.perScenario, "per-scenario", 3, "")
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
		fs.StringVar(&o.out, "o", "-", "")
		fs.StringVar(&o.layout, "layout", "jsonl", "")
		fs.IntVar(&o.batch, "batch", 500, "")
		fs.Var(&o.httpHeaders, "http-header", "")
		fs.StringVar(&o.httpFormat, "http-format", "raw", "")
		fs.StringVar(&o.elasticIndex, "elastic-index", "simple-events", "")
		fs.StringVar(&o.labels, "labels", "", "")
		fs.Int64Var(&o.seed, "seed", 1, "")
		fs.StringVar(&o.telemetry, "telemetry", "", "")
		fs.StringVar(&o.cpuprofile, "cpuprofile", "", "")
		fs.BoolVar(&o.quiet, "quiet", false, "")
		fs.BoolVar(&o.quiet, "q", false, "")
		fs.StringVar(&o.config, "config", "", "")
		fs.BoolVar(&o.allowReal, "allow-real-values", false, "")
		o.set = func(name string) bool { return isSet(fs, name) }
		c.captureArgs = func() map[string]any {
			m := map[string]any{}
			fs.VisitAll(func(f *flag.Flag) {
				if len(f.Name) > 1 { // skip one-letter aliases
					m[f.Name] = f.Value.(flag.Getter).Get()
				}
			})
			return m
		}
	}
	c.run = func(env *Env, _ []string) error { return runGenerate(env, o, c.captureArgs()) }
	return c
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
			if err != nil || f < 0 {
				return nil, fmt.Errorf("bad weight in --sources %q", part)
			}
			weight = f
		}
		out = append(out, core.Weighted{Name: name, Weight: weight})
	}
	return out, nil
}

// parseTime accepts RFC 3339, a bare date, a time without zone (read as UTC), or "now".
func parseTime(s string, now time.Time) (float64, error) {
	if s == "now" {
		return float64(now.UnixNano()) / 1e9, nil
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return float64(t.UnixNano()) / 1e9, nil
		}
	}
	return 0, fmt.Errorf("cannot parse time %q (use 2026-11-01T00:00:00Z, 2026-11-01 or now)", s)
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
	var start, end float64
	if o.rate > 0 {
		if o.start == "" {
			start = float64(now.UnixNano()) / 1e9
		} else if start, err = parseTime(o.start, now); err != nil {
			return zero, nil, 0, fmt.Errorf("--start: %w", err)
		}
		end = start + float64(o.count)/o.rate
	} else {
		end = float64(now.UnixNano()) / 1e9
		if o.end != "" {
			if end, err = parseTime(o.end, now); err != nil {
				return zero, nil, 0, fmt.Errorf("--end: %w", err)
			}
		}
		start = end - o.days*86400
		if o.start != "" {
			if start, err = parseTime(o.start, now); err != nil {
				return zero, nil, 0, fmt.Errorf("--start: %w", err)
			}
		}
	}
	if o.noEvents > 0 && o.labels == "" {
		return zero, nil, 0, fmt.Errorf("--no-events needs --labels: NoEvent changes are written to the labels stream only")
	}
	if o.poison > 0 && (o.layout == "bucket" || o.format != "raw") {
		return zero, nil, 0, fmt.Errorf("--poison needs --format raw and the jsonl layout: bucket files and envelopes can't carry invalid lines")
	}
	return engine.Plan{Count: o.count, Start: start, End: end, Mix: mix, Scenarios: names, PerScenario: o.perScenario,
		DuplicateRate: o.duplicates, LateRate: o.late, Rate: o.rate, Profile: o.profile, OutageMinutes: o.outageMinutes, NoEventRate: o.noEvents}, mix, len(names), nil
}

func runGenerate(env *Env, o *genOpts, args map[string]any) (err error) {
	w, origin, err := loadWorld(o.config, o.allowReal)
	if err != nil {
		return err
	}
	// Only the sources the configuration provides for are available; the default mix follows.
	cenv := *env
	cenv.Registry = env.Registry.For(w)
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
	plan, mix, nScen, err := buildPlan(&cenv, o, env.Now())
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
	if !o.quiet {
		say(env.Stderr, origin.Describe())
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
	c, inject, err := newCtx()
	if err != nil {
		return fail("%v", err)
	}

	var sink sinks.Sink
	switch {
	case isURL(o.out):
		if !slices.Contains(sinks.HTTPFormats, o.httpFormat) {
			return &ExitError{Code: 2, Msg: "simple-events generate: --http-format must be one of: " + strings.Join(sinks.HTTPFormats, ", ")}
		}
		sink = sinks.NewHTTPFormat(o.out, o.batch, o.httpHeaders.kv, o.httpFormat, o.elasticIndex)
	case o.layout == "bucket":
		sink = sinks.NewBucket(o.out, o.seed, 0)
	default:
		if sink, err = sinks.NewJSONL(o.out, env.Stdout); err != nil {
			return fail("%v", err)
		}
	}
	var labels sinks.Sink
	if o.labels != "" {
		if labels, err = sinks.NewJSONL(o.labels, env.Stdout); err != nil {
			return fail("%v", err)
		}
	}
	if o.cpuprofile != "" {
		f, err := os.Create(o.cpuprofile)
		if err != nil {
			return fail("%v", err)
		}
		defer func() { _ = f.Close() }()
		if err := pprof.StartCPUProfile(f); err != nil {
			return fail("%v", err)
		}
		defer pprof.StopCPUProfile()
	}

	cnt := telemetry.NewCounters(o.telemetry != "")
	format := o.format
	if o.layout == "bucket" {
		format = "raw"
	}
	wall0, cpu0 := time.Now(), cpuTime()
	status, runErr := engine.Run(env.Ctx, cenv.Registry, c, plan, engine.Options{
		Sink: sink, Labels: labels, Format: format, Pace: o.rate > 0, Inject: inject, Counters: cnt})
	// A small -n with the default scenarios plants fewer incidents instead of failing. The plan fails before any
	// event is written, so the run can start over with the same sinks. Explicit --scenarios or --per-scenario keep
	// the error: the caller asked for exactly that.
	var small *engine.CountTooSmallError
	if errors.As(runErr, &small) && !given("scenarios") && !given("per-scenario") {
		first := *small
		for errors.As(runErr, &small) && plan.PerScenario > 0 {
			if plan.PerScenario--; plan.PerScenario == 0 {
				plan.Scenarios, nScen = nil, 0
			}
			if c, inject, err = newCtx(); err != nil {
				return fail("%v", err)
			}
			status, runErr = engine.Run(env.Ctx, cenv.Registry, c, plan, engine.Options{
				Sink: sink, Labels: labels, Format: format, Pace: o.rate > 0, Inject: inject, Counters: cnt})
		}
		planted := "planted no scenarios"
		if plan.PerScenario > 0 {
			planted = fmt.Sprintf("planted %d per scenario instead", plan.PerScenario)
		}
		sayf(env.Stderr, "simple-events: note: -n %d is smaller than the %d events of %d incidents per scenario, so %s; raise -n, or set --per-scenario or --scenarios to choose\n",
			first.Count, first.ScenarioEvents, first.PerScenario, planted)
		args["per-scenario"] = plan.PerScenario
		if plan.PerScenario == 0 {
			args["scenarios"] = "none"
		}
	} else if small != nil {
		closeSinks(sink, labels)
		return usageErr("%v", runErr)
	}
	// Close even after a failure: a reader that went away makes the final flush fail the same way.
	closeErr := sink.Close()
	if labels != nil {
		closeErr = errors.Join(closeErr, labels.Close())
	}
	if closeErr != nil {
		if errors.Is(closeErr, syscall.EPIPE) {
			if status == engine.StatusOK {
				status = engine.StatusBrokenPipe
			}
		} else if runErr == nil && status != engine.StatusInterrupted {
			runErr, status = fmt.Errorf("close sinks: %w", closeErr), engine.StatusError
		}
	}
	wall, cpu := time.Since(wall0), cpuTime()-cpu0
	if o.telemetry != "" {
		doc := cnt.Build(telemetry.NewInputs(o.seed, args), status, wall, cpu, sink.Bytes(), labelBytes(labels))
		if werr := telemetry.Write(o.telemetry, doc); werr != nil {
			env.log().Error("could not write telemetry", "err", werr)
		}
	}
	if runErr != nil {
		return fail("%v", runErr)
	}
	if !o.quiet {
		s := cnt.Summary(wall, nScen, inject != nil)
		if o.profile != "steady" {
			s += "; profile=" + o.profile
		}
		say(env.Stderr, s)
	}
	return nil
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
	if o.count < 0 || o.perScenario < 0 {
		return usageErr("--count and --per-scenario must be >= 0")
	}
	if o.rate < 0 {
		return usageErr("--rate must be >= 0 (0 = backfill)")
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
	if o.profile == "outage" && o.outageMinutes <= 0 {
		return usageErr("--outage-minutes must be > 0 with --profile outage, got %v", o.outageMinutes)
	}
	return nil
}
