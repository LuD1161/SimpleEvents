package cli

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/progress"
	"github.com/LuD1161/SimpleEvents/internal/score"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
	"github.com/LuD1161/SimpleEvents/internal/ui"
	"github.com/spf13/pflag"
)

func newScenarios() *Command {
	var so scenarioOpts
	return &Command{Name: "scenarios", Summary: "show every attack scenario: its class, source and the detection ids it should trigger; check, plan or describe scenario files",
		Usage:      "scenarios | scenarios check FILE... [--telemetry FILE] [--config FILE] [--allow-unverified-outcomes] | scenarios check --list | scenarios plan FILE | scenarios schema",
		Positional: []string{"check|plan|schema", "FILE"}, Specs: scenarioSpecs,
		bind: so.bind,
		run: func(env *Env, pos []string) error {
			if len(pos) > 0 {
				return runScenarioCommand(env, pos, so)
			}
			listScenarios(env)
			return nil
		}}
}

// listScenarios prints one row per registered scenario with the fields to grep for, then its description wrapped
// and indented below it.
func listScenarios(env *Env) {
	st := ui.For(env.Stdout, flagFromArgs(env.rawArgs, colorSpec.Long))
	width := st.Width
	wName, wClass, wSource := len("SCENARIO"), len("CLASS"), len("SOURCE")
	for _, s := range env.Registry.Scenarios() {
		wName, wClass, wSource = max(wName, len(s.Name)), max(wClass, len(s.Class)), max(wSource, len(s.Source))
	}
	row := func(name, class, source, det string) string {
		return strings.TrimRight(ui.PadRight(name, wName)+"  "+ui.PadRight(class, wClass)+"  "+ui.PadRight(source, wSource)+"  "+det, " ")
	}
	say(env.Stdout, st.Dim(row("SCENARIO", "CLASS", "SOURCE", "DETECTION IDS")))
	for _, s := range env.Registry.Scenarios() {
		det := strings.Join(s.Detections, ", ")
		if det == "" {
			det = "-"
		}
		class := s.Class
		if class == "" {
			class = "-"
		}
		say(env.Stdout, row(st.Bold(s.Name), class, s.Source, det))
		for _, ln := range ui.Wrap(s.Summary, width-4) {
			say(env.Stdout, "    "+ln)
		}
	}
}

func newWorld() *Command {
	var out, cfg string
	var allowReal bool
	specs := []Spec{{"out", "o", "DIR", "world", "directory to write world.json and terraform/<account>.tfstate into"}, configSpec, allowRealSpec}
	return &Command{Name: "world", Summary: "write the fictional company every event is about (people, accounts, repositories) and its Terraform state, to inspect or to feed a scanner", Usage: "world [flags]", Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.StringVar(&out, "out", "world", "")
			fs.StringVar(&cfg, "config", "", "")
			fs.BoolVar(&allowReal, "allow-real-values", false, "")
		},
		run: func(env *Env, _ []string) error {
			w, origin, err := loadWorld(cfg, allowReal)
			if err != nil {
				return err
			}
			env.log().Info(origin.Describe())
			if err := os.MkdirAll(filepath.Join(out, "terraform"), 0o755); err != nil {
				return fail("%v", err)
			}
			if err := writeJSON(filepath.Join(out, "world.json"), w.Describe()); err != nil {
				return fail("%v", err)
			}
			for _, st := range w.TerraformStates() {
				if err := writeJSON(filepath.Join(out, "terraform", st.Key+".tfstate"), st.State); err != nil {
					return fail("%v", err)
				}
			}
			env.log().Info(fmt.Sprintf("wrote %s and %s", filepath.Join(out, "world.json"), filepath.Join(out, "terraform", "*.tfstate")))
			return nil
		}}
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

type gateList []score.Gate

func (g *gateList) String() string { return "" }
func (g *gateList) Type() string   { return "gate" }
func (g *gateList) Set(s string) error {
	v, err := score.ParseGate(s)
	if err != nil {
		return err
	}
	*g = append(*g, v)
	return nil
}

// headerList collects repeatable --http-header NAME=VALUE flags. Content-Type is rejected: it comes from the
// chosen --http-format.
type headerList struct{ kv map[string]string }

func (h *headerList) String() string {
	parts := make([]string, 0, len(h.kv))
	for k, v := range h.kv {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func (h *headerList) Get() any { return h.kv }

func (h *headerList) Type() string { return "header" }

func (h *headerList) Set(s string) error {
	name, value, ok := strings.Cut(s, "=")
	if !ok || name == "" || value == "" {
		return errors.New("must be NAME=VALUE")
	}
	if strings.EqualFold(name, "Content-Type") {
		return errors.New("Content-Type comes from --http-format")
	}
	if err := headerError(name, value); err != nil {
		return err
	}
	if h.kv == nil {
		h.kv = map[string]string{}
	}
	h.kv[name] = value
	return nil
}

func newScore() *Command {
	var truth, preds string
	var asJSON, allowEmpty bool
	var match string
	var only []string
	var explain int
	var under, over gateList
	specs := []Spec{
		{"truth", "", "PATH", "", "labels JSONL from `generate --labels` (required)"},
		{"predictions", "", "PATH", "", "predictions JSONL, one row per event_id (required)"},
		{"match", "", "MODE", score.DefaultMatch, "incident: a detection counts once per incident, so an alert on any step of an attack counts as one hit; event: one positive per labelled event, found by an alert on that event or on one of the incident's anchor events for the detection (anchor_for), for exactly-once and per-event work (values: " + strings.Join(score.MatchModes, ", ") + ")"},
		{"detections", "", "ID,ID", "", "score only these detection ids (comma-separated): per-id rows, the micro average, incident recall and detection gates leave the others out; attribution, ClickOps and platform alerts are unchanged"},
		{"explain", "", "N", "0", "after the report, list up to N false positives and N misses, one line each with the event_id, detection, scenario, incident, source and attribution from the truth label, and LOOKALIKE=name on a false positive that fell on a planted benign lookalike (0: off)"},
		{"json", "", "", "", "print machine-readable JSON instead of a table"},
		{"fail-under", "", "METRIC=VALUE", "", "exit 1 if METRIC is below VALUE, e.g. detection_f1=0.9 (repeatable). METRIC is one of: " + strings.Join(score.MetricNames, ", ") + " (ID is a detection id; incident_recall needs --match incident)"},
		{"fail-over", "", "METRIC=VALUE", "", "exit 1 if METRIC is above VALUE, e.g. platform_alerts=0 (repeatable); same metric names as --fail-under"},
		{"allow-empty-predictions", "", "", "", "do not fail when the predictions file has no rows (by default that is an error: the detector under test most likely produced nothing)"},
	}
	return &Command{Name: "score", Summary: "score predictions against a ground-truth labels file", Usage: "score --truth FILE --predictions FILE [flags]", Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.StringVar(&truth, "truth", "", "")
			fs.StringVar(&preds, "predictions", "", "")
			fs.StringVar(&match, "match", score.DefaultMatch, "")
			fs.StringSliceVar(&only, "detections", nil, "")
			fs.IntVar(&explain, "explain", 0, "")
			fs.BoolVar(&asJSON, "json", false, "")
			fs.Var(&under, "fail-under", "")
			fs.Var(&over, "fail-over", "")
			fs.BoolVar(&allowEmpty, "allow-empty-predictions", false, "")
		},
		run: func(env *Env, _ []string) error {
			if truth == "" || preds == "" {
				return &ExitError{Code: 2, Msg: "simple-events score: --truth and --predictions are required"}
			}
			if match != score.MatchEvent && match != score.MatchIncident {
				return &ExitError{Code: 2, Msg: "simple-events score: --match must be one of: " + strings.Join(score.MatchModes, ", ")}
			}
			if explain < 0 {
				return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events score: invalid value \"%d\" for --explain: must be 0 (off) or a number of lines", explain)}
			}
			tr, err := readTruth(truth)
			if err != nil {
				return fail("score: %v", err)
			}
			pr, err := readPreds(preds)
			if err != nil {
				return fail("score: %v", err)
			}
			if len(pr) == 0 && !allowEmpty {
				return fail("score: %s has no predictions; pass --allow-empty-predictions if that is expected", preds)
			}
			if err := checkDetectionFilter(only, tr, truth); err != nil {
				return err
			}
			opts := score.Options{Match: match, Detections: only}
			res := score.ScoreOpts(tr, pr, opts)
			// Refuse inputs that cannot be what the caller meant, instead of printing a confident score of nothing.
			if res["events"].(int) == 0 && res["visibility_gap"].(map[string]any)["total"].(int) == 0 {
				return fail("score: %s has no label rows; pass the labels file written by `generate --labels`, not the events file or a predictions file", truth)
			}
			if n := len(pr); n > 0 && res["unknown_predictions"].(int) == n {
				return fail("score: none of the %d predictions in %s has an event_id that is in %s; are --truth and --predictions swapped, or from different runs?", n, preds, truth)
			}
			manifest, err := readLabelManifest(truth)
			if err != nil {
				return fail("score: %v", err)
			}
			if manifest != nil {
				res["truth_manifest"] = manifest
				if w := manifestWarning(manifest, truth); w != "" {
					env.log().Warn(w)
				}
			}
			fails := score.CheckGates(res["metrics"].(map[string]float64), res["metrics_na"].([]string), under, over)
			if fails == nil {
				fails = []string{}
			}
			res["gates"] = map[string]any{"passed": len(fails) == 0, "failures": fails}
			warnSmallGates(env.log(), res["small_denominators"].(map[string]int), under, over)
			var fps, misses []score.ExplainRow
			if explain > 0 {
				fps, misses = score.Explain(tr, pr, opts)
				res["explain"] = map[string]any{"false_positives": fps[:min(explain, len(fps))], "false_positives_total": len(fps),
					"false_positives_on_lookalikes": score.LookalikeFPs(fps),
					"misses":                        misses[:min(explain, len(misses))], "misses_total": len(misses)}
			}
			// Before the report, so it is not missed below it: it usually explains a surprising score.
			warnUnknownDetections(env.log(), tr, pr)
			if asJSON {
				b, err := json.MarshalIndent(res, "", "  ")
				if err != nil {
					return fail("%v", err)
				}
				say(env.Stdout, string(b))
			} else {
				st := ui.For(env.Stdout, flagFromArgs(env.rawArgs, colorSpec.Long))
				say(env.Stdout, score.RenderStyled(res, st, under, over))
				if explain > 0 {
					say(env.Stdout, "\n"+score.RenderExplain(fps, misses, explain))
				}
				// The gates last, so the verdict the exit code carries is the last thing on screen.
				if gl := score.GateLines(res, under, over, st); len(gl) > 0 {
					say(env.Stdout, "\n"+st.Bold("GATES"))
					for _, ln := range gl {
						say(env.Stdout, "  "+ln)
					}
				}
			}
			for _, f := range fails {
				env.log().Error("FAIL: " + f)
			}
			if len(fails) > 0 {
				return &ExitError{Code: 1}
			}
			return nil
		}}
}

// warnSmallGates warns about every gate checked against a ratio with a small denominator: with 3 positives a
// recall gate can only see 0, 0.33, 0.67 or 1, so passing or failing it says little.
func warnSmallGates(lg *slog.Logger, small map[string]int, under, over []score.Gate) {
	for _, g := range append(slices.Clone(under), over...) {
		if n, ok := small[g.Name]; ok {
			lg.Warn(fmt.Sprintf("gate %s is checked against a ratio over %d (fewer than %d): one event moves it by %.2f; raise --per-scenario (30 or more) or score several seeds",
				g.Name, n, score.SmallSample, 1/float64(n)))
		}
	}
}

// checkDetectionFilter refuses a --detections id that no truth label carries: it could only score nothing, and is
// most likely a typo. The error suggests the closest known id.
func checkDetectionFilter(only []string, tr []core.Label, truthPath string) error {
	if len(only) == 0 {
		return nil
	}
	_, known := score.UnknownDetections(tr, nil)
	for _, id := range only {
		if id == "" {
			return &ExitError{Code: 2, Msg: "simple-events score: --detections has an empty id; separate ids with single commas"}
		}
		if slices.Contains(known, id) {
			continue
		}
		msg := fmt.Sprintf("simple-events score: --detections: %q is not a detection id in %s", id, truthPath)
		if s := config.Suggest(id, known); s != "" {
			msg += fmt.Sprintf(" (did you mean %q?)", s)
		}
		if len(known) == 0 {
			msg += "; the truth labels name no detections at all"
		} else {
			msg += "; detection ids in the truth labels: " + strings.Join(known, ", ")
		}
		return &ExitError{Code: 2, Msg: msg}
	}
	return nil
}

// warnUnknownDetections names the detection ids the predictions use that no truth label carries, typically a
// detector's own rule names instead of the ids `scenarios` lists. They score as false positives plus misses, so
// the warning says which names to map, with a suggestion when one is a likely typo of a known id.
// It is one warning with indented continuation lines, so the JSON log format keeps it as one record.
func warnUnknownDetections(lg *slog.Logger, tr []core.Label, pr []score.Prediction) {
	unknown, known := score.UnknownDetections(tr, pr)
	if len(unknown) == 0 {
		return
	}
	noun := "names in the predictions never appear"
	if len(unknown) == 1 {
		noun = "name in the predictions never appears"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d detection %s in the truth labels; each alert on one counts as a false positive, and the detection it stands for as a miss:", len(unknown), noun)
	for _, u := range unknown {
		rows := "rows"
		if u.Rows == 1 {
			rows = "row"
		}
		line := fmt.Sprintf("  %q in %s %s", u.Name, telemetry.Comma(int64(u.Rows)), rows)
		if s := config.Suggest(u.Name, known); s != "" {
			line += fmt.Sprintf(" (did you mean %q?)", s)
		}
		sb.WriteString("\n" + line)
	}
	if len(known) == 0 {
		sb.WriteString("\n  the truth labels name no detections at all")
	} else {
		// The id list can be long: wrap it under its label so it reads as a list, not one long line.
		for i, ln := range ui.Wrap("detection names in the truth labels: "+strings.Join(known, ", "), ui.DefaultWidth-4) {
			if i == 0 {
				sb.WriteString("\n  " + ln)
			} else {
				sb.WriteString("\n    " + ln)
			}
		}
	}
	lg.Warn(sb.String())
}

func readTruth(path string) ([]core.Label, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return score.ReadTruth(plainErrReader{f}, path)
}

func readPreds(path string) ([]score.Prediction, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return score.ReadPredictions(plainErrReader{f}, path)
}

// plainErrReader drops the path from a file's read errors: the score reader names the file itself, so the
// error would otherwise read "read DIR: read DIR: is a directory".
type plainErrReader struct{ f *os.File }

func (r plainErrReader) Read(b []byte) (int, error) {
	n, err := r.f.Read(b)
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return n, err
}

// httpFormatAuto is the default --http-format: the body shape is read from the --out URL (httpFormatFor).
const httpFormatAuto = "auto"

var httpFormatSpec = Spec{"http-format", "", "NAME", httpFormatAuto, "HTTP body shape. auto reads it from the URL: a path ending in " +
	"/_bulk is elastic-bulk, one containing /services/collector is splunk-hec, anything else is raw. raw sends the records as " +
	"NDJSON; splunk-hec wraps each record in the HEC envelope with its source's sourcetype (see docs/sending.md, Splunk sourcetypes); " +
	"elastic-bulk puts an index action before each record, into the index the URL names (/INDEX/_bulk), else simple-events. " +
	"The records themselves are never changed"}

// defaultElasticIndex is the index of an elastic-bulk URL that names none (/_bulk).
const defaultElasticIndex = "simple-events"

// checkHTTPFlags validates the HTTP delivery flags of cmd and returns the body format and, for elastic-bulk, the
// index in effect. They are checked even when --out is not a URL: a value that can never work is a usage error
// wherever it appears.
func checkHTTPFlags(cmd, httpFormat string, batch int, out string) (format, index string, err error) {
	bad := func(flag, value, why string) error {
		if flag == "out" {
			value = sinks.RedactURL(value)
		}
		return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: %s: invalid value %q for --%s: %s", cmd, value, flag, why)}
	}
	if httpFormat != httpFormatAuto && !slices.Contains(sinks.HTTPFormats, httpFormat) {
		return "", "", bad("http-format", httpFormat, "must be one of "+httpFormatAuto+", "+strings.Join(sinks.HTTPFormats, ", "))
	}
	if batch < 1 {
		return "", "", bad("batch", strconv.Itoa(batch), "must be at least 1")
	}
	format, index = httpFormatFor(httpFormat, out)
	if format == sinks.FormatElasticBulk {
		if why := elasticIndexProblem(index); why != "" {
			return "", "", bad("out", out, "the index in the URL path "+why)
		}
	}
	return format, index, nil
}

// httpFormatFor resolves --http-format auto from the URL out, and finds the index of an elastic-bulk URL: the path
// segment before /_bulk, else defaultElasticIndex. A value that is not a URL resolves to raw.
func httpFormatFor(httpFormat, out string) (format, index string) {
	path := ""
	if u, err := url.Parse(out); err == nil && isURL(out) {
		path = strings.TrimRight(u.Path, "/")
	}
	format = httpFormat
	if format == httpFormatAuto {
		switch {
		case strings.HasSuffix(path, "/_bulk"):
			format = sinks.FormatElasticBulk
		case strings.Contains(path, "/services/collector"):
			format = sinks.FormatSplunkHEC
		default:
			format = sinks.FormatRaw
		}
	}
	if format != sinks.FormatElasticBulk {
		return format, ""
	}
	index = defaultElasticIndex
	if before, ok := strings.CutSuffix(path, "/_bulk"); ok && before != "" {
		index = before[strings.LastIndex(before, "/")+1:]
	}
	return format, index
}

// elasticIndexProblem says why name cannot be an Elasticsearch index name, or returns "".
func elasticIndexProblem(name string) string {
	switch {
	case name == "":
		return "must not be empty"
	case name == "." || name == "..":
		return "must not be . or .."
	case len(name) > 255:
		return "must be at most 255 bytes"
	case strings.ContainsAny(name[:1], "-_+"):
		return "must not start with -, _ or +"
	case strings.ToLower(name) != name:
		return "must be lowercase"
	case strings.ContainsAny(name, "\\/*?\"<>| ,#:"):
		return "must not contain \\ / * ? \" < > | , # : or a space"
	}
	return ""
}

// checkOut rejects an --out that names a URL scheme other than http(s), or an http(s) URL without a host: either
// would otherwise become a local file name or a request that can never succeed.
func checkOut(cmd, out string) error {
	bad := func(why string) error {
		return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: %s: invalid value %q for --out: %s", cmd, out, why)}
	}
	if scheme, _, ok := strings.Cut(out, "://"); ok && !isURL(out) && scheme != "" && !strings.ContainsAny(scheme, "/\\") {
		return bad("unsupported URL scheme " + scheme + "; use http:// or https://, or a file path")
	}
	if isURL(out) {
		// The URL is shown with its user info and query values masked: they may hold credentials.
		bad = func(why string) error {
			return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: %s: invalid value %q for --out: %s", cmd, sinks.RedactURL(out), why)}
		}
		u, err := url.Parse(out)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) { // its text repeats the whole URL
				return bad(ue.Err.Error())
			}
			return bad(err.Error())
		}
		if u.Host == "" || u.Hostname() == "" {
			return bad("the URL has no host")
		}
	}
	return nil
}

// warnIgnoredHTTPFlags warns about HTTP delivery flags given while --out is not an http(s):// URL.
func warnIgnoredHTTPFlags(env *Env, out string, given func(string) bool) {
	for _, name := range httpFlagNames {
		if given != nil && given(name) {
			env.log().Warn(fmt.Sprintf("--%s is ignored: --out %s is not an http(s):// URL", name, out))
		}
	}
}

// minReplayRate is the slowest replay --rate: one line every 1000 seconds keeps the wait for any line of a file
// with up to millions of lines inside a time.Duration.
const minReplayRate = 0.001

func newReplay() *Command {
	var rate float64
	var out string
	var batch int
	var headers headerList
	var httpFormat string
	var httpRPS float64
	var httpMaxBytes int
	var httpTimeout, httpFlush time.Duration
	var cfg string
	var allowReal bool
	var progressMode string
	var given func(string) bool
	specs := []Spec{
		{"rate", "", "N", "", "lines per second, at least 0.001 (default: as fast as possible)"},
		{"out", "o", "PATH", "-", "`-` stdout, file.jsonl[.gz], or an http(s):// URL"},
		{"batch", "", "N", "500", "lines per HTTP POST"},
		{"http-header", "", "NAME=VALUE", "", "extra header on every POST, e.g. Authorization=ApiKey <key> (repeatable; Content-Type comes from --http-format)"},
		httpFormatSpec, httpRPSSpec, httpMaxBytesSpec, httpTimeoutSpec, httpFlushIntervalSpec,
		{"config", "", "FILE", "", "configuration file whose delivery.http limits apply when --out is an http(s):// URL; replay uses nothing else from it (default: the built-in configuration)"},
		allowRealSpec, progressSpec,
	}
	return &Command{Name: "replay", Summary: "re-emit a JSONL(.gz) file byte for byte (poison lines included)", Usage: "replay FILE [flags]",
		Positional: []string{"FILE"}, Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.Float64Var(&rate, "rate", 0, "")
			fs.StringVar(&out, "out", "-", "")
			fs.IntVar(&batch, "batch", 500, "")
			fs.Var(&headers, "http-header", "")
			fs.StringVar(&httpFormat, "http-format", httpFormatAuto, "")
			fs.Float64Var(&httpRPS, "http-rps", 0, "")
			fs.IntVar(&httpMaxBytes, "http-max-bytes", 0, "")
			fs.DurationVar(&httpTimeout, "http-timeout", sinks.DefaultRequestTimeout, "")
			fs.DurationVar(&httpFlush, "http-flush-interval", time.Second, "")
			fs.StringVar(&cfg, "config", "", "")
			fs.BoolVar(&allowReal, "allow-real-values", false, "")
			fs.StringVar(&progressMode, "progress", progress.ModeAuto, "")
			given = fs.Changed
		},
		run: func(env *Env, pos []string) error {
			if len(pos) != 1 {
				return &ExitError{Code: 2, Msg: "simple-events replay: exactly one FILE is required"}
			}
			if err := checkOut("replay", out); err != nil {
				return err
			}
			if err := checkProgressMode("replay", progressMode); err != nil {
				return err
			}
			format, elasticIndex, err := checkHTTPFlags("replay", httpFormat, batch, out)
			if err != nil {
				return err
			}
			httpFormat = format
			if err := checkHTTPLimitFlags("replay", httpRPS, httpMaxBytes, given); err != nil {
				return err
			}
			if err := checkHTTPTimingFlags("replay", httpTimeout, httpFlush); err != nil {
				return err
			}
			if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 || rate > 0 && rate < minReplayRate {
				return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: replay: invalid value \"%v\" for --rate: must be 0 (as fast as possible) or a finite number of lines per second of at least %v", rate, minReplayRate)}
			}
			if out != "-" && !isURL(out) {
				if err := checkOutputs([]output{{"out", out, true}}); err != nil {
					return err
				}
				// Writing over the file being read would truncate it before a line is read.
				if a, b := statOK(pos[0]), statOK(out); a != nil && b != nil && os.SameFile(a, b) {
					return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: replay: --out %s is the input FILE: give another path", out)}
				}
			}
			// Decided before the HTTP sink takes the logger: a live progress line needs the logger to write around it.
			ps, _ := setupProgress(env, progressMode, out == "-")
			var ho sinks.HTTPOptions
			if isURL(out) || cfg != "" {
				c, origin, err := config.Load(cfg, config.Options{AllowReal: allowReal})
				if err != nil {
					return fail("%v", err)
				}
				if cfg != "" {
					env.log().Info(origin.Describe())
				}
				lim := resolveHTTPLimits(httpFormat, c.Delivery.HTTP, httpRPS, httpMaxBytes, given)
				ho = sinks.HTTPOptions{Limits: &lim, Logger: env.log(), Ctx: env.Ctx, Timeout: httpTimeout,
					HECSourcetypes: c.Delivery.HTTP.HECSourcetypes().BySource()}
				if rate > 0 { // paced replay is a live stream: send partial batches on time
					ho.FlushInterval = httpFlush
				}
			}
			if !isURL(out) {
				warnIgnoredHTTPFlags(env, out, given)
				if cfg != "" {
					env.log().Warn(fmt.Sprintf("--config is ignored: replay uses only its delivery.http limits, and --out %s is not an http(s):// URL", out))
				}
			} else if !given("http-format") {
				env.log().Info(fmt.Sprintf("sending to %s as %s (from the URL; --http-format overrides)", sinks.RedactURL(out), httpFormat))
			}
			stop := watchSecondSignal(env.Ctx)
			defer stop()
			var lines atomic.Int64
			// The total is unknown without reading the file twice: the line shows lines, lines/s and elapsed time.
			rep := ps.start("lines", 0, false, func() (int64, int64) { return lines.Load(), 0 })
			n, hs, err := replay(env, pos[0], out, rate, batch, headers.kv, httpFormat, elasticIndex, ho, &lines)
			rep.Stop()
			if err != nil {
				return fail("replay: %v", err)
			}
			if env.Ctx.Err() != nil {
				if hs != nil {
					env.log().Info(httpSummary(hs))
				}
				return interrupted(env.Ctx, fmt.Sprintf("replayed %d lines before the signal; the rest of %s was not sent", n, pos[0]))
			}
			env.log().Info(fmt.Sprintf("replayed %d lines", n))
			if hs != nil {
				env.log().Info(httpSummary(hs))
			}
			return nil
		}}
}

// replay re-emits file line by line without parsing it, so invalid lines and a missing final newline survive.
// lines follows n for the progress reporter.
// The HTTP sink is returned for its stats when --out is a URL. A replay to HTTP uses jitter seed 0: replay has
// no --seed, and the waits only need to be reproducible, not varied.
func replay(env *Env, file, out string, rate float64, batch int, headers map[string]string, httpFormat, elasticIndex string,
	ho sinks.HTTPOptions, lines *atomic.Int64) (n int, hs *sinks.HTTP, err error) {
	var sink sinks.Sink
	if isURL(out) {
		hs = sinks.NewHTTPOptions(out, batch, headers, httpFormat, elasticIndex, ho)
		sink = hs
	} else if sink, err = sinks.NewJSONL(out, env.Stdout); err != nil {
		return 0, nil, err
	}
	closeSink := func() {
		cerr := sink.Close()
		switch {
		case cerr == nil || errors.Is(cerr, syscall.EPIPE):
		case env.Ctx.Err() != nil:
			// An interrupted replay reports the interruption; a final flush that failed is worth a warning only.
			env.log().Warn(fmt.Sprintf("after the interrupt, the last lines could not be written: %v", cerr))
		case err == nil:
			err = cerr
		}
	}
	defer closeSink()
	f, err := os.Open(file)
	if err != nil {
		return 0, hs, err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(file), ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return 0, hs, fmt.Errorf("%s: %w", file, err)
		}
		defer func() { _ = zr.Close() }()
		r = zr
	}
	br := bufio.NewReaderSize(r, 1<<20)
	t0 := time.Now()
	done := env.Ctx.Done()
	for {
		select { // checked on every line, so Ctrl-C stops a replay without --rate too
		case <-done:
			return n, hs, nil
		default:
		}
		raw, rerr := br.ReadBytes('\n')
		if len(raw) > 0 {
			if rate > 0 {
				if wait := time.Until(t0.Add(time.Duration(min(float64(n)/rate*float64(time.Second), math.MaxInt64/2)))); wait > 0 {
					select {
					case <-time.After(wait):
					case <-env.Ctx.Done():
						return n, hs, nil
					}
				}
			}
			if werr := sink.WriteLine(raw); werr != nil {
				if errors.Is(werr, syscall.EPIPE) || env.Ctx.Err() != nil && (errors.Is(werr, context.Canceled) || errors.Is(werr, context.Cause(env.Ctx))) {
					return n, hs, nil
				}
				return n, hs, werr
			}
			n++
			lines.Store(int64(n)) // read by the progress reporter
		}
		if rerr == io.EOF {
			return n, hs, nil
		}
		if rerr != nil {
			return n, hs, rerr
		}
	}
}
