package cli

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/score"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
)

func newScenarios() *Command {
	return &Command{Name: "scenarios", Summary: "list scenarios and the detections they should trigger", Usage: "scenarios",
		bind: func(*flag.FlagSet) {},
		run: func(env *Env, _ []string) error {
			for _, s := range env.Registry.Scenarios() {
				det := ""
				if len(s.Detections) > 0 {
					det = "  [" + strings.Join(s.Detections, ", ") + "]"
				}
				sayf(env.Stdout, "%-38s %-32s %s%s\n", s.Name, s.Source, s.Summary, det)
			}
			return nil
		}}
}

func newWorld() *Command {
	var out, cfg string
	var allowReal bool
	specs := []Spec{{"out", "o", "DIR", "world", "directory to write world.json and terraform/<account>.tfstate into"}, configSpec, allowRealSpec}
	return &Command{Name: "world", Summary: "write the fictional company and its Terraform state", Usage: "world [flags]", Specs: specs,
		bind: func(fs *flag.FlagSet) {
			stringVar(fs, &out, specs[0])
			fs.StringVar(&cfg, "config", "", "")
			fs.BoolVar(&allowReal, "allow-real-values", false, "")
		},
		run: func(env *Env, _ []string) error {
			w, origin, err := loadWorld(cfg, allowReal)
			if err != nil {
				return err
			}
			say(env.Stderr, origin.Describe())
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
			sayf(env.Stderr, "wrote %s/world.json and %s/terraform/*.tfstate\n", out, out)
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
func (g *gateList) Set(s string) error {
	v, err := score.ParseGate(s)
	if err != nil {
		return err
	}
	*g = append(*g, v)
	return nil
}

func newScore() *Command {
	var truth, preds string
	var asJSON, allowEmpty bool
	var match string
	var under, over gateList
	specs := []Spec{
		{"truth", "", "PATH", "", "labels JSONL from `generate --labels` (required)"},
		{"predictions", "", "PATH", "", "predictions JSONL, one row per event_id (required)"},
		{"match", "", "MODE", "event", "event: score detections per labelled event; incident: a detection counts once per incident, so an alert on any step of an attack counts as one hit (values: "+strings.Join(score.MatchModes, ", ")+")"},
		{"json", "", "", "", "print machine-readable JSON instead of a table"},
		{"fail-under", "", "METRIC=VALUE", "", "exit 1 if METRIC is below VALUE, e.g. detection_f1=0.9 (repeatable)"},
		{"fail-over", "", "METRIC=VALUE", "", "exit 1 if METRIC is above VALUE, e.g. platform_alerts=0 (repeatable)"},
		{"allow-empty-predictions", "", "", "", "do not fail when the predictions file has no rows (by default that is an error: the detector under test most likely produced nothing)"},
	}
	return &Command{Name: "score", Summary: "score predictions against a ground-truth labels file", Usage: "score --truth FILE --predictions FILE [flags]", Specs: specs,
		bind: func(fs *flag.FlagSet) {
			fs.StringVar(&truth, "truth", "", "")
			fs.StringVar(&preds, "predictions", "", "")
			fs.StringVar(&match, "match", score.MatchEvent, "")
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
			res := score.ScoreMode(tr, pr, match)
			fails := score.CheckGates(res["metrics"].(map[string]float64), under, over)
			if fails == nil {
				fails = []string{}
			}
			res["gates"] = map[string]any{"passed": len(fails) == 0, "failures": fails}
			if asJSON {
				b, err := json.MarshalIndent(res, "", "  ")
				if err != nil {
					return fail("%v", err)
				}
				say(env.Stdout, string(b))
			} else {
				say(env.Stdout, score.Render(res))
			}
			for _, f := range fails {
				say(env.Stderr, "FAIL:", f)
			}
			if len(fails) > 0 {
				return &ExitError{Code: 1}
			}
			return nil
		}}
}

func readTruth(path string) ([]core.Label, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return score.ReadTruth(f, path)
}

func readPreds(path string) ([]score.Prediction, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return score.ReadPredictions(f, path)
}

func newReplay() *Command {
	var rate float64
	var out string
	var batch int
	var quiet bool
	specs := []Spec{
		{"rate", "", "N", "", "lines per second (default: as fast as possible)"},
		{"out", "o", "PATH", "-", "`-` stdout, file.jsonl[.gz], or an http(s):// URL"},
		{"batch", "", "N", "500", "lines per HTTP POST"},
		{"quiet", "q", "", "", "no summary line on stderr"},
	}
	return &Command{Name: "replay", Summary: "re-emit a JSONL(.gz) file byte for byte (poison lines included)", Usage: "replay FILE [flags]",
		Positional: []string{"FILE"}, Specs: specs,
		bind: func(fs *flag.FlagSet) {
			fs.Float64Var(&rate, "rate", 0, "")
			stringVar(fs, &out, specs[1])
			fs.IntVar(&batch, "batch", 500, "")
			boolVar(fs, &quiet, specs[3])
		},
		run: func(env *Env, pos []string) error {
			if len(pos) != 1 {
				return &ExitError{Code: 2, Msg: "simple-events replay: exactly one FILE is required"}
			}
			n, err := replay(env, pos[0], out, rate, batch)
			if err != nil {
				return fail("replay: %v", err)
			}
			if !quiet {
				sayf(env.Stderr, "simple-events: replayed %d lines\n", n)
			}
			return nil
		}}
}

// replay re-emits file line by line without parsing it, so invalid lines and a missing final newline survive.
func replay(env *Env, file, out string, rate float64, batch int) (n int, err error) {
	var sink sinks.Sink
	if isURL(out) {
		sink = sinks.NewHTTP(out, batch, nil)
	} else if sink, err = sinks.NewJSONL(out, env.Stdout); err != nil {
		return 0, err
	}
	closeSink := func() {
		if cerr := sink.Close(); err == nil && !errors.Is(cerr, syscall.EPIPE) {
			err = cerr
		}
	}
	defer closeSink()
	f, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if strings.HasSuffix(file, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", file, err)
		}
		defer func() { _ = zr.Close() }()
		r = zr
	}
	br := bufio.NewReaderSize(r, 1<<20)
	t0 := time.Now()
	for {
		raw, rerr := br.ReadBytes('\n')
		if len(raw) > 0 {
			if rate > 0 {
				if wait := time.Until(t0.Add(time.Duration(float64(n) / rate * float64(time.Second)))); wait > 0 {
					select {
					case <-time.After(wait):
					case <-env.Ctx.Done():
						return n, nil
					}
				}
			}
			if werr := sink.WriteLine(raw); werr != nil {
				if errors.Is(werr, syscall.EPIPE) {
					return n, nil
				}
				return n, werr
			}
			n++
		}
		if rerr == io.EOF {
			return n, nil
		}
		if rerr != nil {
			return n, rerr
		}
	}
}
