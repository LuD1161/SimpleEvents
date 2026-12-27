package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/score"
	"github.com/LuD1161/SimpleEvents/internal/timeline"
)

// timelineSummary is the one info line generate writes about the timeline truth it wrote: rows, entities and
// where the rows came from, so a run's log says what the file holds. Change stories (scenarios named change.*)
// are counted only when some were planted: a run without them still writes rows, for routine writes and the
// credential plan, and the line must not read as if a story had been planted.
func timelineSummary(rows []core.TimelineRow, path string) string {
	entities := map[string]bool{}
	stories, scenarios := map[string]bool{}, map[string]bool{}
	var storyRows, scenarioRows, routineRows int
	for _, r := range rows {
		entities[r.EntityKey] = true
		switch {
		case strings.HasPrefix(r.Scenario, "change."):
			stories[r.Scenario] = true
			storyRows++
		case r.Scenario != "" && r.Scenario != "baseline":
			scenarios[r.Scenario] = true
			scenarioRows++
		default: // routine traffic and the credential plan
			routineRows++
		}
	}
	var parts []string
	if storyRows > 0 {
		parts = append(parts, plural(storyRows, "row")+" from "+plural(len(stories), "change story"))
	}
	if scenarioRows > 0 {
		parts = append(parts, plural(scenarioRows, "row")+" from "+plural(len(scenarios), "other scenario"))
	}
	if routineRows > 0 {
		parts = append(parts, plural(routineRows, "row")+" from routine changes and the credential plan")
	}
	detail := ""
	if len(parts) > 0 {
		detail = " (" + strings.Join(parts, ", ") + ")"
	}
	return fmt.Sprintf("timeline truth: %s on %s%s written to %s", plural(len(rows), "row"), plural(len(entities), "entity"), detail, path)
}

// plural writes n and the noun, in the plural unless n is 1 (row/rows, story/stories, entity/entities).
func plural(n int, noun string) string {
	switch {
	case n == 1:
		return fmt.Sprintf("%d %s", n, noun)
	case strings.HasSuffix(noun, "y"):
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

type timelineGates []timeline.Gate

func (g *timelineGates) String() string { return "" }
func (g *timelineGates) Type() string   { return "gate" }
func (g *timelineGates) Set(s string) error {
	v, err := score.ParseGate(s)
	if err != nil {
		return err
	}
	*g = append(*g, timeline.Gate{Name: v.Name, Limit: v.Limit})
	return nil
}

func newScoreTimeline() *Command {
	var truth, preds string
	var asJSON bool
	var under, over timelineGates
	specs := []Spec{
		{"truth", "", "PATH", "", "timeline truth JSONL from `generate --timeline-truth` (required)"},
		{"predictions", "", "PATH", "", "the change-timeline tool's rows, JSONL in the shape of docs/timeline.schema.json (required)"},
		{"json", "", "", "", "print machine-readable JSON instead of a table"},
		{"fail-under", "", "METRIC=VALUE", "", "exit 1 if METRIC is below VALUE, e.g. row_recall=1 (repeatable). METRIC is one of: " + strings.Join(timeline.MetricNames, ", ")},
		{"fail-over", "", "METRIC=VALUE", "", "exit 1 if METRIC is above VALUE, e.g. wrong_merges=0 (repeatable); same metric names as --fail-under"},
	}
	return &Command{Name: "score-timeline", Summary: "score a change timeline against the timeline truth of the change stories",
		Usage: "score-timeline --truth FILE --predictions FILE [flags]", Specs: specs,
		bind: func(fs *pflag.FlagSet) {
			fs.StringVar(&truth, "truth", "", "")
			fs.StringVar(&preds, "predictions", "", "")
			fs.BoolVar(&asJSON, "json", false, "")
			fs.Var(&under, "fail-under", "")
			fs.Var(&over, "fail-over", "")
		},
		run: func(env *Env, _ []string) error {
			if truth == "" || preds == "" {
				return &ExitError{Code: 2, Msg: "simple-events score-timeline: --truth and --predictions are required"}
			}
			tr, err := timeline.Read(truth)
			if err != nil {
				return fail("score-timeline: %v", err)
			}
			if len(tr) == 0 {
				return fail("score-timeline: %s has no rows; plant change stories (scenarios named change.*) and pass the file `generate --timeline-truth` wrote", truth)
			}
			pr, err := timeline.Read(preds)
			if err != nil {
				return fail("score-timeline: %v", err)
			}
			r := timeline.Score(tr, pr)
			if len(pr) > 0 && r.PredictedRows == 0 {
				return fail("score-timeline: none of the %d rows in %s is on an event in %s; are the files from different runs?", len(pr), preds, truth)
			}
			fails := timeline.CheckGates(r, under, over)
			if asJSON {
				b, err := json.MarshalIndent(map[string]any{"schema_version": core.TimelineScoreSchemaVersion, "report": r,
					"gates": map[string]any{"passed": len(fails) == 0, "failures": append([]string{}, fails...)}}, "", "  ")
				if err != nil {
					return fail("%v", err)
				}
				say(env.Stdout, string(b))
			} else {
				say(env.Stdout, timeline.Render(r))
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
