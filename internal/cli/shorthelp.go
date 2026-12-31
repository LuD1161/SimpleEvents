package cli

// Short help: `-h` prints one line per flag from shortHelp, `--help` the full description from the Spec. The split
// follows clap (ripgrep, cargo), git (-h against the manual page) and curl (--help against --help all): a quick
// reminder of what each flag is, and the details one flag away. A key is "command.flag" for a flag whose meaning
// differs between commands, else the flag's long name.
var shortHelp = map[string]string{
	"count":                      "events to generate",
	"sources":                    "sources and weights, name=weight,...",
	"scenarios":                  "attacks to plant: none, all, or scenario names",
	"per-scenario":               "incidents per scenario",
	"strict-subjects":            "fail when a named incident finds no free subject",
	"coverage-once":              "replay every AWS API coverage run exactly once",
	"days":                       "window length in days, ending at --end",
	"start":                      "window start: RFC 3339 time, a date, or now",
	"end":                        "window end: RFC 3339 time, a date, or now",
	"generate.rate":              "stream live at N events/second instead of backfilling",
	"duplicates":                 "fraction of events delivered twice",
	"late":                       "fraction of events delivered 1-15 minutes late",
	"poison":                     "extra labelled poison records per good event",
	"no-events":                  "extra label-only records for changes that leave no event",
	"profile":                    "delivery profile: steady, spiky or outage",
	"outage-minutes":             "outage length for --profile outage",
	"format":                     "record shape: raw, eventbridge or lookup (AWS)",
	"generate.out":               "stdout (-), a .jsonl(.gz) file, a directory, or a URL",
	"layout":                     "jsonl, or bucket for S3 and GCS folder layouts",
	"batch":                      "records per HTTP request",
	"http-header":                "extra HTTP header, NAME=VALUE (repeatable)",
	"http-format":                "HTTP body: auto, raw, splunk-hec or elastic-bulk",
	"http-rps":                   "most HTTP requests per second",
	"http-max-bytes":             "largest HTTP request body in bytes",
	"http-timeout":               "how long one HTTP request may take",
	"http-flush-interval":        "with --rate, longest wait before a partial batch is sent",
	"labels":                     "write the ground-truth labels (JSONL) here",
	"seed":                       "same seed and arguments give the same bytes",
	"parts":                      "split the run into M parts by delivery time",
	"part":                       "which part of --parts to write, 1 to M",
	"telemetry":                  "write the run telemetry (JSON) here",
	"list":                       "with check: print what a scenario file may name",
	"allow-unverified-outcomes":  "with check: allow Assumed outcome rows",
	"scenarios.out":              "with schema: write the JSON Schema to FILE",
	"cpuprofile":                 "write a pprof CPU profile here",
	"config":                     "configuration file (the fictional company)",
	"replay.config":              "configuration file for the delivery.http limits",
	"allow-real-values":          "accept values that look real (default: dummy values only)",
	"progress":                   "progress on stderr: auto, always or never",
	"log-level":                  "stderr detail: error, warn, info or debug",
	"quiet":                      "only warnings and errors on stderr",
	"verbose":                    "add debug detail on stderr",
	"log-format":                 "stderr format: text or json",
	"color":                      "style output: auto, always or never",
	"replay.rate":                "lines per second (default: as fast as possible)",
	"replay.out":                 "stdout (-), a .jsonl(.gz) file, or a URL",
	"world.out":                  "directory for world.json and the Terraform state",
	"truth":                      "labels JSONL from `generate --labels` (required)",
	"predictions":                "predictions JSONL, one row per event_id (required)",
	"match":                      "score per incident or per event",
	"detections":                 "score only these detection ids (comma-separated)",
	"explain":                    "list up to N false positives and misses",
	"json":                       "print JSON instead of a table",
	"fail-under":                 "exit 1 if METRIC is below VALUE (repeatable)",
	"fail-over":                  "exit 1 if METRIC is above VALUE (repeatable)",
	"allow-empty-predictions":    "do not fail on an empty predictions file",
	"scenario-file":              "plant the scenario in this file (repeatable), checked first",
	"timeline-truth":             "write the timeline truth of the run's changes (JSONL) here",
	"score-timeline.truth":       "timeline truth from `generate --timeline-truth` (required)",
	"score-timeline.predictions": "the change-timeline tool's rows (JSONL, required)",
	"calls.source":               "the source whose calls to list (aws)",
	"calls.where":                "only calls usable there: mix, scenario or coverage",
	"check":                      "only report; exit 10 when a newer release exists",
	"timeout":                    "the longest the whole update may take",
}

// shortHelpFor is the one-line help of flag s on command cmd ("" for the global flags).
func shortHelpFor(cmd string, s Spec) string {
	if h, ok := shortHelp[cmd+"."+s.Long]; ok {
		return h
	}
	if h, ok := shortHelp[s.Long]; ok {
		return h
	}
	return s.Help
}

// wantsShortHelp reports whether the command line asked for the short help: -h without --help.
func wantsShortHelp(args []string) bool {
	short := false
	for _, a := range args {
		switch a {
		case "--":
			return short
		case "--help":
			return false
		case "-h":
			short = true
		}
	}
	return short
}
