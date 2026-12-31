package corpus

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const usage = `usage: corpus-tools <command> [flags]

Rebuilds the shape and statistics files in corpus/ from their public sources (needs the network).
Only shapes and aggregates are written, never values.

The api-spec command is different: it reads one local coverage run of a test account (shapes only are kept) and
needs no network.

commands:
  shapes       corpus/aws_cloudtrail_shapes.json from Stratus Red Team and Splunk attack_data (GH_TOKEN advised)
  api-params   corpus/api_input_members.json and sdk/ctmodel/models/<service>.json from the botocore service models
  api-spec     sources/aws/apidata/<service>.json from one local coverage run and the botocore service models
  flaws-stats  corpus/flaws_stats.json from the flaws.cloud CloudTrail tar (about 250 MB, streamed)

Run "corpus-tools <command> -h" for flags.
`

// Run executes one corpus-tools command and returns the process exit code. cfg carries the endpoints;
// a zero Config uses the public ones and takes the GitHub token from getenv("GH_TOKEN").
func Run(args []string, stdout, stderr io.Writer, getenv func(string) string, cfg Config) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprint(stdout, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd := args[0]
	fs := flag.NewFlagSet("corpus-tools "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var out, tarPath, modelsDir string
	var api captureArgs
	switch cmd {
	case "shapes":
		fs.StringVar(&out, "out", "corpus/aws_cloudtrail_shapes.json", "output file")
	case "api-params":
		fs.StringVar(&out, "out", "corpus/api_input_members.json", "output file")
		fs.StringVar(&modelsDir, "models", filepath.Join("sdk", "ctmodel", "models"), "folder for the compact per-service models sdk/ctmodel embeds (empty: skip)")
		fs.StringVar(&cfg.BotocoreRef, "ref", BotocoreRef, "botocore commit to read the models at")
	case "api-spec":
		fs.StringVar(&api.capture, "capture", "", "run folder of one coverage run: raw/calls.jsonl, raw/calls-vs-cloudtrail.csv, operations.csv and cloudtrail/")
		fs.StringVar(&api.botocore, "botocore", "", "botocore data directory (site-packages/botocore/data)")
		fs.StringVar(&api.service, "service", "", "service: the botocore folder and the output file name")
		fs.StringVar(&api.models, "models", "", "botocore folders of the service's API, comma-separated, when it is several or not the service's name (sso-admin,identitystore,sso-oidc); default: -service")
		fs.StringVar(&api.source, "source", "", "the spec's own eventSource, when the calls' records name several (default: the first record's)")
		fs.StringVar(&api.review, "review", "", "reviewed decisions JSON (literals, text, messages, numbers); kept local, never committed")
		fs.StringVar(&api.report, "report", "", "where to write what the builder could not place")
		fs.StringVar(&out, "out", "", "output file (default: sources/aws/apidata/<service>.json)")
	case "flaws-stats":
		fs.StringVar(&out, "out", "corpus/flaws_stats.json", "output file")
		fs.StringVar(&tarPath, "tar", "", "read this local tar instead of downloading it")
		fs.StringVar(&cfg.FlawsURL, "url", cfg.FlawsURL, "dataset URL (default: the Summit Route tar)")
	default:
		_, _ = fmt.Fprintf(stderr, "corpus-tools: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "corpus-tools %s: unexpected argument %q\n", cmd, fs.Arg(0))
		return 2
	}
	if cmd == "api-spec" {
		if api.capture == "" || api.botocore == "" || api.service == "" {
			_, _ = fmt.Fprintln(stderr, "corpus-tools api-spec: -capture, -botocore and -service are required")
			return 2
		}
		if out == "" {
			out = filepath.Join("sources", "aws", "apidata", api.service+".json")
		}
	}
	cfg.Log = stderr
	if cfg.GitHubToken == "" {
		cfg.GitHubToken = getenv("GH_TOKEN")
	}
	if err := execute(cmd, out, tarPath, modelsDir, api, &cfg); err != nil {
		_, _ = fmt.Fprintf(stderr, "corpus-tools %s: %v\n", cmd, err)
		return 1
	}
	_, _ = fmt.Fprintf(stderr, "wrote %s\n", out)
	return 0
}

// captureArgs are the local inputs of api-spec.
type captureArgs struct{ capture, botocore, service, models, source, review, report string }

func execute(cmd, out, tarPath, modelsDir string, api captureArgs, cfg *Config) error {
	var doc interface{}
	var err error
	indent := 1
	switch cmd {
	case "shapes":
		doc, err = cfg.BuildShapes()
	case "api-params":
		return cfg.writeAPIModels(out, modelsDir)
	case "api-spec":
		var models []string
		if api.models != "" {
			models = strings.Split(api.models, ",")
		}
		return cfg.BuildAPISpecFrom(APISpecInput{Capture: api.capture, Botocore: api.botocore, Service: api.service, Models: models,
			Source: api.source, Review: api.review, Report: api.report, Out: out})
	default:
		indent = 2
		if tarPath != "" {
			var f *os.File
			if f, err = os.Open(tarPath); err == nil {
				defer func() { _ = f.Close() }()
				doc, err = cfg.FlawsStats(f)
			}
		} else {
			doc, err = cfg.FlawsStatsFromURL()
		}
	}
	if err != nil {
		return err
	}
	return WriteFile(out, doc, indent)
}
