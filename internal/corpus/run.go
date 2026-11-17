package corpus

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const usage = `usage: corpus-tools <command> [flags]

Rebuilds the shape and statistics files in corpus/ from their public sources (needs the network).
Only shapes and aggregates are written, never values.

commands:
  shapes       corpus/aws_cloudtrail_shapes.json from Stratus Red Team and Splunk attack_data (GH_TOKEN advised)
  api-params   corpus/api_input_members.json from the botocore service models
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
	var out, tarPath string
	switch cmd {
	case "shapes":
		fs.StringVar(&out, "out", "corpus/aws_cloudtrail_shapes.json", "output file")
	case "api-params":
		fs.StringVar(&out, "out", "corpus/api_input_members.json", "output file")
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
	cfg.Log = stderr
	if cfg.GitHubToken == "" {
		cfg.GitHubToken = getenv("GH_TOKEN")
	}
	if err := execute(cmd, out, tarPath, &cfg); err != nil {
		_, _ = fmt.Fprintf(stderr, "corpus-tools %s: %v\n", cmd, err)
		return 1
	}
	_, _ = fmt.Fprintf(stderr, "wrote %s\n", out)
	return 0
}

func execute(cmd, out, tarPath string, cfg *Config) error {
	var doc interface{}
	var err error
	indent := 1
	switch cmd {
	case "shapes":
		doc, err = cfg.BuildShapes()
	case "api-params":
		doc, err = cfg.BuildAPIParams()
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
