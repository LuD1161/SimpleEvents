// Command export-fixtures writes the curated CloudTrail fixture set (records plus expected-attribution
// sidecars) kept under fixtures/cloudtrail. The generator inputs are pinned in
// internal/fixtures, so the same commit always writes the same bytes.
//
//	export-fixtures -out DIR     write the set into DIR
//	export-fixtures -check DIR   validate DIR and fail if it differs from what the pinned generator writes
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/fixtures"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

// exit is os.Exit; tests replace it to observe the exit code.
var exit = os.Exit

func main() { exit(run(os.Args[1:], os.Stderr)) }

// run executes the command and returns its exit code: 0 on success, 1 when writing or checking fails, 2 for bad
// arguments.
func run(args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("export-fixtures", flag.ContinueOnError)
	fl.SetOutput(stderr)
	out := fl.String("out", "", "directory to write <name>.json and <name>.expected.json into")
	check := fl.String("check", "", "directory to validate and compare against the generated set")
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (*out == "") == (*check == "") {
		_, _ = fmt.Fprintln(stderr, "export-fixtures: give exactly one of -out DIR or -check DIR")
		return 2
	}
	fs, err := fixtures.Build(core.Default, fixtures.Specs)
	switch {
	case err != nil:
	case *out != "":
		err = fixtures.Write(*out, fs)
	default:
		if err = fixtures.Validate(*check); err == nil {
			err = fixtures.Verify(*check, fs)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "export-fixtures:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stderr, "export-fixtures: %d fixtures ok\n", len(fs))
	return 0
}
