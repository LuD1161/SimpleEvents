// Command export-fixtures writes the curated CloudTrail fixture set (records plus expected-attribution
// sidecars) kept under fixtures/cloudtrail. The generator inputs are pinned in
// internal/fixtures, so the same commit always writes the same bytes.
//
//	export-fixtures -out DIR     write the set into DIR
//	export-fixtures -check DIR   validate DIR and fail if it differs from what the pinned generator writes
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/fixtures"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/all"
)

func main() {
	out := flag.String("out", "", "directory to write <name>.json and <name>.expected.json into")
	check := flag.String("check", "", "directory to validate and compare against the generated set")
	flag.Parse()
	if (*out == "") == (*check == "") {
		fmt.Fprintln(os.Stderr, "export-fixtures: give exactly one of -out DIR or -check DIR")
		os.Exit(2)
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
		fmt.Fprintln(os.Stderr, "export-fixtures:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "export-fixtures: %d fixtures ok\n", len(fs))
}
