// Package run is the public entry point to the simple-events command line, so a program outside this module
// can build its own binary with extra sources registered.
//
// Experimental: may change before v1.0.
//
//	package main
//
//	import (
//		"context"
//		"os"
//
//		"github.com/LuD1161/SimpleEvents/sdk/run"
//		_ "github.com/LuD1161/SimpleEvents/sources/all" // the built-in sources
//		_ "example.com/acme/acmesource"                  // your source, registered with sdk.Register
//	)
//
//	func main() { os.Exit(run.Main(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }
package run

import (
	"context"
	"io"

	"github.com/LuD1161/SimpleEvents/internal/cli"
	"github.com/LuD1161/SimpleEvents/internal/core"
	_ "github.com/LuD1161/SimpleEvents/internal/poison" // poison record classes register themselves
)

// Main runs the command line with args (without the program name) over every registered source and returns the
// process exit code: 0 success, 1 failure, 2 usage error.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Main(&cli.Env{Ctx: ctx, Registry: core.Default, Stdout: stdout, Stderr: stderr}, args)
}
