// Command simple-events generates synthetic security events with ground-truth labels.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/LuD1161/SimpleEvents/sdk/run"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

//go:generate go run ../../internal/gendocs -root ../..

// exit is os.Exit; tests replace it to observe the exit code.
var exit = os.Exit

func main() { exit(realMain(os.Args[1:], os.Stdout, os.Stderr)) }

// realMain runs the CLI with args and returns the exit code.
func realMain(args []string, stdout, stderr io.Writer) int {
	// Ctrl-C and SIGTERM end the run cleanly so telemetry and sinks are flushed. Handling SIGPIPE turns a
	// closed stdout into an EPIPE error instead of killing the process before telemetry is written.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)

	return run.Main(ctx, args, stdout, stderr)
}
