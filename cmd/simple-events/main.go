// Command simple-events generates synthetic security events with ground-truth labels.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/LuD1161/SimpleEvents/internal/cli"
	"github.com/LuD1161/SimpleEvents/internal/core"
	_ "github.com/LuD1161/SimpleEvents/internal/poison"
	_ "github.com/LuD1161/SimpleEvents/internal/sources/all"
)

//go:generate go run ../../internal/gendocs -root ../..

func main() {
	// Ctrl-C and SIGTERM end the run cleanly so telemetry and sinks are flushed. Handling SIGPIPE turns a
	// closed stdout into an EPIPE error instead of killing the process before telemetry is written.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)

	code := cli.Main(&cli.Env{Ctx: ctx, Registry: core.Default, Stdout: os.Stdout, Stderr: os.Stderr}, os.Args[1:])
	stop()
	os.Exit(code)
}
