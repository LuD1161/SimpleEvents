package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// Env is everything the commands touch outside their arguments, so tests can run them in-process.
type Env struct {
	Ctx      context.Context
	Registry *core.Registry
	Stdout   io.Writer
	Stderr   io.Writer
	Now      func() time.Time
}

func (e *Env) log() *slog.Logger { return slog.New(slog.NewTextHandler(e.Stderr, nil)) }

// ExitError carries a process exit code.
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

// Main runs the command line and returns the process exit code.
func Main(env *Env, args []string) int {
	err := Run(env, args)
	var ee *ExitError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ee):
		if ee.Msg != "" {
			say(env.Stderr, ee.Msg)
		}
		return ee.Code
	default:
		say(env.Stderr, "simple-events:", err)
		return 1
	}
}

// Run dispatches to a command.
func Run(env *Env, args []string) error {
	if env.Now == nil {
		env.Now = time.Now
	}
	cmds := Commands(env)
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(env.Stderr, cmds)
		if len(args) == 0 {
			return &ExitError{Code: 2}
		}
		return nil
	}
	if args[0] == "--version" || args[0] == "version" {
		say(env.Stdout, version.String())
		return nil
	}
	for _, c := range cmds {
		if c.Name == args[0] {
			pos, err := c.parse(args[1:], env.Stderr)
			if err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return nil
				}
				return &ExitError{Code: 2, Msg: "simple-events: " + err.Error()}
			}
			if len(c.Positional) == 0 && len(pos) > 0 {
				return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events %s: unexpected argument %q: this command takes flags only (see `simple-events %s --help`)", c.Name, pos[0], c.Name)}
			}
			return c.run(env, pos)
		}
	}
	usage(env.Stderr, cmds)
	return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: unknown command %q", args[0])}
}

func usage(w io.Writer, cmds []*Command) {
	say(w, "simple-events: synthetic security events with ground-truth labels for testing Simplified Security.\n\nUsage:\n  simple-events <command> [flags]\n\nCommands:")
	for _, c := range cmds {
		sayf(w, "  %-10s %s\n", c.Name, c.Summary)
	}
	say(w, "\nRun `simple-events <command> --help` for a command's flags, or `simple-events --version`.")
}

func fail(format string, a ...any) error {
	return &ExitError{Code: 1, Msg: "simple-events: " + fmt.Sprintf(format, a...)}
}

func isURL(s string) bool { return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") }

// say and sayf write to a terminal stream. A failed write to stderr or stdout has nowhere to be reported.
func say(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }

func sayf(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
