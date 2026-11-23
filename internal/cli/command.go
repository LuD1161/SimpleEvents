// Package cli is the simple-events command line. Commands describe their flags as data (Spec), so the same
// description drives parsing, --help and the generated CLI reference (docs/cli.md).
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// Spec describes one flag.
type Spec struct {
	Long    string
	Short   string // optional one-letter alias
	Arg     string // placeholder shown in help, "" for a bool flag
	Default string // shown in help; "" means none
	Help    string
}

// Command is one subcommand.
type Command struct {
	Name    string
	Summary string
	Usage   string // synopsis after "simple-events <name>"
	Specs   []Spec
	// Positional names the positional arguments, for the reference.
	Positional  []string
	bind        func(fs *flag.FlagSet)
	run         func(env *Env, positional []string) error
	captureArgs func() map[string]any
}

// Usage writes the help text of a command.
func (c *Command) writeUsage(w io.Writer) {
	sayf(w, "simple-events %s: %s\n\nUsage:\n  simple-events %s\n", c.Name, c.Summary, c.Usage)
	if len(c.Specs) > 0 {
		say(w, "\nFlags:")
		for _, s := range c.Specs {
			sayf(w, "  %-28s %s\n", s.Flag(), s.helpWithDefault())
		}
	}
}

// Flag renders the flag as written on the command line: "-n, --count N".
func (s Spec) Flag() string {
	var sb strings.Builder
	if s.Short != "" {
		sb.WriteString("-" + s.Short + ", ")
	}
	sb.WriteString("--" + s.Long)
	if s.Arg != "" {
		sb.WriteString(" " + s.Arg)
	}
	return sb.String()
}

func (s Spec) helpWithDefault() string {
	if s.Default == "" {
		return s.Help
	}
	return s.Help + " (default " + s.Default + ")"
}

// parse parses args, allowing flags and positional arguments to interleave. Both -x and --x forms work.
func (c *Command) parse(args []string, stderr io.Writer) (positional []string, err error) {
	fs := flag.NewFlagSet(c.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.bind(fs)
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				c.writeUsage(stderr)
				return nil, flag.ErrHelp
			}
			return nil, fmt.Errorf("%s: %w", c.Name, err)
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// Commands lists the commands in documentation order. The registry decides defaults and help for --sources.
func Commands(env *Env) []*Command {
	return []*Command{newGenerate(env), newReplay(), newScenarios(), newWorld(), newConfig(), newScore()}
}

// stringVar registers a string flag and its short alias.
func stringVar(fs *flag.FlagSet, p *string, s Spec) {
	fs.StringVar(p, s.Long, s.Default, s.Help)
	if s.Short != "" {
		fs.StringVar(p, s.Short, s.Default, s.Help)
	}
}

func boolVar(fs *flag.FlagSet, p *bool, s Spec) {
	fs.BoolVar(p, s.Long, false, s.Help)
	if s.Short != "" {
		fs.BoolVar(p, s.Short, false, s.Help)
	}
}
