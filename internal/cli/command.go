// Package cli is the simple-events command line. Commands describe their flags as data (Spec), so the same
// description drives parsing, --help and the generated CLI reference (docs/cli.md).
package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/ui"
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
	Positional []string
	// bind declares the command's flags; addFlags names their aliases and help from Specs.
	bind        func(fs *pflag.FlagSet)
	run         func(env *Env, positional []string) error
	captureArgs func() map[string]any
	// validArgs are the words shell completion offers for the positional arguments (none: complete file names).
	validArgs []string
	// root is the command tree this command was built into (the completion command generates scripts from it).
	root *cobra.Command
}

// Section is one titled group of flags in a command's help and in the CLI reference.
type Section struct {
	Title string // "" for the command's main flags
	Specs []Spec
}

// httpSectionTitle heads the flags that only matter when --out is an http(s):// URL.
const httpSectionTitle = "Sending to a SIEM or collector over HTTP (only when --out is an http(s):// URL)"

// httpFlagNames are the flags of the HTTP output, shown in their own help section and warned about when given
// while --out is not a URL.
var httpFlagNames = []string{"http-format", "http-header", "batch", "http-rps", "http-max-bytes", "http-timeout", "http-flush-interval"}

// Sections splits the command's flags into its main flags and the HTTP output flags, in Specs order. The shared
// logging flags are not among them: GlobalSpecs lists those once for every command.
func (c *Command) Sections() []Section {
	var main, http []Spec
	for _, s := range c.Specs {
		if slices.Contains(httpFlagNames, s.Long) {
			http = append(http, s)
		} else {
			main = append(main, s)
		}
	}
	var out []Section
	if len(main) > 0 {
		out = append(out, Section{Specs: main})
	}
	if len(http) > 0 {
		out = append(out, Section{Title: httpSectionTitle, Specs: http})
	}
	return out
}

// GlobalSpecs are the logging flags every command accepts, before or after the command name.
func GlobalSpecs() []Spec { return logSpecs }

// writeUsage writes the help text of a command, wrapped to st.Width: one line per flag when short (-h), the full
// description of each flag otherwise (--help).
func (c *Command) writeUsage(w io.Writer, st ui.Style, short bool) {
	width := st.Width
	for _, ln := range ui.Wrap(fmt.Sprintf("simple-events %s: %s", c.Name, c.Summary), width) {
		say(w, ln)
	}
	sayf(w, "\n%s\n  simple-events %s\n", st.Bold("Usage:"), c.Usage)
	for _, sec := range c.Sections() {
		title := "Flags:"
		if sec.Title != "" {
			title = sec.Title + ":"
		}
		say(w, "")
		for _, ln := range ui.Wrap(title, width) {
			say(w, st.Bold(ln))
		}
		writeSpecs(w, sec.Specs, width, helpText(c.Name, short), !short)
	}
	say(w, "")
	tail := "Global flags: --log-level, -q/--quiet, -v/--verbose, --log-format, --color (see `simple-events --help`)."
	if short {
		more := ""
		if len(c.Sections()) > 1 { // name what the full help adds beyond the flag list
			more = ", including how each HTTP body is built for Splunk and Elasticsearch"
		}
		tail += " Run `simple-events " + c.Name + " --help` for the full description of each flag" + more + "."
	}
	for _, ln := range ui.Wrap(tail, width) {
		say(w, st.Dim(ln))
	}
}

// helpText picks a flag's description: its one-line summary for -h, the full text with the default for --help.
func helpText(cmd string, short bool) func(Spec) string {
	if !short {
		return Spec.helpWithDefault
	}
	return func(s Spec) string {
		h := shortHelpFor(cmd, s)
		if s.Default != "" {
			h += " (default " + s.Default + ")"
		}
		return h
	}
}

// flagColumn is the width of the flag column in help: "  " plus the flag padded to 28 plus a space.
const flagColumn = 31

// writeSpecs writes one help row per flag: the flag, then its description wrapped to width with a hanging indent.
// When the flag is wider than its column, the description starts on the next line. With spaceWrapped, a section
// where a description wraps gets a blank line between its flags (the full help); the short help never does.
func writeSpecs(w io.Writer, specs []Spec, width int, help func(Spec) string, spaceWrapped bool) {
	text := max(width-flagColumn, 20) // ui.Width keeps width at 60 or more
	pad := strings.Repeat(" ", flagColumn)
	// When any description in the section wraps, a blank line separates the flags, as clap's long help and man
	// pages do: without it a wrapped line reads as part of the next flag. A section of one-line descriptions stays
	// compact.
	spaced := false
	for _, s := range specs {
		if !spaceWrapped {
			break
		}
		spaced = spaced || len(ui.Wrap(help(s), text)) > 1 || len("  "+s.Flag()) >= flagColumn
	}
	for i, s := range specs {
		if spaced && i > 0 {
			say(w, "")
		}
		lines := ui.Wrap(help(s), text)
		flag := "  " + s.Flag()
		if len(flag) >= flagColumn {
			say(w, flag)
		} else {
			first := ""
			if len(lines) > 0 {
				first, lines = lines[0], lines[1:]
			}
			say(w, strings.TrimRight(fmt.Sprintf("%-*s%s", flagColumn, flag, first), " "))
		}
		for _, ln := range lines {
			say(w, pad+ln)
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

// addFlags registers the flags that bind declares on dst, taking each flag's one-letter alias and help text from
// its Spec, so the Specs stay the one description of the command line. A bound flag without a Spec, or a Spec
// without a bound flag, is a programming error and panics on every run, so a test catches it.
func addFlags(dst *pflag.FlagSet, owner string, specs []Spec, bind func(fs *pflag.FlagSet)) {
	src := pflag.NewFlagSet(owner, pflag.ContinueOnError)
	bind(src)
	unbound := map[string]Spec{}
	for _, s := range specs {
		unbound[s.Long] = s
	}
	src.VisitAll(func(f *pflag.Flag) {
		s, ok := unbound[f.Name]
		if !ok {
			panic(fmt.Sprintf("cli: %s: flag --%s has no Spec", owner, f.Name))
		}
		delete(unbound, f.Name)
		f.Shorthand, f.Usage = s.Short, s.Help
		dst.AddFlag(f)
	})
	for name := range unbound {
		panic(fmt.Sprintf("cli: %s: Spec --%s has no flag", owner, name))
	}
}

// Commands lists the commands in documentation order. The registry decides defaults and help for --sources.
func Commands(env *Env) []*Command {
	return []*Command{newGenerate(env), newReplay(), newScenarios(), newWorld(), newConfig(), newScore(), newScoreTimeline(), newCalls(), newUpdate(), newCompletion()}
}

// bindLogFlags declares the shared logging flags (logSpecs); the root command carries them for every command.
func bindLogFlags(fs *pflag.FlagSet, l *LogOptions) {
	fs.StringVar(&l.Level, logLevelSpec.Long, logLevelSpec.Default, "")
	fs.BoolVar(&l.Quiet, quietSpec.Long, false, "")
	fs.BoolVar(&l.Verbose, verboseSpec.Long, false, "")
	fs.StringVar(&l.Format, logFormatSpec.Long, logFormatSpec.Default, "")
	fs.StringVar(&l.Color, colorSpec.Long, colorSpec.Default, "")
}
