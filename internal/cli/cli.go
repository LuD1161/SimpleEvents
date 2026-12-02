package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/ui"
	"github.com/LuD1161/SimpleEvents/internal/update"
	"github.com/LuD1161/SimpleEvents/internal/version"
)

// Env is everything the commands touch outside their arguments, so tests can run them in-process.
type Env struct {
	Ctx      context.Context
	Registry *core.Registry
	Stdout   io.Writer
	Stderr   io.Writer
	Now      func() time.Time
	// Log is the run's stderr logger, built from the shared logging flags once the command line is parsed.
	Log *slog.Logger
	// updateCheck is the background update check of this run, if one started (see updatecheck.go).
	updateCheck *update.Pending
	// rawArgs is the command line as given, for output that comes before the flags are parsed (help).
	rawArgs []string
}

// log returns the run's logger, or the default (text, info) before the flags are parsed.
func (e *Env) log() *slog.Logger {
	if e.Log == nil {
		e.Log = slog.New(newTextHandler(e.Stderr, slog.LevelInfo))
	}
	return e.Log
}

// ExitError carries a process exit code.
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

// Main runs the command line and returns the process exit code.
func Main(env *Env, args []string) int {
	err := Run(env, args)
	env.updateCheck.Finish()
	if err != nil && env.Log == nil && jsonLogRequested(args) {
		// The error came before the logger was built (a flag error, a logging conflict): honour --log-format json anyway.
		env.Log = slog.New(slog.NewJSONHandler(env.Stderr, nil))
	}
	var ee *ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		if ee.Msg != "" {
			env.log().Error(strings.TrimPrefix(ee.Msg, progName+": "))
		}
		return ee.Code
	default:
		env.log().Error(err.Error())
		return 1
	}
}

// Run parses the command line with cobra and runs the command it names. Cobra prints nothing of its own: help
// comes from the Specs (writeUsage, usage), and every error comes back here as an ExitError or a plain error.
func Run(env *Env, args []string) error {
	if env.Now == nil {
		env.Now = time.Now
	}
	if args == nil {
		args = []string{} // cobra reads os.Args when given nil
	}
	env.rawArgs = args
	cmds := Commands(env)
	root := newRoot(env, cmds, args)
	if err := checkMissingLogValue(root, args); err != nil {
		return err
	}
	if err := checkOneDashLongFlags(root, args); err != nil {
		return err
	}
	root.SetArgs(args)
	_, err := root.ExecuteC()
	return err
}

// newRoot builds the cobra command tree. The shared logging flags are persistent flags on the root, so they work
// before or after the command name. args is the raw command line, used only to word flag errors.
func newRoot(env *Env, cmds []*Command, args []string) *cobra.Command {
	var logs LogOptions
	var showVersion bool
	root := &cobra.Command{
		Use:               progName,
		Args:              cobra.ArbitraryArgs,
		SilenceErrors:     true,
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	root.Flags().BoolVar(&showVersion, "version", false, "print the version and exit")
	addFlags(root.PersistentFlags(), progName, logSpecs, func(fs *pflag.FlagSet) { bindLogFlags(fs, &logs) })
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if err := checkEmptyValues(cmd); err != nil {
			return err
		}
		logs.LevelSet = cmd.Flags().Changed(logLevelSpec.Long)
		lg, err := NewLogger(env.Stderr, logs)
		if err != nil {
			return err
		}
		env.Log = lg
		env.updateCheck = startUpdateCheck(env, cmd)
		return nil
	}
	root.RunE = func(_ *cobra.Command, pos []string) error {
		if showVersion {
			say(env.Stdout, version.String())
			return nil
		}
		if len(pos) == 0 {
			usage(env.Stderr, cmds, helpStyle(env), true)
			return &ExitError{Code: 2}
		}
		return unknownCommand(root, pos[0])
	}
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		where := ""
		if cmd != root {
			where = cmd.Name() + ": "
		} else if name := firstWord(root, args); name != "" {
			// No command matched, so the root parsed the command's flags: name the command, not its flags.
			return unknownCommand(root, name)
		}
		return &ExitError{Code: 2, Msg: "simple-events: " + where + flagErrorText(cmd, err, args)}
	})

	registerValueCompletions(root)

	byCobra := map[*cobra.Command]*Command{}
	byName := map[string]*Command{}
	// Help that was asked for (--help, -h, help) goes to stdout, so `simple-events generate --help | less` works.
	help := func(cmd *cobra.Command, args []string) {
		if c, ok := byCobra[cmd]; ok {
			c.writeUsage(env.Stdout, helpStyle(env), wantsShortHelp(env.rawArgs))
			return
		}
		// `help COMMAND --help` asks for the command's help, like `help COMMAND`.
		if cmd.Name() == "help" && cmd.HasParent() {
			for _, a := range args {
				if c, ok := byName[a]; ok {
					c.writeUsage(env.Stdout, helpStyle(env), wantsShortHelp(env.rawArgs))
					return
				}
			}
		}
		usage(env.Stdout, cmds, helpStyle(env), wantsShortHelp(env.rawArgs))
	}
	root.SetHelpFunc(help)
	root.SetUsageFunc(func(cmd *cobra.Command) error { help(cmd, nil); return nil })
	// `help` and `help COMMAND` print to stdout like --help. An unknown name is an error with a suggestion.
	root.SetHelpCommand(&cobra.Command{Use: "help [command]", Short: "show the command list, or a command's flags",
		Args: cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, pos []string) error {
			if len(pos) > 0 {
				c, ok := byName[pos[0]]
				if !ok {
					return unknownCommand(root, pos[0])
				}
				c.writeUsage(env.Stdout, helpStyle(env), wantsShortHelp(env.rawArgs))
				return nil
			}
			usage(env.Stdout, cmds, helpStyle(env), wantsShortHelp(env.rawArgs))
			return nil
		}})
	root.AddCommand(&cobra.Command{Use: "version", Short: "print the version", Hidden: true, Args: cobra.ArbitraryArgs,
		Run: func(*cobra.Command, []string) { say(env.Stdout, version.String()) }})

	for _, c := range cmds {
		cc := &cobra.Command{Use: c.Name, Short: c.Summary, Args: cobra.ArbitraryArgs, ValidArgs: c.validArgs,
			RunE: func(_ *cobra.Command, pos []string) error {
				if len(c.Positional) == 0 && len(pos) > 0 {
					return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events %s: unexpected argument %q: this command takes flags only (see `simple-events %s --help`)", c.Name, pos[0], c.Name)}
				}
				return c.run(env, pos)
			}}
		addFlags(cc.Flags(), c.Name, c.Specs, c.bind)
		c.root = root
		byCobra[cc], byName[c.Name] = c, c
		root.AddCommand(cc)
		registerValueCompletions(cc) // after AddCommand: cobra keeps completion functions on the root
	}
	return root
}

// firstWord returns the first argument that is neither a flag of cmd nor a flag's value, or "" when there is none
// or it names a command.
func firstWord(cmd *cobra.Command, args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return ""
		case strings.HasPrefix(a, "--") && !strings.Contains(a, "="):
			if f := cmd.Flags().Lookup(a[2:]); f != nil && f.NoOptDefVal == "" {
				i++
			}
		case len(a) == 2 && a[0] == '-':
			if f := cmd.Flags().ShorthandLookup(a[1:]); f != nil && f.NoOptDefVal == "" {
				i++
			}
		case !strings.HasPrefix(a, "-"):
			if sub, _, err := cmd.Find([]string{a}); err == nil && sub != cmd {
				return "" // a command after an unknown flag: report the flag
			}
			return a
		}
	}
	return ""
}

// flagErrorText words a flag parsing error. Long flags take two dashes; the standard library parser this CLI
// used before accepted one, so `-seed 1` gets a pointer to `--seed` instead of pflag's reading of it as the
// short flags s, e, e and d.
func flagErrorText(cmd *cobra.Command, err error, args []string) string {
	var invalid *pflag.InvalidValueError
	if errors.As(err, &invalid) {
		why := invalid.Unwrap().Error()
		// pflag reports an integer too large for its type as "must be an integer"; say what is wrong with it.
		bits := map[string]int{"int": strconv.IntSize, "int64": 64}[invalid.GetFlag().Value.Type()]
		if _, perr := strconv.ParseInt(invalid.GetValue(), 0, max(bits, 1)); bits > 0 && errors.Is(perr, strconv.ErrRange) {
			why = fmt.Sprintf("out of range (an integer between %d and %d)", minInt(bits), maxInt(bits))
		}
		return fmt.Sprintf("invalid value %q for --%s: %s", invalid.GetValue(), invalid.GetFlag().Name, why)
	}
	msg := err.Error()
	var missing *pflag.NotExistError
	if errors.As(err, &missing) {
		for _, a := range args {
			name, _, _ := strings.Cut(strings.TrimPrefix(a, "-"), "=")
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(name) > 1 && cmd.Flags().Lookup(name) != nil {
				return msg + fmt.Sprintf(" (long flags take two dashes: --%s)", name)
			}
		}
		if name := missing.GetSpecifiedName(); len(name) > 1 {
			var flags []string
			cmd.Flags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f.Name) })
			cmd.InheritedFlags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f.Name) })
			if s := closest(name, flags); len(s) > 0 {
				for i := range s {
					s[i] = "--" + s[i]
				}
				msg += "; did you mean " + strings.Join(s, " or ") + "?"
			}
		}
	}
	return msg
}

func usage(w io.Writer, cmds []*Command, st ui.Style, short bool) {
	say(w, "simple-events: synthetic security events with ground-truth labels for testing detections and log pipelines.")
	sayf(w, "\n%s\n  simple-events <command> [flags]\n\n%s\n", st.Bold("Usage:"), st.Bold("Commands:"))
	for _, c := range cmds {
		lines := ui.Wrap(c.Summary, max(st.Width-13, 20))
		for i, ln := range lines {
			name := ""
			if i == 0 {
				name = c.Name
			}
			say(w, strings.TrimRight(fmt.Sprintf("  %-10s %s", name, ln), " "))
		}
	}
	say(w, "\n"+st.Bold("Global flags (every command, before or after its name):"))
	writeSpecs(w, logSpecs, st.Width, helpText("", short), !short)
	say(w, "")
	for _, ln := range ui.Wrap("Run `simple-events <command> -h` for a command's flags, one line each, or `simple-events <command> --help` for their full descriptions. `simple-events --version` prints the version.", st.Width) {
		say(w, ln)
	}
}

// helpStyle is the style of help written to env.Stdout: --color is read from the raw command line, because help
// is printed before the flags are parsed.
func helpStyle(env *Env) ui.Style {
	return ui.For(env.Stdout, flagFromArgs(env.rawArgs, colorSpec.Long))
}

// unknownCommand is the usage error for a command name that does not exist, with the closest names when the
// typo is near one ("did you mean generate?") and a pointer to the command list.
func unknownCommand(root *cobra.Command, name string) error {
	msg := fmt.Sprintf("simple-events: unknown command %q", name)
	if s := closest(name, commandNames(root)); len(s) > 0 {
		msg += "; did you mean " + strings.Join(s, " or ") + "?"
	}
	return &ExitError{Code: 2, Msg: msg + " (run `simple-events --help` for the list)"}
}

func commandNames(root *cobra.Command) []string {
	var names []string
	for _, c := range root.Commands() {
		if !c.Hidden && c.Name() != "help" {
			names = append(names, c.Name())
		}
	}
	return names
}

// closest returns the candidates within a small edit distance of word (2, or 1 for words of 4 letters or fewer),
// or that start with it, nearest first.
func closest(word string, candidates []string) []string {
	limit := 2
	if len(word) <= 4 {
		limit = 1
	}
	type hit struct {
		name string
		d    int
	}
	var hits []hit
	for _, c := range candidates {
		d := editDistance(strings.ToLower(word), strings.ToLower(c))
		if d <= limit || (len(word) >= 3 && strings.HasPrefix(c, word)) {
			hits = append(hits, hit{c, d})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return a.d - b.d })
	var out []string
	for _, h := range hits {
		out = append(out, h.name)
	}
	return out
}

// editDistance is the Levenshtein distance between a and b, with a swap of two neighbouring letters counting as one
// edit (the commonest typo).
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}

func fail(format string, a ...any) error {
	return &ExitError{Code: 1, Msg: "simple-events: " + fmt.Sprintf(format, a...)}
}

func isURL(s string) bool { return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") }

// say and sayf write to a terminal stream. A failed write to stderr or stdout has nowhere to be reported.
func say(w io.Writer, a ...any) { _, _ = fmt.Fprintln(w, a...) }

func sayf(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
