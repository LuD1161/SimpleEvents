package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/progress"
	"github.com/LuD1161/SimpleEvents/internal/score"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
)

// Checks on the raw command line that pflag cannot make itself, and the value lists shell completion offers.

// logLevels and logFormats are the values of --log-level and --log-format, in help order.
var (
	logLevels  = []string{"error", "warn", "info", "debug"}
	logFormats = []string{"text", "json"}
)

// flagValues lists the values of the flags that take one of a fixed set, for shell completion.
var flagValues = map[string][]string{
	"log-level":   logLevels,
	"log-format":  logFormats,
	"match":       score.MatchModes,
	"http-format": sinks.HTTPFormats,
	"layout":      {"jsonl", "bucket"},
	"format":      {"raw", "eventbridge", "lookup"},
	"profile":     engine.Profiles,
	"progress":    progress.Modes,
}

// registerValueCompletions offers the fixed values of cmd's own (non-inherited) flags to shell completion.
func registerValueCompletions(cmd *cobra.Command) {
	fs := cmd.Flags()
	if !cmd.HasParent() {
		fs = cmd.PersistentFlags()
	}
	for name, values := range flagValues {
		if fs.Lookup(name) == nil {
			continue
		}
		vs := values
		_ = cmd.RegisterFlagCompletionFunc(name, func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return vs, cobra.ShellCompDirectiveNoFileComp
		})
	}
}

// jsonLogRequested reports whether the command line asks for --log-format json, so errors raised before the
// logger exists are printed in that format too. The last --log-format wins, as in the parser.
func jsonLogRequested(args []string) bool { return flagFromArgs(args, "log-format") == "json" }

// flagFromArgs is the last value given to the long flag name on the raw command line, or "". It serves output
// that happens before or without parsing: help (--color) and early errors (--log-format).
func flagFromArgs(args []string, name string) string {
	v := ""
	for i, a := range args {
		switch {
		case a == "--":
			return v
		case a == "--"+name && i+1 < len(args):
			v = args[i+1]
		case strings.HasPrefix(a, "--"+name+"="):
			v = strings.TrimPrefix(a, "--"+name+"=")
		}
	}
	return v
}

// checkMissingLogValue catches `--log-level generate ...`: the flag took the command name as its value, and the
// parser would go on to report a confusing unknown command.
func checkMissingLogValue(root *cobra.Command, args []string) error {
	names := map[string]bool{"help": true}
	for _, c := range root.Commands() {
		names[c.Name()] = true
	}
	for i := 0; i+1 < len(args); i++ {
		a := args[i]
		if a == "--" {
			return nil
		}
		if (a == "--"+logLevelSpec.Long || a == "--"+logFormatSpec.Long) && names[args[i+1]] {
			values := logLevels
			if a == "--"+logFormatSpec.Long {
				values = logFormats
			}
			return usageErr("%s needs a value (%s)", a, strings.Join(values, ", "))
		}
	}
	return nil
}

// checkOneDashLongFlags rejects a long flag written with one dash (`-out=x`, `-outage-minutes 5`). pflag reads it
// as a cluster of one-letter flags, so when the first letter is an alias (-o, -n) the rest silently becomes that
// flag's value. The standard library parser this CLI used before accepted one dash, so old command lines do this.
func checkOneDashLongFlags(root *cobra.Command, args []string) error {
	cmd, _, err := root.Find(args)
	if err != nil || cmd == nil {
		cmd = root
	}
	lookup := func(name string) *pflag.Flag {
		if f := cmd.Flags().Lookup(name); f != nil {
			return f
		}
		return root.PersistentFlags().Lookup(name)
	}
	short := func(name string) *pflag.Flag {
		if f := cmd.Flags().ShorthandLookup(name); f != nil {
			return f
		}
		return root.PersistentFlags().ShorthandLookup(name)
	}
	where := ""
	if cmd != root {
		where = cmd.Name() + ": "
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return nil
		case strings.HasPrefix(a, "--"):
			if f := lookup(a[2:]); f != nil && f.NoOptDefVal == "" {
				i++ // the flag's value, which may itself start with a dash
			}
		case len(a) == 2 && a[0] == '-':
			if f := short(a[1:]); f != nil && f.NoOptDefVal == "" {
				i++
			}
		case len(a) > 2 && a[0] == '-' && isLetter(a[1]):
			word, _, _ := strings.Cut(a[1:], "=")
			if len(word) > 1 && lookup(word) != nil {
				return usageErr("%sunknown flag -%s (long flags take two dashes: --%s)", where, word, word)
			}
		}
	}
	return nil
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// checkEmptyValues rejects a string flag given explicitly with an empty value (`--out=`, `--labels ""`): leaving
// the flag out is how to get its default, and an empty value is almost always a shell variable that was not set.
func checkEmptyValues(cmd *cobra.Command) error {
	var bad string
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if bad == "" && f.Changed && f.Value.Type() == "string" && f.Value.String() == "" {
			bad = f.Name
		}
	})
	if bad == "" {
		return nil
	}
	where := ""
	if cmd.HasParent() {
		where = cmd.Name() + ": "
	}
	return usageErr("%s--%s is empty: give a value, or leave the flag out for its default", where, bad)
}

func minInt(bits int) int64 { return -1 << (bits - 1) }

func maxInt(bits int) int64 { return 1<<(bits-1) - 1 }

// validHeaderName reports whether s is an HTTP field name: an RFC 7230 token.
func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// validHeaderValue reports whether s can be sent as an HTTP field value: no control characters other than tab
// (so no CR or LF that would split the header), and no leading or trailing whitespace.
func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return strings.TrimSpace(s) == s
}

// output is one place a run writes to, named by its flag.
type output struct {
	flag, path string
	stdout     bool // "-" means standard output (--out, --labels); for the others it is a file named -
}

// checkOutputs validates the outputs of a run before any is opened: no two may be the same file (or both
// stdout), and each file's directory must exist. "-" is stdout.
func checkOutputs(outs []output) error {
	type seen struct {
		flag, key string
		info      os.FileInfo
	}
	var done []seen
	for _, o := range outs {
		key := "standard output"
		var info os.FileInfo
		if strings.Contains(o.path, "://") {
			return usageErr("--%s %s: give a file path; only --out can be a URL", o.flag, o.path)
		}
		if o.path != "-" || !o.stdout {
			abs, err := filepath.Abs(o.path)
			if err != nil {
				return usageErr("--%s %s: %v", o.flag, o.path, err)
			}
			key = filepath.Clean(abs)
			if st, err := os.Stat(key); err == nil {
				if st.IsDir() {
					return usageErr("--%s %s is a directory: give a file path", o.flag, o.path)
				}
				info = st
			}
			dir := filepath.Dir(key)
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				return usageErr("--%s %s: directory %s does not exist", o.flag, o.path, filepath.Dir(o.path))
			}
		}
		for _, d := range done {
			if d.key == key || d.info != nil && info != nil && os.SameFile(d.info, info) {
				return usageErr("--%s and --%s both write to %s: give each output its own path", d.flag, o.flag, key)
			}
		}
		done = append(done, seen{o.flag, key, info})
	}
	return nil
}

// removeCreated deletes the files a run created before it failed to start, so a usage error leaves nothing behind.
func removeCreated(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}

// willCreate reports whether opening path for writing creates a new file (it does not exist yet).
func willCreate(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// headerError words a rejected --http-header.
func headerError(name, value string) error {
	switch {
	case !validHeaderName(name):
		return fmt.Errorf("header name %q is not a valid HTTP field name (letters, digits and !#$%%&'*+-.^_`|~ only)", name)
	case !validHeaderValue(value):
		return fmt.Errorf("header value for %s has a control character (CR, LF, ...) or leading/trailing space", name)
	}
	return nil
}

// statOK returns path's FileInfo, or nil when it cannot be read.
func statOK(path string) os.FileInfo {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return st
}
