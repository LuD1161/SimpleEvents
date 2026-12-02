package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/LuD1161/SimpleEvents/internal/ui"
)

// Logging: every command writes its diagnostics (run summary, warnings, errors, debug detail) to stderr through
// one slog.Logger per run, built from the shared flags below. stdout carries data only. Help and usage text are
// not logging and stay plain writes.

const progName = "simple-events"

var (
	logLevelSpec  = Spec{"log-level", "", "LEVEL", "info", "stderr detail: error, warn, info or debug"}
	quietSpec     = Spec{"quiet", "q", "", "", "only warnings and errors on stderr (same as --log-level warn)"}
	verboseSpec   = Spec{"verbose", "v", "", "", "add debug detail on stderr (same as --log-level debug)"}
	logFormatSpec = Spec{"log-format", "", "NAME", "text", "stderr format: text (readable lines; a long message such as a list continues on indented lines) or json (one JSON object per message, one per line)"}
	colorSpec     = Spec{"color", "", "WHEN", ui.ColorAuto, "style output for people (bold titles, dim notes, green passes, red failures): auto (only on a terminal, and not when NO_COLOR is set), always, or never. --json, --log-format json, events and labels are never styled"}
	// logSpecs are the global flags, accepted by every command before or after its name.
	logSpecs = []Spec{logLevelSpec, quietSpec, verboseSpec, logFormatSpec, colorSpec}
)

// LogOptions are the parsed values of the shared logging flags. It does not depend on any flag parser: whatever
// parses the command line fills it in and calls NewLogger.
type LogOptions struct {
	Level, Format  string // --log-level and --log-format values
	Quiet, Verbose bool   // -q/--quiet and -v/--verbose
	LevelSet       bool   // --log-level was given explicitly (its default does not conflict with -q or -v)
	Color          string // --color: auto, always or never ("" is auto)
}

// NewLogger builds the run's stderr logger from the logging flags. A conflicting combination or an unknown value
// is a usage error (exit 2) naming the flags involved.
func NewLogger(w io.Writer, l LogOptions) (*slog.Logger, error) {
	level, err := ResolveLevel(l)
	if err != nil {
		return nil, err
	}
	if l.Color != "" && !slices.Contains(ui.ColorModes, l.Color) {
		return nil, usageErr("--color must be auto, always or never, got %q", l.Color)
	}
	switch l.Format {
	case "text":
		h := newTextHandler(w, level)
		h.st = ui.For(w, l.Color)
		return slog.New(h), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})), nil
	}
	return nil, usageErr("--log-format must be text or json, got %q", l.Format)
}

// ResolveLevel turns --log-level, -q and -v into one level, rejecting combinations that conflict.
func ResolveLevel(l LogOptions) (slog.Level, error) {
	switch {
	case l.Quiet && l.Verbose:
		return 0, usageErr("--quiet and --verbose conflict: give one of them")
	case l.Quiet && l.LevelSet:
		return 0, usageErr("--quiet and --log-level conflict: give one of them")
	case l.Verbose && l.LevelSet:
		return 0, usageErr("--verbose and --log-level conflict: give one of them")
	case l.Quiet:
		return slog.LevelWarn, nil
	case l.Verbose:
		return slog.LevelDebug, nil
	}
	level, err := parseLevel(l.Level)
	if err != nil {
		return 0, usageErr("%v", err)
	}
	return level, nil
}

func parseLevel(s string) (slog.Level, error) {
	switch s {
	case "error":
		return slog.LevelError, nil
	case "warn":
		return slog.LevelWarn, nil
	case "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	}
	return 0, fmt.Errorf("--log-level must be error, warn, info or debug, got %q", s)
}

// textHandler renders "simple-events: [level: ]msg key=value ..." on one write per record, close to the plain
// lines the tool printed before it had levels. Info and error carry no label (an error reads as one already);
// warn and debug do. A message that already names the program ("simple-events score: ...") is not prefixed again.
type textHandler struct {
	mu    *sync.Mutex
	w     io.Writer
	level slog.Level
	attrs []slog.Attr
	group string
	st    ui.Style // colours the level label (warning: yellow, debug: dim) and an error's message (red)
}

func newTextHandler(w io.Writer, level slog.Level) *textHandler {
	return &textHandler{mu: &sync.Mutex{}, w: w, level: level}
}

func (h *textHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }

func (h *textHandler) Handle(_ context.Context, r slog.Record) error {
	var sb strings.Builder
	if !strings.HasPrefix(r.Message, progName) {
		sb.WriteString(progName + ": ")
	}
	msg := r.Message
	switch {
	case r.Level >= slog.LevelError:
		msg = h.st.Red(msg)
	case r.Level >= slog.LevelWarn:
		sb.WriteString(h.st.BoldYellow("warning:") + " ")
	case r.Level >= slog.LevelInfo:
	default:
		sb.WriteString(h.st.Dim("debug:") + " ")
	}
	sb.WriteString(msg)
	for _, a := range h.attrs {
		writeAttr(&sb, "", a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&sb, h.group, a)
		return true
	})
	sb.WriteByte('\n')
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, sb.String())
	return err
}

func writeAttr(sb *strings.Builder, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, g := range a.Value.Group() {
			writeAttr(sb, p, g)
		}
		return
	}
	v := a.Value.String()
	if v == "" || strings.ContainsAny(v, " \t\n\"=") {
		v = strconv.Quote(v)
	}
	sb.WriteString(" " + prefix + a.Key + "=" + v)
}

func (h *textHandler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append([]slog.Attr{}, h.attrs...)
	for _, a := range as {
		if h.group != "" {
			a = slog.Attr{Key: strings.TrimSuffix(h.group, ".") + "." + a.Key, Value: a.Value}
		}
		c.attrs = append(c.attrs, a)
	}
	return &c
}

func (h *textHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.group = h.group + name + "."
	return &c
}
