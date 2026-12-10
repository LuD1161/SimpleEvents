package cli

import (
	"context"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/progress"
	"github.com/LuD1161/SimpleEvents/internal/ui"
)

// progressSpec is the --progress flag of the commands that can run for a long time (generate, replay).
var progressSpec = Spec{"progress", "", "WHEN", progress.ModeAuto,
	"progress on stderr while the run works: auto (a line redrawn in place every second on a terminal; a plain line every 10s when stderr is a file or pipe; off when events go to the same terminal), always (the redrawn line even when stderr is not a terminal), or never. -q and --log-level warn or error turn it off; with --log-format json it is an info record every 10s. stdout never carries it"}

// progressInterval overrides the reporter's interval; tests set it so a periodic line comes without a 10s wait.
var progressInterval time.Duration

// checkProgressMode rejects an unknown --progress value (usage error) before anything is opened.
func checkProgressMode(cmd, mode string) error {
	if !slices.Contains(progress.Modes, mode) {
		return usageErr("%s: --progress must be one of %s, got %q", cmd, strings.Join(progress.Modes, ", "), mode)
	}
	return nil
}

// progressSetup is how a run reports progress, decided once before its outputs are opened.
type progressSetup struct {
	on, live bool
	term     *progress.Terminal
	width    int
	lg       *slog.Logger
	json     bool
}

// setupProgress decides whether and how the run reports progress. dataToStdout says the run writes its data to
// stdout. When a live line is drawn, the run's logger is replaced (in env too) by one that writes through the
// progress Terminal, so a warning during the run clears the line instead of landing inside it; the logger to use
// from here on is returned.
func setupProgress(env *Env, mode string, dataToStdout bool) (*progressSetup, *slog.Logger) {
	lg := env.log()
	ps := &progressSetup{lg: lg}
	if mode == progress.ModeNever || !lg.Enabled(context.Background(), slog.LevelInfo) {
		return ps, lg // -q and --log-level warn/error ask for no info lines: progress is one
	}
	th, text := lg.Handler().(*textHandler)
	f, isFile := env.Stderr.(*os.File)
	tty := isFile && ui.IsTerminal(f) && os.Getenv("TERM") != "dumb"
	ps.on, ps.json = true, !text
	ps.live = text && (mode == progress.ModeAlways || tty)
	if mode == progress.ModeAuto && ps.live && dataToStdout {
		// Events printed to the same terminal would be torn by a redrawn line; they are their own progress.
		if out, ok := env.Stdout.(*os.File); ok && ui.IsTerminal(out) {
			ps.on, ps.live = false, false
			return ps, lg
		}
	}
	if ps.live {
		ps.term = progress.NewTerminal(env.Stderr)
		ps.width = ui.Width(env.Stderr)
		if isFile {
			if c := ui.Columns(f); c > 0 {
				ps.width = c
			}
		}
		h := *th
		h.w = ps.term
		lg = slog.New(&h)
		env.Log, ps.lg = lg, lg
	}
	return ps, lg
}

// start begins reporting, or returns nil (a no-op Reporter) when progress is off. read must only load atomics.
func (ps *progressSetup) start(noun string, total int64, showPlanted bool, read func() (done, planted int64)) *progress.Reporter {
	if !ps.on {
		return nil
	}
	o := progress.Options{Noun: noun, Total: total, Read: read, ShowPlan: showPlanted, Live: ps.live, Term: ps.term, Width: ps.width, Interval: progressInterval}
	if !ps.live {
		lg, asJSON := ps.lg, ps.json
		o.Log = func(line string, s progress.Stats) {
			if !asJSON {
				lg.Info(line)
				return
			}
			attrs := []any{s.Noun, s.Done, "per_second", int64(s.Rate), "elapsed_seconds", int64(s.Elapsed.Seconds())}
			if s.Total > 0 {
				attrs = append(attrs, "total", s.Total)
			}
			if eta, ok := s.ETA(); ok {
				attrs = append(attrs, "eta_seconds", int64(eta.Seconds()))
			}
			if s.ShowPlan {
				attrs = append(attrs, "planted", s.Planted)
			}
			lg.Info("progress", attrs...)
		}
	}
	return progress.Start(o)
}
