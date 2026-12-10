// Package progress reports how far a long run has got, on stderr, while it runs.
//
// Rules (AGENTS.md, "Evidence and telemetry"): the run being measured only bumps atomic counters it keeps anyway.
// A separate goroutine reads them on a ticker and does all the formatting and writing, so the hot path gains no
// I/O, no lock and no timer call. Nothing is written to stdout, and nothing at all when the reporter is not
// started.
//
// Two shapes:
//   - Live: one line, redrawn in place every LiveInterval on a terminal ("\r", the text, clear to the end of the
//     line). Any other stderr write goes through Terminal, which clears the line first, so a warning never lands
//     in the middle of it, and Stop clears it so the run summary prints on a clean line.
//   - Periodic: a plain line every PeriodicInterval through a callback (the run's logger), for logs and CI, where
//     a carriage return would leave a mess.
package progress

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

// Modes of the --progress flag.
const (
	ModeAuto   = "auto"   // live on a terminal, periodic lines otherwise; off under --quiet
	ModeAlways = "always" // live even when stderr is not a terminal (off under --quiet still)
	ModeNever  = "never"
)

// Modes lists the --progress values in help order.
var Modes = []string{ModeAuto, ModeAlways, ModeNever}

// Intervals. A terminal redraws once a second, which is enough to look alive. Logs get a line every 10 seconds:
// a ten-minute stream writes 60 lines, which a CI log can hold, instead of 600.
const (
	LiveInterval     = time.Second
	PeriodicInterval = 10 * time.Second
	// rateWindow is how far back the events-per-second figure looks, so a slow start (planning, a --start in the
	// future) stops weighing on the rate and the ETA after a few seconds.
	rateWindow = 10 * time.Second
	barWidth   = 20
)

// Stats is one progress reading.
type Stats struct {
	Noun     string        // "events", "lines"
	Done     int64         // units written so far
	Total    int64         // units expected; 0 when unknown
	Rate     float64       // units per second over the recent window; 0 when not known yet
	Elapsed  time.Duration // since the reporter started
	Planted  int64         // planted scenario events so far
	ShowPlan bool          // Planted is meaningful (scenarios were planned)
}

// ETA is the time left at the current rate, and whether it can be computed (a known total and a rate).
func (s Stats) ETA() (time.Duration, bool) {
	if s.Total <= 0 || s.Rate <= 0 {
		return 0, false
	}
	left := max(s.Total-s.Done, 0)
	return time.Duration(float64(left) / s.Rate * float64(time.Second)), true
}

// fraction is Done/Total, capped at 1: duplicates and poison records come on top of -n, so Done can pass Total.
func (s Stats) fraction() float64 {
	if s.Total <= 0 {
		return 0
	}
	return min(float64(s.Done)/float64(s.Total), 1)
}

// parts are the comma-separated pieces after the count, shared by both shapes.
func (s Stats) parts() []string {
	var p []string
	if s.Rate > 0 {
		p = append(p, telemetry.Comma(int64(s.Rate))+"/s")
	}
	p = append(p, dur(s.Elapsed)+" elapsed")
	if eta, ok := s.ETA(); ok {
		p = append(p, "ETA "+dur(eta))
	}
	if s.ShowPlan {
		p = append(p, telemetry.Comma(s.Planted)+" planted")
	}
	return p
}

func (s Stats) count() string {
	if s.Total > 0 {
		return telemetry.Comma(s.Done) + " of " + telemetry.Comma(s.Total) + " " + s.Noun
	}
	return telemetry.Comma(s.Done) + " " + s.Noun
}

// PlainLine is the periodic shape: "progress: 412,345 of 1,000,000 events (41%), 5,003/s, 1m22s elapsed, ETA 1m57s, 3 planted".
func PlainLine(s Stats) string {
	head := "progress: " + s.count()
	if s.Total > 0 {
		head += fmt.Sprintf(" (%d%%)", int(s.fraction()*100))
	}
	return strings.Join(append([]string{head}, s.parts()...), ", ")
}

// LiveLine is the in-place shape, at most width-1 columns so the terminal never wraps it (a wrapped line cannot be
// redrawn with a carriage return): "[########............]  41% 412,345 of 1,000,000 events, 5,003/s, ...". The
// bar is dropped first when the line is too wide, then the tail is cut.
func LiveLine(s Stats, width int) string {
	body := strings.Join(append([]string{s.count()}, s.parts()...), ", ")
	line := body
	if s.Total > 0 {
		pct := fmt.Sprintf("%3d%% ", int(s.fraction()*100))
		filled := int(s.fraction() * barWidth)
		bar := "[" + strings.Repeat("#", filled) + strings.Repeat(".", barWidth-filled) + "] "
		line = bar + pct + body
		if width > 0 && len(line) > width-1 {
			line = pct + body
		}
	}
	if width > 1 && len(line) > width-1 {
		line = line[:width-1] // ASCII only, so bytes are columns
	}
	return line
}

// Terminal is stderr while a live line is shown. Writes from anything else (the logger) clear the line first;
// the next tick draws it again below them.
type Terminal struct {
	mu    sync.Mutex
	w     io.Writer
	drawn bool
}

// NewTerminal wraps w, a terminal.
func NewTerminal(w io.Writer) *Terminal { return &Terminal{w: w} }

const clearLine = "\r\x1b[K"

// Write clears the live line, if one is shown, then writes p.
func (t *Terminal) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.drawn {
		t.drawn = false
		if _, err := io.WriteString(t.w, clearLine); err != nil {
			return 0, err
		}
	}
	return t.w.Write(p)
}

// Draw replaces the live line with line.
func (t *Terminal) Draw(line string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = io.WriteString(t.w, "\r"+line+"\x1b[K")
	t.drawn = true
}

// Clear removes the live line, if one is shown.
func (t *Terminal) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.drawn {
		_, _ = io.WriteString(t.w, clearLine)
		t.drawn = false
	}
}

// Options configure a Reporter.
type Options struct {
	Noun  string
	Total int64 // 0 when unknown: no percentage, bar or ETA
	// Read returns the counters: units done and planted events. It runs on the reporter's goroutine and must
	// only load atomics.
	Read     func() (done, planted int64)
	ShowPlan bool
	// Live draws on Term every LiveInterval; otherwise Log gets a PlainLine (and the Stats) every PeriodicInterval.
	Live  bool
	Term  *Terminal
	Width int // terminal columns, for Live
	Log   func(line string, s Stats)
	// Interval overrides the default interval of the shape (tests).
	Interval time.Duration
	// Now is the clock (tests); default time.Now.
	Now func() time.Time
}

type sample struct {
	t time.Time
	n int64
}

// Reporter reads the counters on a ticker and reports them.
type Reporter struct {
	o       Options
	start   time.Time
	samples []sample // recent readings, oldest first, for the rate
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

// Start begins reporting on its own goroutine. Call Stop when the run ends.
func Start(o Options) *Reporter {
	r := newReporter(o)
	interval := o.Interval
	if interval <= 0 {
		interval = PeriodicInterval
		if o.Live {
			interval = LiveInterval
		}
	}
	go func() {
		defer close(r.done)
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-tk.C:
				r.tick()
			}
		}
	}()
	return r
}

func newReporter(o Options) *Reporter {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Noun == "" {
		o.Noun = "events"
	}
	now := o.Now()
	return &Reporter{o: o, start: now, samples: []sample{{now, 0}}, stop: make(chan struct{}), done: make(chan struct{})}
}

// Stop ends the reporting and clears the live line, so whatever is written next starts on a clean line. It is safe
// to call more than once, and on a nil Reporter.
func (r *Reporter) Stop() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		close(r.stop)
		<-r.done
		if r.o.Live && r.o.Term != nil {
			r.o.Term.Clear()
		}
	})
}

// read takes one reading and returns the Stats, keeping rateWindow of readings for the rate.
func (r *Reporter) read() Stats {
	now := r.o.Now()
	done, planted := r.o.Read()
	r.samples = append(r.samples, sample{now, done})
	// Drop readings older than the window, keeping at least one before now to measure from.
	for len(r.samples) > 2 && now.Sub(r.samples[1].t) >= rateWindow {
		r.samples = r.samples[1:]
	}
	old := r.samples[0]
	rate := 0.0
	if dt := now.Sub(old.t).Seconds(); dt > 0 {
		rate = float64(done-old.n) / dt
	}
	return Stats{Noun: r.o.Noun, Done: done, Total: r.o.Total, Rate: max(rate, 0), Elapsed: now.Sub(r.start),
		Planted: planted, ShowPlan: r.o.ShowPlan}
}

func (r *Reporter) tick() {
	s := r.read()
	if r.o.Live {
		if r.o.Term != nil {
			r.o.Term.Draw(LiveLine(s, r.o.Width))
		}
		return
	}
	if r.o.Log != nil {
		r.o.Log(PlainLine(s), s)
	}
}

// dur renders a duration to the second: 45s, 1m22s, 2h03m.
func dur(d time.Duration) string {
	d = d.Round(time.Second)
	if d < 0 {
		d = 0
	}
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}
