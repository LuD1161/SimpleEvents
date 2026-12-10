package progress

import (
	"bytes"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPlainLine(t *testing.T) {
	s := Stats{Noun: "events", Done: 412345, Total: 1000000, Rate: 5003.7, Elapsed: 82 * time.Second, Planted: 3, ShowPlan: true}
	want := "progress: 412,345 of 1,000,000 events (41%), 5,003/s, 1m22s elapsed, ETA 1m57s, 3 planted"
	if got := PlainLine(s); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	// Unknown total: no percentage, no ETA; no rate yet: no rate; nothing planned: no planted count.
	s = Stats{Noun: "lines", Done: 7, Elapsed: 3 * time.Second}
	if got, want := PlainLine(s), "progress: 7 lines, 3s elapsed"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLiveLine(t *testing.T) {
	s := Stats{Noun: "events", Done: 500, Total: 1000, Rate: 100, Elapsed: 5 * time.Second}
	got := LiveLine(s, 0)
	want := "[##########..........]  50% 500 of 1,000 events, 100/s, 5s elapsed, ETA 5s"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	// Too narrow for the bar: it goes first, then the tail is cut so the terminal never wraps the line.
	if got := LiveLine(s, 60); strings.HasPrefix(got, "[") || len(got) > 59 || !strings.HasPrefix(got, " 50% 500 of 1,000") {
		t.Fatalf("narrow line %q (%d)", got, len(got))
	}
	if got := LiveLine(s, 20); len(got) != 19 {
		t.Fatalf("cut line %q", got)
	}
	// Done past Total (duplicates and poison come on top of -n): capped at 100%, ETA 0.
	s.Done = 1010
	if got := LiveLine(s, 0); !strings.HasPrefix(got, "[####################] 100% 1,010 of 1,000") || !strings.Contains(got, "ETA 0s") {
		t.Fatalf("over-full line %q", got)
	}
	// No total: no bar, no percentage.
	if got := LiveLine(Stats{Noun: "lines", Done: 3, Elapsed: time.Second}, 80); got != "3 lines, 1s elapsed" {
		t.Fatalf("got %q", got)
	}
}

func TestDur(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "0s", -time.Second: "0s", 1500 * time.Millisecond: "2s", 82 * time.Second: "1m22s",
		3*time.Hour + 4*time.Minute + 59*time.Second: "3h04m"} {
		if got := dur(d); got != want {
			t.Errorf("dur(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestETA(t *testing.T) {
	if _, ok := (Stats{Total: 10}).ETA(); ok {
		t.Fatal("ETA without a rate")
	}
	if _, ok := (Stats{Rate: 10}).ETA(); ok {
		t.Fatal("ETA without a total")
	}
	if eta, ok := (Stats{Total: 100, Done: 50, Rate: 10}).ETA(); !ok || eta != 5*time.Second {
		t.Fatalf("ETA = %v, %v", eta, ok)
	}
}

func TestTerminalClearsBeforeOtherWrites(t *testing.T) {
	var b bytes.Buffer
	term := NewTerminal(&b)
	_, _ = term.Write([]byte("before\n")) // nothing drawn: written as is
	term.Draw("50%")
	term.Draw("60%")
	_, _ = term.Write([]byte("warning\n"))
	term.Clear() // nothing drawn any more: no-op
	term.Draw("70%")
	term.Clear()
	want := "before\n\r50%\x1b[K\r60%\x1b[K\r\x1b[Kwarning\n\r70%\x1b[K\r\x1b[K"
	if b.String() != want {
		t.Fatalf("got %q\nwant %q", b.String(), want)
	}
}

// clock is a manual clock for the reporter.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestReporterRateWindow(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	var done int64
	r := newReporter(Options{Total: 1000, Read: func() (int64, int64) { return done, 0 }, Now: c.now})
	if r.o.Noun != "events" {
		t.Fatalf("default noun %q", r.o.Noun)
	}
	// A 20s stall (planning, a --start in the future), then 100 a second: the stall leaves the window.
	c.t = c.t.Add(20 * time.Second)
	r.read()
	for range 12 {
		c.t = c.t.Add(time.Second)
		done += 100
		s := r.read()
		if s.Elapsed < 21*time.Second {
			t.Fatalf("elapsed %v", s.Elapsed)
		}
	}
	s := r.read()
	if s.Rate < 99 || s.Rate > 101 {
		t.Fatalf("rate %v after the stall left the window", s.Rate)
	}
	if len(r.samples) > 12 {
		t.Fatalf("kept %d samples", len(r.samples))
	}
}

func TestReporterPeriodicAndLive(t *testing.T) {
	var n atomic.Int64
	read := func() (int64, int64) { return n.Load(), 2 }
	var mu sync.Mutex
	var lines []string
	r := Start(Options{Total: 10, Read: read, ShowPlan: true, Interval: time.Millisecond,
		Log: func(line string, _ Stats) { mu.Lock(); lines = append(lines, line); mu.Unlock() }})
	n.Store(5)
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := len(lines)
		mu.Unlock()
		if got >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	r.Stop()
	r.Stop() // twice is fine
	mu.Lock()
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "progress: ") || !strings.HasSuffix(lines[len(lines)-1], "2 planted") {
		t.Fatalf("periodic lines %q", lines)
	}
	mu.Unlock()

	var b syncBuf
	term := NewTerminal(&b)
	r = Start(Options{Total: 10, Read: read, Live: true, Term: term, Width: 80, Interval: time.Millisecond})
	for !strings.Contains(b.String(), "of 10 events") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	r.Stop()
	out := b.String()
	if !strings.HasPrefix(out, "\r[") || !strings.HasSuffix(out, "\r\x1b[K") {
		t.Fatalf("live output %q: want redrawn lines, cleared at Stop", out)
	}
	var nilR *Reporter
	nilR.Stop()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
