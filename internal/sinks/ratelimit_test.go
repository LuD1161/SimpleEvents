package sinks

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The pacer's arithmetic on a hand-driven clock: requests that come faster than the rate wait for their slot,
// a request after a quiet spell goes at once, and the slots never come closer than 1/rate.
func TestPacerSpacesRequestsEvenly(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	p := newPacer(4) // 250 ms apart
	for i, c := range []struct {
		at   time.Duration // when the request asks, from t0
		wait time.Duration
	}{
		{0, 0},                      // first request: no wait
		{0, 250 * time.Millisecond}, // asked at once: waits for the next slot
		{100 * time.Millisecond, 400 * time.Millisecond}, // slot at 500 ms
		{2 * time.Second, 0},                             // after a quiet spell: at once, no saved-up burst
		{2*time.Second + 10*time.Millisecond, 240 * time.Millisecond},
	} {
		if got := p.reserve(t0.Add(c.at)); got != c.wait {
			t.Fatalf("request %d at %v waits %v, want %v", i, c.at, got, c.wait)
		}
	}
	// Ten back-to-back requests at 10/s span 900 ms: never more than 10 starts in any one-second window.
	p = newPacer(10)
	var last time.Duration
	for i := 0; i < 10; i++ {
		last += p.reserve(t0.Add(last))
	}
	if last != 900*time.Millisecond {
		t.Fatalf("10 requests at 10/s: last starts at %v, want 900ms", last)
	}
	if newPacer(0).reserve(t0) != 0 || newPacer(0).interval != 0 {
		t.Fatal("a zero rate means no pacing")
	}
	if newPacer(1e-300).interval != maxInterval {
		t.Fatal("a tiny rate caps the interval instead of overflowing")
	}
}

// Backoff doubles from 500 ms up to its 30 s cap, jittered within [0.5, 1.5) of that, and the same seed gives the
// same waits.
func TestBackoffIsDeterministicAndBounded(t *testing.T) {
	a, b, c := newBackoff(7), newBackoff(7), newBackoff(8)
	same := true
	for n := 0; n < 40; n++ {
		da, db, dc := a.next(n), b.next(n), c.next(n)
		if da != db {
			t.Fatalf("attempt %d: seed 7 gave %v and %v", n, da, db)
		}
		if da != dc {
			same = false
		}
		nominal := 30 * time.Second
		if n < 6 {
			nominal = 500 * time.Millisecond << n
		}
		if da < nominal/2 || da >= nominal*3/2 {
			t.Fatalf("attempt %d waits %v, want within [%v, %v)", n, da, nominal/2, nominal*3/2)
		}
	}
	if same {
		t.Fatal("different seeds gave the same jitter")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		v    string
		d    time.Duration
		isOK bool
	}{
		{"", 0, false},
		{"3", 3 * time.Second, true},
		{" 0 ", 0, true},
		{"-1", 0, false},
		{"soon", 0, false},
		{"1.5", 0, false},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second, true},
		{"Sun, 01 Nov 2026 11:00:00 GMT", 0, true},                // a date in the past: retry now
		{"Sunday, 01-Nov-26 12:00:05 GMT", 5 * time.Second, true}, // RFC 850, which HTTP dates also allow
		{"99999999999999999999", 0, false},
		{"9999999999999", maxInterval, true},
	} {
		d, ok := parseRetryAfter(c.v, now)
		if d != c.d || ok != c.isOK {
			t.Errorf("Retry-After %q: got (%v, %v), want (%v, %v)", c.v, d, ok, c.d, c.isOK)
		}
	}
}

func TestDefaultLimitsPerFormat(t *testing.T) {
	for f, want := range map[string]int{FormatRaw: 1 << 20, FormatSplunkHEC: 1_000_000, FormatElasticBulk: 10 << 20, "": 1 << 20} {
		l := DefaultLimits(f)
		if l.MaxRequestBytes != want || l.RequestsPerSecond != 10 || l.MaxRetries != 3 || l.MaxRetryWait != time.Minute {
			t.Fatalf("%q: %+v", f, l)
		}
	}
	if NewHTTPFormat("http://x.example/", 1, nil, FormatSplunkHEC, "").Limits().MaxRequestBytes != SplunkHECMaxRequestBytes {
		t.Fatal("NewHTTPFormat takes the format's built-in limits")
	}
}

// recorder is a test collector: it answers with the statuses and headers of script in turn (200 once the script
// runs out) and records each request's body and arrival time.
type recorder struct {
	mu     sync.Mutex
	script []func(w http.ResponseWriter)
	bodies []string
	times  []time.Time
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	b, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	n := len(r.bodies)
	r.bodies = append(r.bodies, string(b))
	r.times = append(r.times, time.Now())
	var f func(http.ResponseWriter)
	if n < len(r.script) {
		f = r.script[n]
	}
	r.mu.Unlock()
	if f == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	f(w)
}

func (r *recorder) snapshot() ([]string, []time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.bodies...), append([]time.Time(nil), r.times...)
}

func status(code int, retryAfter string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(code)
	}
}

// newTestSink starts rec on the in-memory network of the current synctest bubble and returns a sink pointed at it.
func newTestSink(t *testing.T, rec *recorder, batch int, format string, o HTTPOptions) (*HTTP, func()) {
	t.Helper()
	srv := httptest.NewTestServer(t, rec)
	cl := srv.Client() // also sets srv.URL
	s := NewHTTPOptions(srv.URL, batch, nil, format, "", o)
	cl.Timeout, cl.CheckRedirect = s.client.Timeout, s.client.CheckRedirect // keep the sink's own client settings
	s.client = cl
	return s, func() { cl.CloseIdleConnections(); srv.Close() }
}

func limits(rps float64, maxBytes, retries int, wait time.Duration) *Limits {
	return &Limits{RequestsPerSecond: rps, MaxRequestBytes: maxBytes, MaxRetries: retries, MaxRetryWait: wait}
}

// The owner-facing case: a collector that answers 429 twice (Retry-After in seconds, then as an HTTP date) and
// then 200. The sink waits exactly as long as asked each time, logs both waits, delivers the batch, and counts it.
func TestHTTP429TwiceThen200HonoursRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		rec := &recorder{}
		rec.script = []func(http.ResponseWriter){
			status(http.StatusTooManyRequests, "2"),
			func(w http.ResponseWriter) {
				// An HTTP date three seconds after the second request arrived.
				status(http.StatusTooManyRequests, time.Now().Add(3*time.Second).UTC().Format(http.TimeFormat))(w)
			},
		}
		s, stop := newTestSink(t, rec, 2, FormatRaw, HTTPOptions{Logger: slog.New(slog.NewTextHandler(&logs, nil)),
			Limits: limits(1000, 1<<20, 3, time.Minute)})
		defer stop()
		start := time.Now()
		for i := 0; i < 2; i++ {
			if err := s.Write(nil, i); err != nil {
				t.Fatalf("429, 429, 200 must deliver: %v", err)
			}
		}
		bodies, times := rec.snapshot()
		if len(bodies) != 3 || bodies[0] != "0\n1\n" || bodies[2] != bodies[0] {
			t.Fatalf("bodies %q", bodies)
		}
		if w1, w2 := times[1].Sub(times[0]), times[2].Sub(times[1]); w1 != 2*time.Second || w2 != 3*time.Second {
			t.Fatalf("waits %v and %v, want 2s (Retry-After: 2) and 3s (Retry-After: date)", w1, w2)
		}
		if took := time.Since(start); took != 5*time.Second {
			t.Fatalf("delivery took %v, want 5s", took)
		}
		st := s.Stats()
		if st.Requests != 3 || st.Retries != 2 || st.Status429 != 2 || st.BackoffWait != 5*time.Second || st.BytesSent != 3*4 {
			t.Fatalf("stats %+v", st)
		}
		out := logs.String()
		if strings.Count(out, "level=WARN") != 2 || !strings.Contains(out, "HTTP 429") || !strings.Contains(out, "retry 1 of 3 in 2s (Retry-After)") ||
			!strings.Contains(out, "retry 2 of 3 in 3s (Retry-After)") {
			t.Fatalf("warn log: %s", out)
		}
	})
}

// A 503 with Retry-After waits as asked; a 503 or 429 without one, and a 408, back off exponentially with the
// seeded jitter, so the waits match the backoff sequence for the seed.
func TestHTTPRetryWaitsWithoutRetryAfterUseSeededBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{script: []func(http.ResponseWriter){
			status(http.StatusServiceUnavailable, "4"),
			status(http.StatusServiceUnavailable, ""),
			status(http.StatusTooManyRequests, "not-a-number"),
			status(http.StatusRequestTimeout, ""),
		}}
		s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{Seed: 42, Limits: limits(1000, 1<<20, 5, time.Hour)})
		defer stop()
		if err := s.Write(nil, 1); err != nil {
			t.Fatal(err)
		}
		_, times := rec.snapshot()
		ref := newBackoff(42) // the first wait is the Retry-After one, which draws nothing from the jitter RNG
		want := []time.Duration{4 * time.Second, ref.next(1), ref.next(2), ref.next(3)}
		if len(times) != 5 {
			t.Fatalf("%d requests, want 5", len(times))
		}
		for i, w := range want {
			if got := times[i+1].Sub(times[i]); got != w {
				t.Fatalf("wait %d: %v, want %v", i, got, w)
			}
		}
		if st := s.Stats(); st.Status503 != 2 || st.Status429 != 1 || st.Retries != 4 || st.Requests != 5 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// A 4xx other than 408 and 429 fails at once: the request is wrong, and resending it changes nothing.
func TestHTTPDoesNotRetryOther4xx(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 413} {
		synctest.Test(t, func(t *testing.T) {
			rec := &recorder{script: []func(http.ResponseWriter){status(code, "1")}}
			s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{})
			defer stop()
			err := s.Write(nil, 1)
			bodies, _ := rec.snapshot()
			if err == nil || len(bodies) != 1 || !strings.Contains(err.Error(), "HTTP "+strconv.Itoa(code)) || s.Stats().Retries != 0 {
				t.Fatalf("%d: %d requests, err %v", code, len(bodies), err)
			}
		})
	}
}

// The retries of one request stop at the total wait limit: a Retry-After longer than what is left ends them with
// an error naming the limit, without waiting at all.
func TestHTTPMaxTotalRetryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{script: []func(http.ResponseWriter){status(429, "20"), status(429, "30"), status(429, "11")}}
		s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{Limits: limits(1000, 1<<20, 10, time.Minute)})
		defer stop()
		start := time.Now()
		err := s.Write(nil, 1)
		if err == nil || !strings.Contains(err.Error(), "past the 1m0s total retry wait limit") || !strings.Contains(err.Error(), "HTTP 429") {
			t.Fatalf("err %v", err)
		}
		if took := time.Since(start); took != 50*time.Second {
			t.Fatalf("gave up after %v, want 50s (20 + 30; the third wait of 11 s would pass 60 s)", took)
		}
		if st := s.Stats(); st.Requests != 3 || st.Status429 != 3 || st.BackoffWait != 50*time.Second {
			t.Fatalf("stats %+v", st)
		}
	})
}

// MaxRetries bounds the attempts; zero means a single attempt.
func TestHTTPMaxRetries(t *testing.T) {
	for _, n := range []int{0, 2} {
		synctest.Test(t, func(t *testing.T) {
			rec := &recorder{script: []func(http.ResponseWriter){status(500, ""), status(500, ""), status(500, ""), status(500, "")}}
			s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{Limits: limits(1000, 1<<20, n, time.Hour)})
			defer stop()
			err := s.Write(nil, 1)
			bodies, _ := rec.snapshot()
			if err == nil || len(bodies) != n+1 || !strings.Contains(err.Error(), "after "+strconv.Itoa(n+1)+" attempts") {
				t.Fatalf("max_retries %d: %d requests, err %v", n, len(bodies), err)
			}
		})
	}
}

// The requests-per-second limit holds across batches and retries: at 4 requests per second, eight requests start
// 250 ms apart, the first at once.
func TestHTTPRequestsPerSecondLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{script: []func(http.ResponseWriter){nil, status(503, "0")}} // the second request is resent at once
		s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{Limits: limits(4, 1<<20, 3, time.Minute)})
		defer stop()
		start := time.Now()
		for i := 0; i < 7; i++ {
			if err := s.Write(nil, i); err != nil {
				t.Fatal(err)
			}
		}
		_, times := rec.snapshot()
		if len(times) != 8 {
			t.Fatalf("%d requests, want 8 (7 batches, 1 retry)", len(times))
		}
		for i, at := range times {
			if want := time.Duration(i) * 250 * time.Millisecond; at.Sub(start) != want {
				t.Fatalf("request %d at %v, want %v", i, at.Sub(start), want)
			}
		}
		if st := s.Stats(); st.ThrottleWait != 7*250*time.Millisecond || st.Requests != 8 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// A batch that would grow past MaxRequestBytes goes out early, so no request body is larger than the limit, and
// the envelope bytes count toward it. A single record larger than the limit is an error, not a request that the
// server would refuse.
func TestHTTPSplitsBatchesByBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{}
		// Each HEC line is {"event":"xxxxxxxx"}\n = 21 bytes; 50 bytes hold two.
		s, stop := newTestSink(t, rec, 10, FormatSplunkHEC, HTTPOptions{Limits: limits(1000, 50, 3, time.Minute)})
		defer stop()
		for i := 0; i < 5; i++ {
			if err := s.WriteLine([]byte(`"xxxxxxxx"` + "\n")); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		bodies, _ := rec.snapshot()
		if len(bodies) != 3 || strings.Count(bodies[0], "\n") != 2 || strings.Count(bodies[2], "\n") != 1 {
			t.Fatalf("bodies %q", bodies)
		}
		for _, b := range bodies {
			if len(b) > 50 {
				t.Fatalf("body of %d bytes passes the 50-byte limit", len(b))
			}
		}
		if st := s.Stats(); st.SplitBatches != 2 || st.BytesSent != 5*21 {
			t.Fatalf("stats %+v", st)
		}
		if s.Bytes() != 5*21 {
			t.Fatalf("bytes %d", s.Bytes())
		}
		err := s.WriteLine([]byte(strings.Repeat("y", 60) + "\n"))
		if err == nil || !strings.Contains(err.Error(), "larger than the 50-byte request limit") || !strings.Contains(err.Error(), "--http-max-bytes") {
			t.Fatalf("oversized record: %v", err)
		}
	})
}

// Cancelling the run's context ends a retry wait early with an error that says so.
func TestHTTPRetryWaitStopsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rec := &recorder{script: []func(http.ResponseWriter){status(429, "30")}}
		s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{Ctx: ctx})
		defer stop()
		go func() { time.Sleep(time.Second); cancel() }()
		start := time.Now()
		err := s.Write(nil, 1)
		if err == nil || !strings.Contains(err.Error(), "stopped while waiting to retry") || time.Since(start) != time.Second {
			t.Fatalf("after %v: %v", time.Since(start), err)
		}
	})
}
