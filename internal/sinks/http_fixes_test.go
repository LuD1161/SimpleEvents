package sinks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// A 301, 302 or 307 answer is an error that names the Location; the sink never follows it. Go would resend a
// 301/302 POST as a body-less GET (the events lost, the run counted as delivered), and would send custom headers
// such as an API key to the host a 307 names.
func TestHTTPRedirectIsAnErrorNotFollowed(t *testing.T) {
	var landed, otherHost atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHost.Add(1)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/r301":
			http.Redirect(w, r, "/landing?token=LOCSECRET", http.StatusMovedPermanently)
		case "/r302":
			http.Redirect(w, r, "/landing", http.StatusFound)
		case "/r307":
			http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
		default:
			landed.Add(1)
		}
	}))
	defer srv.Close()
	for _, path := range []string{"/r301", "/r302", "/r307"} {
		s := NewHTTPOptions(srv.URL+path, 1, map[string]string{"X-Api-Key": "SECRETKEY"}, FormatRaw, "",
			HTTPOptions{Limits: limits(1000, 1<<20, 3, time.Minute)})
		err := s.Write(nil, map[string]int{"i": 1})
		if err == nil || !strings.Contains(err.Error(), "redirect") || !strings.Contains(err.Error(), "Location") ||
			!strings.Contains(err.Error(), "set --out to the final URL") {
			t.Fatalf("%s: want a redirect error naming the Location, got %v", path, err)
		}
		if strings.Contains(err.Error(), "LOCSECRET") {
			t.Fatalf("%s: the Location's query value leaked: %v", path, err)
		}
		if st := s.Stats(); st.Requests != 1 || st.Retries != 0 {
			t.Fatalf("%s: a redirect is not retried: %+v", path, st)
		}
		if err := s.Close(); err == nil {
			t.Fatalf("%s: Close must report the failed batch", path)
		}
	}
	if landed.Load() != 0 || otherHost.Load() != 0 {
		t.Fatalf("redirect followed: %d requests at the landing path, %d at the other host", landed.Load(), otherHost.Load())
	}
}

// An Elastic bulk 200 with "errors": true is not a success. Items answered 429 are resent on their own (and
// counted); an item rejected for good fails the batch with the error Elasticsearch gave, counted too.
func TestElasticBulkItemErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{script: []func(http.ResponseWriter){
			bulkReply(`{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":429,"error":{"type":"es_rejected_execution_exception","reason":"queue full"}}},{"index":{"status":201}}]}`),
			bulkReply(`{"errors":false,"items":[{"index":{"status":201}}]}`),
		}}
		s, stop := newTestSink(t, rec, 3, FormatElasticBulk, HTTPOptions{Limits: limits(1000, 1<<20, 3, time.Minute)})
		defer stop()
		for i := 0; i < 3; i++ {
			if err := s.Write(nil, map[string]int{"i": i}); err != nil {
				t.Fatalf("a 429 item that succeeds on retry must deliver: %v", err)
			}
		}
		bodies, _ := rec.snapshot()
		if len(bodies) != 2 || strings.Count(bodies[1], "\n") != 2 || !strings.Contains(bodies[1], `{"i":1}`) {
			t.Fatalf("the retry must resend only the 429 item: %q", bodies)
		}
		if st := s.Stats(); st.BulkItemsRetried != 1 || st.BulkItemsRejected != 0 || st.Retries != 1 {
			t.Fatalf("stats %+v", st)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{script: []func(http.ResponseWriter){
			bulkReply(`{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"failed to parse field [x]"}}}]}`),
		}}
		s, stop := newTestSink(t, rec, 2, FormatElasticBulk, HTTPOptions{Limits: limits(1000, 1<<20, 3, time.Minute)})
		defer stop()
		_ = s.Write(nil, 1)
		err := s.Write(nil, 2)
		if err == nil || !strings.Contains(err.Error(), "rejected 1 of 2 items") || !strings.Contains(err.Error(), "mapper_parsing_exception: failed to parse field [x]") {
			t.Fatalf("want the rejected item named, got %v", err)
		}
		if st := s.Stats(); st.BulkItemsRejected != 1 || st.Requests != 1 {
			t.Fatalf("stats %+v", st)
		}
	})
	// 429 items that keep failing are given up after the retries and counted as rejected.
	synctest.Test(t, func(t *testing.T) {
		busy := bulkReply(`{"errors":true,"items":[{"index":{"status":429}}]}`)
		rec := &recorder{script: []func(http.ResponseWriter){busy, busy, busy}}
		s, stop := newTestSink(t, rec, 1, FormatElasticBulk, HTTPOptions{Limits: limits(1000, 1<<20, 2, time.Minute)})
		defer stop()
		if err := s.Write(nil, 1); err == nil || !strings.Contains(err.Error(), "after 3 attempts") {
			t.Fatalf("got %v", err)
		}
		if st := s.Stats(); st.BulkItemsRejected != 1 || st.BulkItemsRetried != 2 {
			t.Fatalf("stats %+v", st)
		}
	})
}

func bulkReply(body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

// Poison records are not valid JSON. The HEC and bulk envelopes carry them as JSON strings, so the request body
// stays valid: HEC "event": "<raw line>", bulk {"message": "<raw line>"}. Valid records are embedded unchanged.
func TestPoisonRecordsKeepHECAndBulkBodiesValid(t *testing.T) {
	ts := 1.5
	if got := string(hecLine([]byte("{bad\n"), true, &ts, "st")); got != `{"time":1.5,"sourcetype":"st","event":"{bad"}`+"\n" {
		t.Fatalf("hec poison: %s", got)
	}
	if got := string(hecLine([]byte(`{"a":1}`+"\n"), true, nil, "")); got != `{"event":{"a":1}}`+"\n" {
		t.Fatalf("hec valid: %s", got)
	}
	if got := string(bulkAction([]byte("{bad\n"), true, "ix")); got != `{"index":{"_index":"ix"}}`+"\n"+`{"message":"{bad"}`+"\n" {
		t.Fatalf("bulk poison: %s", got)
	}
	if got := string(bulkAction([]byte("42\n"), true, "ix")); !strings.HasSuffix(got, `{"message":"42"}`+"\n") {
		t.Fatalf("bulk non-object: %s", got)
	}
	if got := string(bulkAction([]byte(`{"a":1}`+"\n"), true, "ix")); !strings.HasSuffix(got, "\n"+`{"a":1}`+"\n") {
		t.Fatalf("bulk valid: %s", got)
	}
	// Through Write (generate --poison) and WriteLine (replay of a poison file), every body is a sequence of valid
	// JSON values, as HEC and the bulk API parse it.
	for _, format := range []string{FormatSplunkHEC, FormatElasticBulk} {
		var mu sync.Mutex
		var bodies [][]byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, b)
			mu.Unlock()
		}))
		s := NewHTTPOptions(srv.URL, 10, nil, format, "", HTTPOptions{Limits: limits(1000, 1<<20, 0, time.Minute)})
		e := &core.Ev{TS: 1, Source: KindAWS}
		if err := s.Write(e, map[string]any{"eventName": "x"}); err != nil {
			t.Fatal(err)
		}
		if err := s.Write(e, `{"truncated":`); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteLine([]byte("not json at all\n")); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteLine([]byte("\n")); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if len(bodies) != 1 {
			t.Fatalf("%s: %d bodies", format, len(bodies))
		}
		dec := json.NewDecoder(bytes.NewReader(bodies[0]))
		n := 0
		for {
			var v map[string]any
			if err := dec.Decode(&v); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: body is not valid JSON after %d values: %v\n%s", format, n, err, bodies[0])
			}
			n++
		}
		if want := map[string]int{FormatSplunkHEC: 4, FormatElasticBulk: 8}[format]; n != want {
			t.Fatalf("%s: %d JSON values, want %d:\n%s", format, n, want, bodies[0])
		}
		if !bytes.Contains(bodies[0], []byte(`"{\"truncated\":"`)) || !bytes.Contains(bodies[0], []byte(`"not json at all"`)) {
			t.Fatalf("%s: raw lines not carried as strings:\n%s", format, bodies[0])
		}
	}
}

// Cancelling the run (Ctrl-C) cuts short an in-flight request and a rate-limit wait at once, instead of after the
// response or the full 1/rps wait. Close then gives what is still buffered one attempt with a short grace period.
func TestHTTPCancellationStopsRequestsAndWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int64
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				select { // a collector that holds the first response
				case <-time.After(10 * time.Second):
				case <-r.Context().Done():
				}
			}
		}))
		cl := srv.Client()
		s := NewHTTPOptions(srv.URL, 1, nil, FormatRaw, "", HTTPOptions{Ctx: ctx, Limits: limits(1000, 1<<20, 3, time.Minute)})
		cl.Timeout, cl.CheckRedirect = s.client.Timeout, s.client.CheckRedirect
		s.client = cl
		go func() { time.Sleep(time.Second); cancel() }()
		start := time.Now()
		err := s.Write(nil, 1)
		if !errors.Is(err, context.Canceled) || time.Since(start) != time.Second {
			t.Fatalf("in-flight request: %v after %v, want context.Canceled after 1s", err, time.Since(start))
		}
		// The interrupted batch is still buffered: Close sends it once, without retries.
		if err := s.Close(); err != nil {
			t.Fatalf("final flush: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("%d requests, want the cancelled one and the final flush", calls.Load())
		}
		cl.CloseIdleConnections()
		srv.Close()
	})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rec := &recorder{}
		s, stop := newTestSink(t, rec, 1, FormatRaw, HTTPOptions{Ctx: ctx, Limits: limits(0.01, 1<<20, 3, time.Minute)})
		defer stop()
		if err := s.Write(nil, 1); err != nil {
			t.Fatal(err)
		}
		go func() { time.Sleep(time.Second); cancel() }()
		start := time.Now()
		err := s.Write(nil, 2) // the next request is 100 s away at 0.01 requests per second
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "rate limit") || time.Since(start) != time.Second {
			t.Fatalf("rate-limit wait: %v after %v", err, time.Since(start))
		}
		// The final flush still honours the rate: its wait is longer than the grace period, so it gives up.
		start = time.Now()
		if err := s.Close(); err == nil || time.Since(start) != closeGrace {
			t.Fatalf("final flush: %v after %v", err, time.Since(start))
		}
	})
}

// No message names the URL's user info or query values: not an HTTP error, not a connection error, not a retry
// warning.
func TestHTTPMessagesRedactURLSecrets(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	secretURL := strings.Replace(srv.URL, "http://", "http://user:SuperSecretPw@", 1) + "/x?token=QUERYSECRET"
	var logs bytes.Buffer
	s := NewHTTPOptions(secretURL, 1, nil, FormatRaw, "", HTTPOptions{Limits: limits(1000, 1<<20, 3, time.Minute),
		Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	s.backoff.base = time.Millisecond
	err := s.Write(nil, 1)
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("got %v", err)
	}
	refused := NewHTTPOptions("http://user:SuperSecretPw@127.0.0.1:1/x?token=QUERYSECRET", 1, nil, FormatRaw, "",
		HTTPOptions{Limits: limits(1000, 1<<20, 0, time.Minute)})
	err2 := refused.Write(nil, 1)
	if err2 == nil {
		t.Fatal("port 1 must refuse")
	}
	for _, text := range []string{err.Error(), err2.Error(), logs.String()} {
		if strings.Contains(text, "SuperSecretPw") || strings.Contains(text, "QUERYSECRET") {
			t.Fatalf("secret in message: %s", text)
		}
		if !strings.Contains(text, "REDACTED") {
			t.Fatalf("URL not shown redacted: %s", text)
		}
	}
	if !strings.Contains(logs.String(), "HTTP 503") {
		t.Fatalf("retry warning missing: %s", logs.String())
	}
}

// A batch that failed for good is dropped: Close returns the failure and does not POST it a second time (once
// with a 4xx, once after the retries of a 5xx ran out).
func TestHTTPFailedBatchIsNotResentOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, code := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
			fail := status(code, "")
			rec := &recorder{script: []func(http.ResponseWriter){fail, fail, fail}}
			s, stop := newTestSink(t, rec, 2, FormatRaw, HTTPOptions{Limits: limits(1000, 1<<20, 1, time.Minute)})
			_ = s.Write(nil, 1)
			werr := s.Write(nil, 2)
			if werr == nil {
				t.Fatalf("%d: want an error", code)
			}
			bodies, _ := rec.snapshot()
			sent := len(bodies)
			if err := s.Write(nil, 3); err == nil {
				t.Fatalf("%d: a write after a failed batch must fail too", code)
			}
			if err := s.Close(); err == nil {
				t.Fatalf("%d: Close must report the failure", code)
			}
			if bodies, _ = rec.snapshot(); len(bodies) != sent {
				t.Fatalf("%d: Close re-sent the failed batch: %d requests, then %d", code, sent, len(bodies))
			}
			stop()
		}
	})
}

// A request that times out is retried within the retry limits, with the configured per-request timeout.
func TestHTTPTimeoutIsRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int64
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				select {
				case <-time.After(45 * time.Second):
				case <-r.Context().Done():
				}
			}
		}))
		cl := srv.Client()
		s := NewHTTPOptions(srv.URL, 1, nil, FormatRaw, "", HTTPOptions{Timeout: 10 * time.Second, Seed: 1,
			Limits: limits(1000, 1<<20, 3, time.Minute)})
		if s.client.Timeout != 10*time.Second {
			t.Fatalf("timeout %v", s.client.Timeout)
		}
		cl.Timeout, cl.CheckRedirect = s.client.Timeout, s.client.CheckRedirect
		s.client = cl
		start := time.Now()
		if err := s.Write(nil, 1); err != nil {
			t.Fatalf("a timeout must be retried: %v", err)
		}
		if st := s.Stats(); st.Requests != 2 || st.Retries != 1 || time.Since(start) != 10*time.Second+st.BackoffWait {
			t.Fatalf("stats %+v after %v", st, time.Since(start))
		}
		if d := NewHTTP("http://x", 1, nil); d.client.Timeout != DefaultRequestTimeout || DefaultRequestTimeout != 30*time.Second {
			t.Fatalf("default timeout %v", d.client.Timeout)
		}
		cl.CloseIdleConnections()
		srv.Close()
	})
}

// With a flush interval (stream mode) a partial batch goes out once its oldest record has waited that long,
// instead of when --batch records have piled up.
func TestHTTPFlushIntervalSendsPartialBatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{}
		s, stop := newTestSink(t, rec, 500, FormatRaw, HTTPOptions{FlushInterval: time.Second, Limits: limits(1000, 1<<20, 3, time.Minute)})
		defer stop()
		start := time.Now()
		_ = s.Write(nil, 1)
		time.Sleep(300 * time.Millisecond)
		_ = s.Write(nil, 2)
		time.Sleep(time.Second)
		synctest.Wait()
		bodies, times := rec.snapshot()
		if len(bodies) != 1 || bodies[0] != "1\n2\n" || times[0].Sub(start) != time.Second {
			t.Fatalf("want one batch of both records 1s after the first: %q at %v", bodies, times)
		}
		_ = s.Write(nil, 3)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if bodies, _ = rec.snapshot(); len(bodies) != 2 || bodies[1] != "3\n" {
			t.Fatalf("second partial batch: %q", bodies)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if st := s.Stats(); st.TimedFlushes != 2 || st.Requests != 2 {
			t.Fatalf("stats %+v", st)
		}
	})
	// Without a flush interval (backfill) nothing is sent before the batch is full.
	synctest.Test(t, func(t *testing.T) {
		rec := &recorder{}
		s, stop := newTestSink(t, rec, 500, FormatRaw, HTTPOptions{Limits: limits(1000, 1<<20, 3, time.Minute)})
		defer stop()
		_ = s.Write(nil, 1)
		time.Sleep(time.Minute)
		synctest.Wait()
		if bodies, _ := rec.snapshot(); len(bodies) != 0 {
			t.Fatalf("sent early: %q", bodies)
		}
		_ = s.Close()
	})
}
