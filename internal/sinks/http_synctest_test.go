package sinks

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The HTTP sink over the in-memory network inside a synctest bubble: no sockets, no DNS, no wall time. Batches
// flush at the boundary, Close flushes the remainder, and the server sees the NDJSON bodies and headers it must.
func TestHTTPBatchFlushesOverTheInMemoryNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var bodies []string
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, r.Header.Get("Content-Type")+"|"+r.Header.Get("X-Test")+"|"+string(b))
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		cl := srv.Client() // also sets srv.URL; the sink's client is routed to the in-memory listener
		s := NewHTTP(srv.URL, 3, map[string]string{"X-Test": "1"})
		s.client = cl
		for i := 0; i < 7; i++ {
			if err := s.Write(nil, map[string]int{"i": i}); err != nil {
				t.Fatal(err)
			}
		}
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n != 2 {
			t.Fatalf("%d flushes before Close, want one per full batch", n)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(bodies) != 3 {
			t.Fatalf("batches: %q", bodies)
		}
		want := "application/x-ndjson|1|"
		for i, b := range bodies[:2] {
			if !strings.HasPrefix(b, want) || strings.Count(b, "\n") != 3 {
				t.Fatalf("batch %d: %q", i, b)
			}
		}
		if !strings.HasPrefix(bodies[2], want) || !strings.HasSuffix(bodies[2], "{\"i\":6}\n") {
			t.Fatalf("final batch: %q", bodies[2])
		}
		if s.Bytes() != int64(7*8) {
			t.Fatalf("bytes %d", s.Bytes())
		}
		cl.CloseIdleConnections()
		srv.Close()
	})
}

// The sink's 30 s client timeout runs on virtual time too: a handler that answers only after 45 s produces a
// timeout error, and with retries off the flush gives up after exactly the 30 s the client was configured with,
// all in no wall time at all.
func TestHTTPClientTimeoutUsesVirtualTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(45 * time.Second)
			w.WriteHeader(http.StatusOK)
		}))
		cl := srv.Client()
		cl.Timeout = 30 * time.Second
		s := NewHTTPOptions(srv.URL, 1, nil, FormatRaw, "", HTTPOptions{Limits: &Limits{MaxRetries: 0, MaxRetryWait: time.Minute}})
		s.client = cl
		start := time.Now()
		err := s.Write(nil, 1)
		if took := time.Since(start); err == nil || !strings.Contains(err.Error(), "context deadline exceeded") || took != 30*time.Second {
			t.Fatalf("flush returned (%v) after %v, want a timeout at the 30 s client deadline", err, took)
		}
		synctest.Sleep(20 * time.Second) // the abandoned handler still runs to its 45 s sleep
		cl.CloseIdleConnections()
		srv.Close()
	})
}
