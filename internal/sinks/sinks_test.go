package sinks

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

func TestJSONLStdoutFileAndGzip(t *testing.T) {
	var out bytes.Buffer
	s, err := NewJSONL("-", &out)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Write(nil, map[string]any{"b": 1, "a": "<x>"})
	_ = s.Write(nil, "not json {")
	_ = s.Write(nil, []byte("raw"))
	_ = s.WriteLine([]byte("no newline"))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":\"<x>\",\"b\":1}\nnot json {\nraw\nno newline"
	if out.String() != want || s.Bytes() != int64(len(want)) {
		t.Fatalf("got %q (%d bytes)", out.String(), s.Bytes())
	}

	dir := t.TempDir()
	for _, name := range []string{"e.jsonl", "e.jsonl.gz"} {
		p := filepath.Join(dir, name)
		f, err := NewJSONL(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Write(nil, map[string]int{"n": 1})
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(p)
		if strings.HasSuffix(name, ".gz") {
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ = io.ReadAll(zr)
		}
		if string(raw) != "{\"n\":1}\n" {
			t.Fatalf("%s: %q", name, raw)
		}
	}
	if _, err := NewJSONL(filepath.Join(dir, "no", "dir", "x"), nil); err == nil {
		t.Fatal("want error for missing dir")
	}
	if err := (func() error { s, _ := NewJSONL("-", &out); return s.Write(nil, make(chan int)) })(); err == nil {
		t.Fatal("unencodable record must error")
	}
}

func TestHTTPBatches(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.Header.Get("Content-Type")+"|"+r.Header.Get("X-Test")+"|"+string(b))
		mu.Unlock()
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s := NewHTTP(srv.URL, 2, map[string]string{"X-Test": "1"})
	for i := 0; i < 5; i++ {
		if err := s.Write(nil, map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 3 || bodies[0] != "application/x-ndjson|1|{\"i\":0}\n{\"i\":1}\n" || !strings.HasSuffix(bodies[2], "{\"i\":4}\n") {
		t.Fatalf("batches: %q", bodies)
	}
	if s.Bytes() != 5*8 {
		t.Fatalf("bytes %d", s.Bytes())
	}
	status = 500
	e := NewHTTP(srv.URL, 1, nil)
	e.backoff.base = 0 // no wait between the retries on the real network
	err := e.Write(nil, 1)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "after 4 attempts") {
		t.Fatalf("want HTTP 500 after the retry chain, got %v", err)
	}
	if err := NewHTTP("http://127.0.0.1:1/", 1, nil).Write(nil, 1); err == nil {
		t.Fatal("connection failure must surface")
	}
	if err := NewHTTP("://bad", 1, nil).Write(nil, 1); err == nil {
		t.Fatal("bad URL must surface")
	}
	if err := NewHTTP(srv.URL, 0, nil).Close(); err != nil {
		t.Fatal("empty close is a no-op")
	}
}

func ev(src, acct, region, log string, ts float64) *core.Ev {
	return &core.Ev{TS: ts, Source: src, Account: acct, Region: region, Log: log}
}

func TestBucketLayouts(t *testing.T) {
	root := t.TempDir()
	s := NewBucket(root, 1, BucketOptions{MaxRecords: 2})
	ts := 1793491200.0 + 7*60 // 2026-11-01T00:07:00Z
	for i := 0; i < 3; i++ {
		if err := s.Write(ev(KindAWS, "111111111111", "us-east-1", "", ts), map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		_ = s.Write(ev(KindGCP, "example-prod-111111", "", "activity", ts), map[string]int{"i": i})
		_ = s.Write(ev(KindOkta, "", "", "", ts), map[string]int{"i": i})
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var files []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, _ error) error {
		if !info.IsDir() {
			rel, _ := filepath.Rel(root, p)
			files = append(files, rel)
		}
		return nil
	})
	joined := strings.Join(files, "\n")
	for _, want := range []string{
		"AWSLogs/111111111111/CloudTrail/us-east-1/2026/11/01/111111111111_CloudTrail_us-east-1_20261101T0008Z_", // delivered after 00:07
		"example-prod-111111/cloudaudit.googleapis.com/activity/2026/11/01/00:00:00_00:59:59_S0.json",
		"example-prod-111111/cloudaudit.googleapis.com/activity/2026/11/01/00:00:00_00:59:59_S1.json",
		"okta/system_log/2026/11/01/00_S0.json",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in\n%s", want, joined)
		}
	}
	var awsRecords int
	for _, f := range files {
		if !strings.HasSuffix(f, ".json.gz") {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(root, f))
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(zr)
		var doc struct{ Records []map[string]int }
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("aws file is not {Records: [...]}: %v", err)
		}
		awsRecords += len(doc.Records)
	}
	if awsRecords != 3 {
		t.Fatalf("aws records %d", awsRecords)
	}
	if s.Bytes() == 0 {
		t.Fatal("bytes not counted")
	}
}

func TestBucketIsDeterministicAndRejectsUnknown(t *testing.T) {
	names := func() string {
		root := t.TempDir()
		s := NewBucket(root, 9, BucketOptions{})
		_ = s.Write(ev(KindAWS, "a", "r", "", 1e9), 1)
		_ = s.Close()
		var n []string
		_ = filepath.Walk(root, func(p string, i os.FileInfo, _ error) error {
			if !i.IsDir() {
				n = append(n, filepath.Base(p))
			}
			return nil
		})
		return strings.Join(n, ",")
	}
	if a, b := names(), names(); a != b {
		t.Fatalf("file ids differ across runs: %s vs %s", a, b)
	}
	s := NewBucket(t.TempDir(), 1, BucketOptions{})
	if err := s.Write(ev("example.log", "", "", "", 1), 1); err == nil || !strings.Contains(err.Error(), "aws, gcp and okta sources only") {
		t.Fatalf("want unsupported-source error, got %v", err)
	}
	if err := s.WriteLine([]byte("x")); err == nil {
		t.Fatal("raw lines unsupported")
	}
	if err := s.Write(ev(KindOkta, "", "", "", 1), make(chan int)); err == nil {
		t.Fatal("encode error")
	}
	// A file that cannot be created surfaces on flush.
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "okta"), []byte("x"), 0o644)
	b := NewBucket(root, 1, BucketOptions{})
	_ = b.Write(ev(KindOkta, "", "", "", 1), 1)
	if err := b.Close(); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("want mkdir error, got %v", err)
	}
}

func TestHTTPEnvelopeFormats(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.Header.Get("Content-Type")+"|"+string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// splunk-hec: an event with a known time carries it; a replay's raw line wraps without one.
	h := NewHTTPFormat(srv.URL, 2, nil, FormatSplunkHEC, "")
	ev := &core.Ev{TS: 1700000000.5}
	if err := h.Write(ev, map[string]int{"i": 0}); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteLine([]byte("{\"raw\":true}\n")); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	want := "application/json|" + `{"time":1700000000.5,"event":{"i":0}}` + "\n" + `{"event":{"raw":true}}` + "\n"
	if len(bodies) != 1 || bodies[0] != want {
		t.Fatalf("hec batch: %q", bodies)
	}

	// elastic-bulk: an index action line before every record, and the default index fills in when none is named.
	e := NewHTTPFormat(srv.URL, 1, nil, FormatElasticBulk, "sec")
	if e.index != "sec" || NewHTTPFormat(srv.URL, 1, nil, FormatElasticBulk, "").index != "simple-events" {
		t.Fatal("elastic index default")
	}
	if err := e.Write(nil, map[string]int{"i": 0}); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if bodies[1] != "application/x-ndjson|"+`{"index":{"_index":"sec"}}`+"\n"+`{"i":0}`+"\n" {
		t.Fatalf("bulk batch: %q", bodies[1])
	}
}

func TestHTTPRetriesTransientFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		calls := 0
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		cl := srv.Client() // lazily starts the fake-net server and fills srv.URL
		s := NewHTTP(srv.URL, 1, nil)
		s.client = cl
		if err := s.Write(nil, 1); err != nil {
			t.Fatalf("two 503s then a 200 must deliver: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if calls != 3 {
			t.Fatalf("calls %d, want 3", calls)
		}
	})
}

func TestHTTPRetryPolicyStopsAtPermanent4xx(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		calls := 0
		srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			calls++
			mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
		}))
		cl := srv.Client() // lazily starts the fake-net server and fills srv.URL
		s := NewHTTP(srv.URL, 1, nil)
		s.client = cl
		err := s.Write(nil, 1)
		mu.Lock()
		defer mu.Unlock()
		if err == nil || calls != 1 || !strings.Contains(err.Error(), "HTTP 400") || strings.Contains(err.Error(), "after") {
			t.Fatalf("calls %d err %v, want a single call and a permanent 400", calls, err)
		}
	})
}
