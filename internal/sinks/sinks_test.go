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
	if err := e.Write(nil, 1); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("want HTTP 500 error, got %v", err)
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
	s := NewBucket(root, 1, 2)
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
		"AWSLogs/111111111111/CloudTrail/us-east-1/2026/11/01/111111111111_CloudTrail_us-east-1_20261101T0005Z_",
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
		s := NewBucket(root, 9, 0)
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
	s := NewBucket(t.TempDir(), 1, 0)
	if err := s.Write(ev("example.log", "", "", "", 1), 1); err == nil || !strings.Contains(err.Error(), "aws and gcp") {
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
	b := NewBucket(root, 1, 0)
	_ = b.Write(ev(KindOkta, "", "", "", 1), 1)
	if err := b.Close(); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("want mkdir error, got %v", err)
	}
}
