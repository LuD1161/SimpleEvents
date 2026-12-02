package sinks

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// bucketFiles maps each file under root (relative path) to its records, decoded from the AWS gzip wrapper or
// NDJSON.
func bucketFiles(t *testing.T, root string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, _ error) error {
		if info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		raw, _ := os.ReadFile(p)
		if strings.HasSuffix(p, ".json.gz") {
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(zr)
			var doc struct{ Records []json.RawMessage }
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			for _, r := range doc.Records {
				out[rel] = append(out[rel], string(r))
			}
			return nil
		}
		out[rel] = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		return nil
	})
	return out
}

// A long --layout bucket run writes each file once its time window ended BucketHold before the newest event, so
// memory holds only the recent windows and a live stream lands files as it goes. Late records within the hold
// still join their window's file; a straggler past it gets a new file, and no record is lost.
func TestBucketFlushesExpiredWindows(t *testing.T) {
	root := t.TempDir()
	s := NewBucket(root, 1, 0)
	t0 := 1793491200.0          // 2026-11-01T00:00:00Z
	for i := 0; i < 6*60; i++ { // one AWS and one GCP record per event-time minute for 6 hours
		ts := t0 + float64(i)*60
		if err := s.Write(ev(KindAWS, "111111111111", "us-east-1", "", ts), map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
		if err := s.Write(ev(KindGCP, "example-prod-111111", "", "activity", ts), map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
		if i == 20 { // 10 minutes late: still inside the hold of the 00:10 window
			_ = s.Write(ev(KindAWS, "111111111111", "us-east-1", "", t0+10*60+1), map[string]int{"late": 1})
		}
	}
	if len(s.bufs) > 12 {
		t.Fatalf("%d windows still in memory after 6 hours of event time, want only the last ~25 minutes'", len(s.bufs))
	}
	before := bucketFiles(t, root)
	if len(before) < 60 {
		t.Fatalf("only %d files written before Close", len(before))
	}
	// A straggler for a window already written goes into a new file for the same window.
	_ = s.Write(ev(KindAWS, "111111111111", "us-east-1", "", t0+30), map[string]int{"straggler": 1})
	_ = s.Write(ev(KindGCP, "example-prod-111111", "", "activity", t0+30), map[string]int{"straggler": 1})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	files := bucketFiles(t, root)
	total := 0
	var awsFirst, gcpFirst []string
	for name, recs := range files {
		total += len(recs)
		if strings.Contains(name, "_20261101T0010Z_") {
			if len(recs) != 6 || recs[5] != `{"late":1}` {
				t.Fatalf("late record not in its window's file: %s %v", name, recs)
			}
		}
		if strings.Contains(name, "_20261101T0000Z_") {
			awsFirst = append(awsFirst, name)
		}
		if strings.Contains(name, "/00:00:00_00:59:59_") {
			gcpFirst = append(gcpFirst, name)
		}
	}
	if total != 2*6*60+3 {
		t.Fatalf("%d records in the files, want %d", total, 2*6*60+3)
	}
	sort.Strings(gcpFirst)
	if len(awsFirst) != 2 || len(gcpFirst) != 2 || !strings.HasSuffix(gcpFirst[0], "_S0.json") || !strings.HasSuffix(gcpFirst[1], "_S1.json") {
		t.Fatalf("straggler files: %v %v", awsFirst, gcpFirst)
	}
}

// The gzip writer is reused across AWS files (gzip.Writer.Reset), and the bytes are those of a fresh writer.
func TestBucketReusesGzipWriter(t *testing.T) {
	root := t.TempDir()
	s := NewBucket(root, 1, 1)
	_ = s.Write(ev(KindAWS, "a", "r", "", 1e9), map[string]int{"i": 1})
	zw := s.zw
	_ = s.Write(ev(KindAWS, "a", "r", "", 1e9), map[string]int{"i": 2})
	if zw == nil || s.zw != zw {
		t.Fatal("gzip writer not reused")
	}
	_ = s.Close()
	var want bytes.Buffer
	fresh := gzip.NewWriter(&want)
	_, _ = fresh.Write([]byte(`{"Records":[{"i":2}]}`))
	_ = fresh.Close()
	found := false
	_ = filepath.Walk(root, func(p string, info os.FileInfo, _ error) error {
		if b, _ := os.ReadFile(p); !info.IsDir() && bytes.Equal(b, want.Bytes()) {
			found = true
		}
		return nil
	})
	if !found {
		t.Fatal("no file matches the bytes of a fresh gzip writer")
	}
}
