// Package sinks is where events go: JSON Lines (stdout, file, .gz), HTTP batches, and the bucket layouts
// CloudTrail and GCP log exports use.
package sinks

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Sink receives rendered records. A rendered value is a JSON-serialisable value, or a string or []byte that is
// written as one line verbatim (poison records are deliberately not valid JSON).
type Sink interface {
	// Write emits one record. e supplies time, account and region for layouts that need them.
	Write(e *core.Ev, rendered any) error
	// WriteLine emits raw bytes untouched, including their line ending (replay).
	WriteLine(raw []byte) error
	// Close flushes and releases the sink.
	Close() error
	// Bytes is the number of serialized, uncompressed bytes accepted so far.
	Bytes() int64
}

// encoder turns rendered values into one line of bytes, reusing its buffer.
type encoder struct {
	buf bytes.Buffer
	enc *json.Encoder
}

func newEncoder() *encoder {
	e := &encoder{}
	e.enc = json.NewEncoder(&e.buf)
	e.enc.SetEscapeHTML(false)
	return e
}

// line returns the record plus a trailing newline. The slice is valid until the next call.
func (e *encoder) line(rendered any) ([]byte, error) {
	e.buf.Reset()
	switch v := rendered.(type) {
	case string:
		e.buf.WriteString(v)
		e.buf.WriteByte('\n')
	case []byte:
		e.buf.Write(v)
		e.buf.WriteByte('\n')
	default:
		if err := e.enc.Encode(v); err != nil { // Encode appends the newline
			return nil, fmt.Errorf("encode record: %w", err)
		}
	}
	return e.buf.Bytes(), nil
}

// JSONL writes one record per line to stdout, a file, or a .gz file.
type JSONL struct {
	w       *bufio.Writer
	closers []io.Closer // innermost last; closed in reverse
	enc     *encoder
	n       int64
}

// NewJSONL opens path ("-" or "" means stdout). A path ending in .gz is gzip-compressed.
func NewJSONL(path string, stdout io.Writer) (*JSONL, error) {
	s := &JSONL{enc: newEncoder()}
	var w io.Writer
	if path == "" || path == "-" {
		w = stdout
	} else {
		f, err := os.Create(path)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", path, err)
		}
		s.closers = append(s.closers, f)
		w = f
		if strings.HasSuffix(path, ".gz") {
			gz := gzip.NewWriter(f)
			s.closers = append(s.closers, gz)
			w = gz
		}
	}
	s.w = bufio.NewWriterSize(w, 64<<10)
	return s, nil
}

func (s *JSONL) Write(_ *core.Ev, rendered any) error {
	b, err := s.enc.line(rendered)
	if err != nil {
		return err
	}
	return s.WriteLine(b)
}

func (s *JSONL) WriteLine(raw []byte) error {
	s.n += int64(len(raw))
	_, err := s.w.Write(raw)
	return err
}

func (s *JSONL) Bytes() int64 { return s.n }

func (s *JSONL) Close() error {
	err := s.w.Flush()
	for i := len(s.closers) - 1; i >= 0; i-- {
		if cerr := s.closers[i].Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// HTTP POSTs batches as NDJSON. Point it at a collector, a webhook, or a Redpanda HTTP proxy.
type HTTP struct {
	url     string
	batch   int
	headers map[string]string
	client  *http.Client
	buf     bytes.Buffer
	count   int
	enc     *encoder
	n       int64
}

// NewHTTP returns a sink that POSTs every batch records.
func NewHTTP(url string, batch int, headers map[string]string) *HTTP {
	if batch < 1 {
		batch = 500
	}
	return &HTTP{url: url, batch: batch, headers: headers, client: &http.Client{Timeout: 30 * time.Second}, enc: newEncoder()}
}

func (s *HTTP) Write(_ *core.Ev, rendered any) error {
	b, err := s.enc.line(rendered)
	if err != nil {
		return err
	}
	return s.WriteLine(b)
}

func (s *HTTP) WriteLine(raw []byte) error {
	s.n += int64(len(raw))
	s.buf.Write(raw)
	s.count++
	if s.count >= s.batch {
		return s.flush()
	}
	return nil
}

func (s *HTTP) flush() error {
	if s.count == 0 {
		return nil
	}
	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(s.buf.Bytes()))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", s.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, s.url)
	}
	s.buf.Reset()
	s.count = 0
	return nil
}

func (s *HTTP) Bytes() int64 { return s.n }
func (s *HTTP) Close() error { return s.flush() }
