// Package sinks is where events go: JSON Lines (stdout, file, .gz), HTTP batches, and the bucket layouts
// CloudTrail and GCP log exports use.
package sinks

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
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

// HTTP POSTs batches in one of three body shapes: raw NDJSON records (the default, point it at a collector, a
// webhook or a Redpanda HTTP proxy), Splunk HEC events, or Elastic bulk actions.
type HTTP struct {
	url     string
	batch   int
	headers map[string]string
	format  string // FormatRaw, FormatSplunkHEC or FormatElasticBulk
	index   string // _index written into the bulk action, FormatElasticBulk only
	client  *http.Client
	buf     bytes.Buffer
	count   int
	enc     *encoder
	n       int64
}

// HTTP body formats.
const (
	FormatRaw         = "raw"
	FormatSplunkHEC   = "splunk-hec"
	FormatElasticBulk = "elastic-bulk"
)

// HTTPFormats lists the accepted --http-format values in documentation order.
var HTTPFormats = []string{FormatRaw, FormatSplunkHEC, FormatElasticBulk}

// httpRetries and httpBackoff: a failed POST is retried up to 3 times on transient failures (network errors,
// 429 and 5xx), waiting 500 ms, 1 s, 2 s between attempts. A permanent 4xx fails at once.
const httpRetries = 3

var httpBackoff = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}

// NewHTTP returns a raw-format sink that POSTs every batch records.
func NewHTTP(url string, batch int, headers map[string]string) *HTTP {
	return NewHTTPFormat(url, batch, headers, FormatRaw, "")
}

// NewHTTPFormat returns an HTTP sink that POSTs every batch records in the given format (one of HTTPFormats);
// index names the target index for FormatElasticBulk (simple-events when empty).
func NewHTTPFormat(url string, batch int, headers map[string]string, format, index string) *HTTP {
	if batch < 1 {
		batch = 500
	}
	if format == "" {
		format = FormatRaw
	}
	if index == "" {
		index = "simple-events"
	}
	return &HTTP{url: url, batch: batch, headers: headers, format: format, index: index,
		client: &http.Client{Timeout: 30 * time.Second}, enc: newEncoder()}
}

func (s *HTTP) Write(e *core.Ev, rendered any) error {
	b, err := s.enc.line(rendered)
	if err != nil {
		return err
	}
	if e != nil && s.format == FormatSplunkHEC {
		return s.append(b, &e.TS)
	}
	return s.append(b, nil)
}

func (s *HTTP) WriteLine(raw []byte) error { return s.append(raw, nil) }

// append buffers one record in the configured body shape and flushes when the batch is full. ts is the event
// time for the HEC envelope; replay's WriteLine passes nil, because a raw line's time stays inside the record.
func (s *HTTP) append(record []byte, ts *float64) error {
	switch s.format {
	case FormatSplunkHEC:
		b := hecLine(record, ts)
		s.buf.Write(b)
		s.n += int64(len(b))
	case FormatElasticBulk:
		b := bulkAction(record, s.index)
		s.buf.Write(b)
		s.n += int64(len(b))
	default:
		s.buf.Write(record)
		s.n += int64(len(record))
	}
	s.count++
	if s.count >= s.batch {
		return s.flush()
	}
	return nil
}

// hecLine wraps one record for the Splunk HTTP Event Collector: {"time": <epoch seconds>, "event": <record>}.
// Without an event time the field is omitted and Splunk parses the time from the record itself.
func hecLine(record []byte, ts *float64) []byte {
	line := bytes.TrimSuffix(record, []byte{'\n'})
	b := make([]byte, 0, len(line)+48)
	b = append(b, '{')
	if ts != nil {
		b = append(b, `"time":`...)
		b = strconv.AppendFloat(b, *ts, 'f', -1, 64)
		b = append(b, ',')
	}
	b = append(b, `"event":`...)
	b = append(b, line...)
	return append(b, '}', '\n')
}

// bulkAction wraps one record for the Elastic bulk API: an index action line, then the record line.
func bulkAction(record []byte, index string) []byte {
	line := bytes.TrimSuffix(record, []byte{'\n'})
	b := make([]byte, 0, len(line)+len(index)+40)
	b = append(b, `{"index":{"_index":`...)
	b = strconv.AppendQuote(b, index)
	b = append(b, '}', '}', '\n')
	b = append(b, line...)
	return append(b, '\n')
}

// contentType is the body type of the configured format: NDJSON for raw and bulk, JSON for HEC.
func (s *HTTP) contentType() string {
	if s.format == FormatSplunkHEC {
		return "application/json"
	}
	return "application/x-ndjson"
}

func (s *HTTP) flush() error {
	if s.count == 0 {
		return nil
	}
	body := make([]byte, s.buf.Len())
	copy(body, s.buf.Bytes())
	var err error
	for attempt := 0; ; attempt++ {
		var retryable bool
		retryable, err = s.post(body)
		if !retryable {
			break
		}
		if attempt == httpRetries {
			err = fmt.Errorf("POST %s after %d attempts: %w", s.url, httpRetries+1, err)
			break
		}
		time.Sleep(httpBackoff[attempt])
	}
	if err != nil {
		return err
	}
	s.buf.Reset()
	s.count = 0
	return nil
}

// post sends one batch body. It reports whether the failure is transient and the batch should be resent.
func (s *HTTP) post(body []byte) (retryable bool, err error) {
	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", s.contentType())
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() { // a collector that hangs past the client deadline: give up now
			return false, fmt.Errorf("POST %s: %w", s.url, err)
		}
		return true, fmt.Errorf("POST %s: %w", s.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 300 {
		return false, nil
	}
	err = fmt.Errorf("HTTP %d from %s", resp.StatusCode, s.url)
	return resp.StatusCode == 429 || resp.StatusCode >= 500, err
}

func (s *HTTP) Bytes() int64 { return s.n }
func (s *HTTP) Close() error { return s.flush() }
