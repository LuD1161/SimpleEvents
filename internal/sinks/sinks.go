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
	"os"
	"strings"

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

// NewJSONL opens path ("-" or "" means stdout). A path ending in .gz (any case) is gzip-compressed.
func NewJSONL(path string, stdout io.Writer) (*JSONL, error) {
	s := &JSONL{enc: newEncoder()}
	var w io.Writer
	if path == "" || path == "-" {
		w = stdout
	} else {
		f, err := os.Create(path)
		if err != nil {
			return nil, err // an *os.PathError already reads "open PATH: reason"
		}
		s.closers = append(s.closers, f)
		w = f
		if strings.HasSuffix(strings.ToLower(path), ".gz") {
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
