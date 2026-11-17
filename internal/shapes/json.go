package shapes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Decode reads one JSON value from r, keeping object key order and number text (see the package doc for
// the resulting kinds). Trailing data after the value is an error.
func Decode(r io.Reader) (any, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	v, err := DecodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("shapes: trailing data after JSON value")
	}
	return v, nil
}

// DecodeBytes is Decode for a byte slice.
func DecodeBytes(b []byte) (any, error) { return Decode(bytes.NewReader(b)) }

// DecodeValue reads the next value from dec. The decoder must have UseNumber set so numbers stay json.Number.
func DecodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return finish(dec, tok)
}

func finish(dec *json.Decoder, tok json.Token) (any, error) {
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil // string, bool, nil, json.Number
	}
	switch d {
	case '{':
		o := NewObj()
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := DecodeValue(dec)
			if err != nil {
				return nil, err
			}
			o.Set(kt.(string), v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return o, nil
	case '[':
		arr := []any{}
		for dec.More() {
			v, err := DecodeValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	}
	return nil, fmt.Errorf("shapes: unexpected delimiter %q", d)
}

// Encode writes v as JSON in the layout of Python's json.dump(indent=indent) with default separators:
// one item per line, "key": value, non-ASCII escaped, "/" and "<>&" left alone. Keeping that layout keeps
// the committed corpus files byte-stable when they are regenerated. Supported values: *Obj, []any,
// []string, map[string]int, string, bool, nil, json.Number, int, int64 and float64.
func Encode(w io.Writer, v any, indent int) error {
	var b bytes.Buffer
	if err := enc(&b, v, indent, 0); err != nil {
		return err
	}
	_, err := w.Write(b.Bytes())
	return err
}

func nl(b *bytes.Buffer, indent, depth int) {
	b.WriteByte('\n')
	b.WriteString(strings.Repeat(" ", indent*depth))
}

func enc(b *bytes.Buffer, v any, indent, depth int) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		quote(b, x)
	case json.Number:
		b.WriteString(string(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Errorf("shapes: cannot encode %v", x)
		}
		s := strconv.FormatFloat(x, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		b.WriteString(s)
	case []string:
		a := make([]any, len(x))
		for i, s := range x {
			a[i] = s
		}
		return enc(b, a, indent, depth)
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return nil
		}
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			nl(b, indent, depth+1)
			if err := enc(b, e, indent, depth+1); err != nil {
				return err
			}
		}
		nl(b, indent, depth)
		b.WriteByte(']')
	case map[string]int:
		o := NewObj()
		for k, n := range x {
			o.Set(k, n)
		}
		return enc(b, o.Sorted(), indent, depth)
	case *Obj:
		if x.Len() == 0 {
			b.WriteString("{}")
			return nil
		}
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			nl(b, indent, depth+1)
			quote(b, k)
			b.WriteString(": ")
			if err := enc(b, x.vals[k], indent, depth+1); err != nil {
				return err
			}
		}
		nl(b, indent, depth)
		b.WriteByte('}')
	default:
		return fmt.Errorf("shapes: cannot encode %T", v)
	}
	return nil
}

func quote(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(b, `\u%04x`, r)
		case r < 0x80:
			b.WriteRune(r)
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			if r == utf8.RuneError {
				r = 0xfffd
			}
			fmt.Fprintf(b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
}
