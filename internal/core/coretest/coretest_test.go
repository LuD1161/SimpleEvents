package coretest

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

type vendorTimestamp struct{ Seconds, Nanos int64 }
type withMarshal struct{}

func (withMarshal) MarshalJSON() ([]byte, error) { return []byte(`"x"`), nil }

type named string

func TestCheckPlainJSON(t *testing.T) {
	ok := []any{
		nil, "s", true, 1, int64(2), uint8(3), 1.5, json.RawMessage(`{"a":1}`), named("n"),
		map[string]any{"a": []any{1, "x", nil, map[string]any{"b": 2.5}}, "r": json.RawMessage(`[1]`)},
		[]string{"a"}, map[string]string{"k": "v"}, [2]int{1, 2},
	}
	for _, v := range ok {
		if err := CheckPlainJSON(v); err != nil {
			t.Errorf("%#v should be plain: %v", v, err)
		}
	}
	bad := map[string]any{
		"time.Time":         time.Now(),
		"struct":            vendorTimestamp{1, 2},
		"pointer to struct": &vendorTimestamp{1, 2},
		"marshaler":         withMarshal{},
		"nested struct":     map[string]any{"a": []any{vendorTimestamp{}}},
		"bytes":             []byte("x"),
		"bad raw":           json.RawMessage(`{oops`),
		"int keys":          map[int]string{1: "a"},
		"NaN":               math.NaN(),
		"chan":              make(chan int),
	}
	for name, v := range bad {
		err := CheckPlainJSON(v)
		if err == nil {
			t.Errorf("%s should be rejected", name)
		}
	}
	if err := CheckPlainJSON(map[string]any{"a": []any{vendorTimestamp{}}}); err == nil || !strings.Contains(err.Error(), "record.a[0]") {
		t.Fatalf("error should name the path: %v", err)
	}
}
