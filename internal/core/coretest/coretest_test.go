package coretest

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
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

// recorder is a testing.TB that collects failures instead of failing the real test.
type recorder struct {
	testing.TB
	errs []string
}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func TestAssertPlainJSON(t *testing.T) {
	id := "evt-1"
	r := &recorder{TB: t}
	AssertPlainJSON(r, core.Ev{Source: "x.test", Record: map[string]any{"a": 1}, Label: core.Label{EventID: &id}})
	if len(r.errs) != 0 {
		t.Fatalf("plain record reported: %v", r.errs)
	}
	AssertPlainJSON(r, core.Ev{Source: "x.test", Record: map[string]any{"t": time.Unix(0, 0)}, Label: core.Label{EventID: &id}})
	if len(r.errs) != 1 || !strings.Contains(r.errs[0], "x.test event evt-1") || !strings.Contains(r.errs[0], "record.t") {
		t.Fatalf("want one error naming the source, id and path, got %v", r.errs)
	}
	AssertPlainJSON(r, core.Ev{Source: "x.test", Record: []byte("x")})
	if len(r.errs) != 2 || !strings.Contains(r.errs[1], "<no id>") {
		t.Fatalf("an event without id should be reported as <no id>, got %v", r.errs)
	}
}

// fakeSource emits a plain record, or a record holding a struct when bad is set (after Retime when lateBad is set).
type fakeSource struct {
	bad, lateBad       bool
	baselines, retimes int
	incidents          []string
}

func (s *fakeSource) Name() string { return "fake" }
func (s *fakeSource) Kind() string { return "fake.test" }
func (s *fakeSource) record() any {
	if s.bad {
		return map[string]any{"s": vendorTimestamp{}}
	}
	return map[string]any{"ok": true}
}
func (s *fakeSource) Baseline(c *core.Ctx, ts float64) core.Ev {
	s.baselines++
	return core.Ev{TS: ts, Source: s.Kind(), Record: s.record()}
}
func (s *fakeSource) Scenarios() []core.Scenario {
	return []core.Scenario{{Name: "fake_scn", Source: s.Kind(), GenAt: func(c *core.Ctx, ts float64, inc string) []core.Ev {
		s.incidents = append(s.incidents, inc)
		return []core.Ev{{TS: ts, Source: s.Kind(), Record: s.record()}}
	}}}
}
func (s *fakeSource) Retime(e *core.Ev, ts, delta float64) {
	s.retimes++
	if e.TS+delta != ts {
		panic("Retime called with an inconsistent delta")
	}
	e.TS = ts
	if s.lateBad {
		e.Record = map[string]any{"late": vendorTimestamp{}}
	}
}

func TestAssertSourcePlain(t *testing.T) {
	good := &fakeSource{}
	r := &recorder{TB: t}
	AssertSourcePlain(r, good)
	if len(r.errs) != 0 {
		t.Fatalf("plain source reported: %v", r.errs)
	}
	if good.baselines != 50 || good.retimes != 55 {
		t.Fatalf("want 50 baselines and 55 retimes, got %d and %d", good.baselines, good.retimes)
	}
	want := []string{"fake_scn-0", "fake_scn-1", "fake_scn-2", "fake_scn-3", "fake_scn-4"}
	if strings.Join(good.incidents, ",") != strings.Join(want, ",") {
		t.Fatalf("incident ids = %v, want %v", good.incidents, want)
	}

	r = &recorder{TB: t}
	AssertSourcePlain(r, &fakeSource{bad: true})
	if len(r.errs) != 110 { // every baseline and incident event, before and after Retime
		t.Fatalf("want 110 errors for a source with struct records, got %d", len(r.errs))
	}

	r = &recorder{TB: t}
	AssertSourcePlain(r, &fakeSource{lateBad: true})
	if len(r.errs) != 55 || !strings.Contains(r.errs[0], "record.late") {
		t.Fatalf("a record broken by Retime should be reported once per event, got %d: %v", len(r.errs), r.errs[:1])
	}
}
