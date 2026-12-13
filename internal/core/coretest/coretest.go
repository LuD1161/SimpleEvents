// Package coretest holds test helpers for source packages.
package coretest

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

var (
	rawType       = reflect.TypeOf(json.RawMessage(nil))
	marshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textType      = reflect.TypeOf((*interface{ MarshalText() ([]byte, error) })(nil)).Elem()
)

// CheckPlainJSON returns nil when v holds plain JSON values only: nil, bool, numbers, strings, json.RawMessage
// holding valid JSON, and maps with string keys or slices of such values. Structs, pointers, time.Time, []byte
// (base64 on the wire) and anything with its own MarshalJSON or MarshalText method are rejected, because
// encoding/json would render them in a way the real source would not (see core.Ev.Record).
func CheckPlainJSON(v any) error { return check(reflect.ValueOf(v), "record") }

func check(v reflect.Value, path string) error {
	if !v.IsValid() {
		return nil // nil
	}
	t := v.Type()
	if t == rawType {
		if !json.Valid(v.Bytes()) {
			return fmt.Errorf("%s: json.RawMessage is not valid JSON", path)
		}
		return nil
	}
	if t.Implements(marshalerType) || t.Implements(textType) || reflect.PointerTo(t).Implements(marshalerType) || reflect.PointerTo(t).Implements(textType) {
		return fmt.Errorf("%s: %s has its own JSON marshalling; marshal it with the vendor's marshaller into json.RawMessage or a map first", path, t)
	}
	switch v.Kind() {
	case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return nil
	case reflect.Float32, reflect.Float64:
		if f := v.Float(); math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%s: %v cannot be encoded as JSON", path, f)
		}
		return nil
	case reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return check(v.Elem(), path)
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return fmt.Errorf("%s: map key type %s is not string", path, t.Key())
		}
		it := v.MapRange()
		for it.Next() {
			if err := check(it.Value(), path+"."+it.Key().String()); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return fmt.Errorf("%s: %s would be written as base64", path, t)
		}
		for i := 0; i < v.Len(); i++ {
			if err := check(v.Index(i), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("%s: %s (%s) is not a plain JSON value; marshal vendor and struct types with their own marshaller into json.RawMessage or a map", path, t, v.Kind())
}

// AssertPlainJSON fails the test if ev.Record is not plain JSON (see core.Ev.Record). Source packages call it on
// the events of their baseline and every scenario.
func AssertPlainJSON(t testing.TB, ev core.Ev) {
	t.Helper()
	if err := CheckPlainJSON(ev.Record); err != nil {
		t.Errorf("%s event %v: %v", ev.Source, ptr(ev.Label.EventID), err)
	}
}

func ptr(s *string) string {
	if s == nil {
		return "<no id>"
	}
	return *s
}

// AssertSourcePlain generates baseline events and several incidents of every scenario of src and applies
// AssertPlainJSON to each, also after Retime for baseline events and incidents still on GenAt.
func AssertSourcePlain(t testing.TB, src core.Source) {
	t.Helper()
	c := core.NewCtx(1)
	const ts = 1793491200.0
	for i := 0; i < 50; i++ {
		e := src.Baseline(c, ts+float64(i))
		AssertPlainJSON(t, e)
		src.Retime(&e, e.TS+3600, 3600)
		AssertPlainJSON(t, e)
	}
	for _, sc := range src.Scenarios() {
		for i := 0; i < 5; i++ {
			for _, e := range core.GenerateIncident(c, sc, ts, fmt.Sprintf("%s-%d", sc.Name, i)) {
				AssertPlainJSON(t, e)
				if sc.GenAt == nil || e.NoEvent { // incidents on Gen are never moved; a label-only event has no record
					continue
				}
				src.Retime(&e, e.TS+60, 60)
				AssertPlainJSON(t, e)
			}
		}
	}
}
