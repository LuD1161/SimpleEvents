package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// kv is an ordered JSON object, so the generated schema lists properties in struct order.
type kv struct {
	k string
	v any
}
type obj []kv

func (o obj) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, e := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(e.k)
		v, err := json.Marshal(e.v)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func typeSchema(t reflect.Type, desc string) obj {
	nullable := false
	if t.Kind() == reflect.Pointer {
		nullable, t = true, t.Elem()
	}
	var s obj
	typ := func(name string) any {
		if nullable {
			return []string{name, "null"}
		}
		return name
	}
	switch t.Kind() {
	case reflect.String:
		s = obj{{"type", typ("string")}}
	case reflect.Bool:
		s = obj{{"type", typ("boolean")}}
	case reflect.Int, reflect.Int64:
		s = obj{{"type", typ("integer")}}
	case reflect.Float64:
		s = obj{{"type", typ("number")}}
	case reflect.Slice:
		s = obj{{"type", typ("array")}, {"items", typeSchema(t.Elem(), "")}}
	case reflect.Struct:
		props, required := obj{}, []string{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			ft := f.Type
			if opts == "omitempty" && ft.Kind() == reflect.Pointer {
				ft = ft.Elem() // absent, never null
			}
			if f.Tag.Get("nullable") == "true" && ft.Kind() != reflect.Pointer {
				ft = reflect.PointerTo(ft)
			}
			props = append(props, kv{name, typeSchema(ft, f.Tag.Get("desc"))})
			if opts != "omitempty" {
				required = append(required, name)
			}
		}
		s = obj{{"type", typ("object")}, {"properties", props}, {"required", required}, {"additionalProperties", false}}
	default:
		panic(fmt.Sprintf("core: no JSON schema mapping for %s", t))
	}
	if desc != "" {
		s = append(s, kv{"description", desc})
	}
	return s
}

// LabelSchema returns the JSON Schema (draft 2020-12) of one line of a labels file, generated from the Label
// struct so the schema and the code cannot drift.
func LabelSchema() ([]byte, error) {
	s := typeSchema(reflect.TypeOf(Label{}), "")
	doc := obj{
		{"$schema", "https://json-schema.org/draft/2020-12/schema"},
		{"title", "SimpleEvents label"},
		{"description", "Ground truth for one emitted event: one JSON object per line of a file written by `simple-events generate --labels`."},
	}
	doc = append(doc, s...)
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode label schema: %w", err)
	}
	return append(b, '\n'), nil
}
