package github

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	cfg "github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// structKeys is the wire key and JSON type of every field of a record struct, embedded structs included. A
// pointer is the type it points to (its nil is an absent key, not a null) unless tagged gh:"nullable" ("string|null"),
// null is "null".
func structKeys(t reflect.Type) map[string]string {
	out := map[string]string{}
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous {
			for k, v := range structKeys(f.Type) {
				out[k] = v
			}
			continue
		}
		name := f.Tag.Get("json")
		if name == "-" {
			continue
		}
		out[name] = goJSONType(f.Type)
		if f.Tag.Get("gh") == "nullable" {
			out[name] += "|null"
		}
	}
	return out
}

func goJSONType(t reflect.Type) string {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == reflect.TypeFor[null]():
		return "null"
	case t.Kind() == reflect.Struct:
		return "object"
	case t.Kind() == reflect.String:
		return "string"
	case t.Kind() == reflect.Bool:
		return "bool"
	case t.Kind() == reflect.Int || t.Kind() == reflect.Int64:
		return "int"
	}
	return t.String()
}

// shapeOf is the struct an emitted record of action is built from.
func shapeOf(action string) reflect.Type {
	switch action {
	case "api.request":
		return reflect.TypeFor[apiEntry]()
	case "git.clone", "git.push":
		return reflect.TypeFor[gitEntry]()
	}
	return reflect.TypeFor[restEntry]()
}

func alloc[T any](p **T) { *p = new(T) }

// typedEmitted is allEmitted plus a run with an enterprise and a heavy stream share, so every optional field of
// every struct is set somewhere.
func typedEmitted(t *testing.T) []sdk.Ev {
	c := sdktest.Ctx(31)
	c.World = worldWith(func(c *cfg.Config) {
		alloc(&c.GitHub.Business) // sdk/cfg does not name the business type; sources import only sdk
		c.GitHub.Business.Name, c.GitHub.Business.ID = "example-enterprise", 4242
		c.GitHub.Stream = &cfg.GitHubStream{APIRequests: 0.4, GitClone: 0.2, GitPush: 0.2, FineGrained: 0.5, DeadCredentials: 0.1}
	})
	return append(allEmitted(t), gen(c, 3000)...)
}

// TestRecordStructsMatchEmitted: every key an entry carries is a field of its struct with the field's JSON type
// (or, on a REST entry, one of the action's own fields), and every field of every struct is emitted somewhere.
func TestRecordStructsMatchEmitted(t *testing.T) {
	seen := map[reflect.Type]map[string]bool{}
	for _, e := range typedEmitted(t) {
		rec := e.Record.(map[string]any)
		st := shapeOf(rec["action"].(string))
		want := structKeys(st)
		if seen[st] == nil {
			seen[st] = map[string]bool{}
		}
		for k, v := range rec {
			typ, declared := want[k]
			if !declared {
				if st != reflect.TypeFor[restEntry]() {
					t.Fatalf("%s: key %s is not a field of %s", rec["action"], k, st.Name())
				}
				continue // an action's own field (restEntry.Data)
			}
			seen[st][k] = true
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if got := jsonType(b); !slices.Contains(strings.Split(typ, "|"), got) {
				t.Errorf("%s: %s is %s on the wire, %s in %s", rec["action"], k, got, typ, st.Name())
			}
		}
	}
	for _, st := range []reflect.Type{reflect.TypeFor[restEntry](), reflect.TypeFor[apiEntry](), reflect.TypeFor[gitEntry]()} {
		for k := range structKeys(st) {
			if !seen[st][k] {
				t.Errorf("%s.%s is never emitted", st.Name(), k)
			}
		}
	}
}

// TestRecordStructsMatchCorpus: the type of every field of a REST entry (head, token fields and restEntry's own)
// is one the captured entries show for that key (corpus/github_real_shapes.json), and every key the capture shows
// on every entry is a field. The stream-only shapes have no captured entries; their shared fields are checked
// through head and tokenFields.
func TestRecordStructsMatchCorpus(t *testing.T) {
	corpus := loadGHCorpus(t)
	captured := map[string][]string{} // key -> JSON types seen on any action
	everywhere := map[string]int{}    // key -> number of action/class shapes carrying it
	shapes := 0
	for _, classes := range corpus.Events {
		for _, s := range classes {
			shapes++
			for _, k := range s.Keys {
				everywhere[k]++
				for _, typ := range s.Types[k] {
					if !slices.Contains(captured[k], typ) {
						captured[k] = append(captured[k], typ)
					}
				}
			}
		}
	}
	fields := structKeys(reflect.TypeFor[restEntry]())
	compared := 0
	for k, typ := range fields {
		types, ok := captured[k]
		if !ok {
			continue // a field the capture never shows (the documented drift and stream-only keys)
		}
		compared++
		if !slices.Contains(types, strings.Split(typ, "|")[0]) {
			t.Errorf("%s: %s in restEntry, captured as %v", k, typ, types)
		}
	}
	for k, n := range everywhere {
		if _, ok := fields[k]; n == shapes && !ok {
			t.Errorf("%s: every captured entry carries it, restEntry has no field for it", k)
		}
	}
	if compared < 20 {
		t.Fatalf("only %d restEntry fields compared with the capture", compared)
	}
}

// TestActionFieldCollision: an action's own field may not reuse a common key.
func TestActionFieldCollision(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("an action field named like a common field must panic")
		}
	}()
	r := restEntry{Data: map[string]any{"org": "x"}}
	r.record()
}
