package scenario

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v3"
)

// miniValidator checks a value against the subset of JSON Schema 2020-12 the generator emits. The repository has
// no JSON Schema library, and this test does not justify adding one.
type miniValidator struct {
	root map[string]any
	re   map[string]*regexp.Regexp
}

func (v *miniValidator) resolve(ref string) map[string]any {
	name := strings.TrimPrefix(ref, "#/$defs/")
	name = strings.ReplaceAll(strings.ReplaceAll(name, "~1", "/"), "~0", "~")
	return v.root["$defs"].(map[string]any)[name].(map[string]any)
}

func typeOK(t string, x any) bool {
	switch t {
	case "object":
		_, ok := x.(map[string]any)
		return ok
	case "array":
		_, ok := x.([]any)
		return ok
	case "string":
		_, ok := x.(string)
		return ok
	case "boolean":
		_, ok := x.(bool)
		return ok
	case "null":
		return x == nil
	case "integer":
		switch n := x.(type) {
		case int:
			return true
		case float64:
			return n == math.Trunc(n)
		}
	case "number":
		switch x.(type) {
		case int, float64:
			return true
		}
	}
	return false
}

func num(x any) (float64, bool) {
	switch n := x.(type) {
	case int:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

func equalJSON(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// check returns whether x is valid, and the object properties this schema evaluated (for unevaluatedProperties).
func (v *miniValidator) check(s map[string]any, x any) (bool, map[string]bool) {
	ev := map[string]bool{}
	merge := func(m map[string]bool) {
		for k := range m {
			ev[k] = true
		}
	}
	if ref, ok := s["$ref"].(string); ok {
		ok, m := v.check(v.resolve(ref), x)
		if !ok {
			return false, nil
		}
		merge(m)
	}
	if t, ok := s["type"]; ok {
		match := false
		switch tt := t.(type) {
		case string:
			match = typeOK(tt, x)
		case []any:
			for _, e := range tt {
				match = match || typeOK(e.(string), x)
			}
		}
		if !match {
			return false, nil
		}
	}
	if e, ok := s["enum"].([]any); ok {
		hit := false
		for _, c := range e {
			hit = hit || equalJSON(c, x)
		}
		if !hit {
			return false, nil
		}
	}
	if c, ok := s["const"]; ok && !equalJSON(c, x) {
		return false, nil
	}
	if str, ok := x.(string); ok {
		if p, ok := s["pattern"].(string); ok {
			re := v.re[p]
			if re == nil {
				re = regexp.MustCompile(p)
				v.re[p] = re
			}
			if !re.MatchString(str) {
				return false, nil
			}
		}
		if m, ok := num(s["minLength"]); ok && float64(len(str)) < m {
			return false, nil
		}
	}
	if n, ok := num(x); ok {
		if m, ok := num(s["minimum"]); ok && n < m {
			return false, nil
		}
		if m, ok := num(s["maximum"]); ok && n > m {
			return false, nil
		}
	}
	if arr, ok := x.([]any); ok {
		if m, ok := num(s["minItems"]); ok && float64(len(arr)) < m {
			return false, nil
		}
		if it, ok := s["items"].(map[string]any); ok {
			for _, e := range arr {
				if ok, _ := v.check(it, e); !ok {
					return false, nil
				}
			}
		}
	}
	if o, ok := x.(map[string]any); ok {
		for _, r := range asList(s["required"]) {
			if _, ok := o[r.(string)]; !ok {
				return false, nil
			}
		}
		if m, ok := num(s["minProperties"]); ok && float64(len(o)) < m {
			return false, nil
		}
		if m, ok := num(s["maxProperties"]); ok && float64(len(o)) > m {
			return false, nil
		}
		props, _ := s["properties"].(map[string]any)
		for k, val := range o {
			if pn, ok := s["propertyNames"].(map[string]any); ok {
				if ok, _ := v.check(pn, k); !ok {
					return false, nil
				}
			}
			if ps, ok := props[k]; ok {
				if ok, _ := v.check(ps.(map[string]any), val); !ok {
					return false, nil
				}
				ev[k] = true
				continue
			}
			switch ap := s["additionalProperties"].(type) {
			case bool:
				if !ap {
					return false, nil
				}
				ev[k] = true
			case map[string]any:
				if ok, _ := v.check(ap, val); !ok {
					return false, nil
				}
				ev[k] = true
			}
		}
	}
	for _, sub := range asList(s["allOf"]) {
		ok, m := v.check(sub.(map[string]any), x)
		if !ok {
			return false, nil
		}
		merge(m)
	}
	if l := asList(s["anyOf"]); len(l) > 0 {
		hit := false
		for _, sub := range l {
			if ok, m := v.check(sub.(map[string]any), x); ok {
				hit = true
				merge(m)
			}
		}
		if !hit {
			return false, nil
		}
	}
	if n, ok := s["not"].(map[string]any); ok {
		if ok, _ := v.check(n, x); ok {
			return false, nil
		}
	}
	if cond, ok := s["if"].(map[string]any); ok {
		ok, m := v.check(cond, x)
		branch := "else"
		if ok {
			branch = "then"
			merge(m)
		}
		if b, ok := s[branch].(map[string]any); ok {
			ok, m := v.check(b, x)
			if !ok {
				return false, nil
			}
			merge(m)
		}
	}
	if u, ok := s["unevaluatedProperties"].(bool); ok && !u {
		if o, ok := x.(map[string]any); ok {
			for k := range o {
				if !ev[k] {
					return false, nil
				}
			}
		}
	}
	return true, ev
}

func asList(x any) []any {
	l, _ := x.([]any)
	return l
}

func loadJSONSchema(t *testing.T) *miniValidator {
	t.Helper()
	b, err := testRegistry(t).JSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	return &miniValidator{root: root, re: map[string]*regexp.Regexp{}}
}

func yamlValue(t *testing.T, path string) any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := yaml.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestJSONSchemaAcceptsValidFiles: every valid fixture, fragments included, passes the generated JSON Schema.
func TestJSONSchemaAcceptsValidFiles(t *testing.T) {
	v := loadJSONSchema(t)
	var files []string
	for _, dir := range []string{"valid", "valid_unverified"} {
		m, _ := filepath.Glob(filepath.Join("testdata", dir, "*.yaml"))
		files = append(files, m...)
	}
	if len(files) < 20 {
		t.Fatalf("only %d fixtures", len(files))
	}
	for _, f := range files {
		if ok, _ := v.check(v.root, yamlValue(t, f)); !ok {
			t.Errorf("%s fails the JSON Schema", f)
		}
	}
}

// TestJSONSchemaRefusesInvalidFiles: seeded bugs the JSON Schema can see are refused by it. It cannot see names,
// order or state; those stay with the checker.
func TestJSONSchemaRefusesInvalidFiles(t *testing.T) {
	v := loadJSONSchema(t)
	for _, name := range []string{
		"S-PARSE-001_1", // unknown top-level key
		"S-PARSE-001_2", // a reserved word as a time name
		"S-PARSE-002_1", // language 2
		"S-TYPE-002_1",  // unknown field on an action
		"S-TYPE-002_2",  // unknown bind key
		"S-TYPE-003_1",  // unquoted yes as a bool
		"S-TYPE-003_2",  // a full reference of the wrong type
		"S-TYPE-004_2",  // {hex:2}
		"S-META-001_2",  // a class outside the vocabulary
		"S-STATE-015_1", // a result the action does not offer
	} {
		f := filepath.Join("testdata", "mutations", name+".scenario.yaml")
		if ok, _ := v.check(v.root, yamlValue(t, f)); ok {
			t.Errorf("%s passes the JSON Schema; want it refused", f)
		}
	}
}

// TestCommittedJSONSchemaIsCurrent: docs/scenario.schema.json is what the schemas generate (go generate rewrites
// it).
func TestCommittedJSONSchemaIsCurrent(t *testing.T) {
	b, err := testRegistry(t).JSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "docs", "scenario.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(append(b, '\n')) != string(want) {
		t.Fatal("docs/scenario.schema.json is stale: run go generate ./...")
	}
}
