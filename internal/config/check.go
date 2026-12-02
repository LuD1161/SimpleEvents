package config

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

var typeOfConfig = reflect.TypeFor[Config]()

// maxErrors caps how many problems one run reports; the rest are summarized.
const maxErrors = 20

type problem struct {
	line int
	msg  string
}

// checker collects problems with their line numbers and records the line of every key path
// ("aws.iam_users[2].owner") so later checks can point at the right line.
type checker struct {
	file     string
	lines    map[string]int
	problems []problem
}

func (k *checker) addf(path string, format string, a ...any) {
	line := k.lineOf(path)
	msg := fmt.Sprintf(format, a...)
	if path != "" {
		msg = path + ": " + msg
	}
	k.problems = append(k.problems, problem{line, msg})
}

// lineOf finds the line of path, or of its closest recorded parent.
func (k *checker) lineOf(path string) int {
	for p := path; p != ""; {
		if l, ok := k.lines[p]; ok {
			return l
		}
		i := strings.LastIndexAny(p, ".[")
		if i < 0 {
			break
		}
		p = p[:i]
	}
	return k.lines[""]
}

func (k *checker) err() error {
	if len(k.problems) == 0 {
		return nil
	}
	sort.SliceStable(k.problems, func(i, j int) bool { return k.problems[i].line < k.problems[j].line })
	var sb strings.Builder
	for i, p := range k.problems {
		if i == maxErrors {
			fmt.Fprintf(&sb, "\n... and %d more", len(k.problems)-maxErrors)
			break
		}
		if i > 0 {
			sb.WriteByte('\n')
		}
		fmt.Fprintf(&sb, "%s:%d: %s", k.file, p.line, p.msg)
	}
	return errors.New(sb.String())
}

func joinLines(s []string) string { return strings.Join(s, "; ") }

// structFields lists the keys of a struct type in order: its own fields, with the fields of an embedded struct
// tagged `yaml:",inline"` (such as Rate) in its place.
func structFields(t reflect.Type) []reflect.StructField {
	var out []reflect.StructField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous && strings.Contains(f.Tag.Get("yaml"), "inline") {
			out = append(out, structFields(f.Type)...)
			continue
		}
		out = append(out, f)
	}
	return out
}

// fieldKey is the YAML key of a struct field.
func fieldKey(f reflect.StructField) string {
	name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
	return name
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

var kindName = map[yaml.Kind]string{yaml.MappingNode: "a mapping", yaml.SequenceNode: "a list", yaml.ScalarNode: "a single value", yaml.AliasNode: "an alias"}

// walk checks node against t: mappings must have known keys and every required key, lists hold items of the
// element type, and a single value must decode into its field's type, so a type error names its key path.
func (k *checker) walk(n *yaml.Node, t reflect.Type, path string) {
	if path == "" {
		k.lines[""] = n.Line
	}
	if n.Kind == yaml.AliasNode {
		k.addf(path, "aliases are not supported; write the value out")
		return
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			k.addf(path, "expected a mapping of keys, got %s", describe(n))
			return
		}
		fields := map[string]reflect.StructField{}
		var known []string
		for _, f := range structFields(t) {
			fields[fieldKey(f)] = f
			known = append(known, fieldKey(f))
		}
		seen := map[string]bool{}
		suggested := map[string]bool{} // keys an unknown key was taken for: a typo, not a second problem
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, val := n.Content[i], n.Content[i+1]
			p := join(path, key.Value)
			k.lines[p] = key.Line
			f, ok := fields[key.Value]
			if !ok {
				msg := fmt.Sprintf("unknown key %q%s", key.Value, inWhere(path))
				if s := Suggest(key.Value, known); s != "" {
					msg += fmt.Sprintf(" (did you mean %q?)", s)
					suggested[s] = true
				}
				k.problems = append(k.problems, problem{key.Line, msg})
				continue
			}
			seen[key.Value] = true
			if val.Kind == yaml.ScalarNode && val.Tag == "!!null" {
				if f.Type.Kind() == reflect.Pointer {
					k.addf(p, "empty section; give it its keys, or leave the section out to make the source unavailable")
				} else {
					k.addf(p, "has no value")
				}
				continue
			}
			k.walk(val, f.Type, p)
		}
		for _, name := range known {
			if fields[name].Tag.Get("req") == "1" && !seen[name] && !suggested[name] {
				k.problems = append(k.problems, problem{n.Line, fmt.Sprintf("missing required key %q%s", name, inWhere(path))})
			}
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			k.addf(path, "expected a list, got %s", describe(n))
			return
		}
		for i, item := range n.Content {
			p := fmt.Sprintf("%s[%d]", path, i)
			k.lines[p] = item.Line
			k.walk(item, t.Elem(), p)
		}
	default:
		if n.Kind != yaml.ScalarNode {
			k.addf(path, "expected a single value, got %s", describe(n))
			return
		}
		if err := n.Decode(reflect.New(t).Interface()); err != nil {
			k.addf(path, "expected %s, got %q", expectName(t), n.Value)
		}
	}
}

// expectName describes a scalar type the way a configuration author reads it.
func expectName(t reflect.Type) string {
	switch t.Kind() {
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "a whole number"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.String:
		return "a string"
	}
	return "a " + t.String()
}

func inWhere(path string) string {
	if path == "" {
		return " at the top level"
	}
	return " in " + path
}

func describe(n *yaml.Node) string {
	if n.Kind == yaml.ScalarNode {
		return fmt.Sprintf("%q", n.Value)
	}
	return kindName[n.Kind]
}

// Suggest returns the known name closest to key, if it is close enough to be a likely typo, or "". It names
// unknown config keys and, in `score`, unknown detection ids.
func Suggest(key string, known []string) string {
	best, bestD := "", 1<<30
	for _, k := range known {
		if d := editDistance(strings.ToLower(key), k); d < bestD {
			best, bestD = k, d
		}
	}
	if bestD <= max(2, len(key)/3) {
		return best
	}
	return ""
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
