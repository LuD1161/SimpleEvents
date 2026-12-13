package scenario

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
)

// WriteList prints what a file may name: per provider schema, the entity types with their bind keys, the actions,
// and every named value (templates, settings, networks), with where each list comes from.
func (r *Registry) WriteList(w io.Writer) {
	schemas := []*Schema{r.core}
	for _, p := range r.Providers() {
		name, ver, _ := strings.Cut(p, ":")
		var v int
		_, _ = fmt.Sscan(ver, &v)
		schemas = append(schemas, r.Schema(name, v))
	}
	for _, s := range schemas {
		fmt.Fprintf(w, "%s schema %d\n", s.Provider, s.Version)
		if len(s.EntityTypes) == 0 && len(s.Actions) == 0 {
			fmt.Fprintf(w, "  (reserved: no entity types or actions yet)\n\n")
			continue
		}
		fmt.Fprintf(w, "  entity types (declare under entities: <type>:, name as <type>.<name>):\n")
		for _, n := range sortedKeys(s.EntityTypes) {
			t := s.EntityTypes[n]
			var keys []string
			for _, k := range sortedKeys(t.BindKeys) {
				keys = append(keys, k)
			}
			extra := ""
			if t.Named {
				extra = ", named: a created one needs name with {hex:N}"
			}
			fmt.Fprintf(w, "    %-30s states %s; bind keys: %s%s\n", n, strings.Join(t.States, ", "), orNone(keys), extra)
		}
		fmt.Fprintf(w, "  named values:\n")
		for _, n := range sortedKeys(s.Named) {
			l := s.Named[n]
			fmt.Fprintf(w, "    %-16s %s\n", n, strings.Join(l.Values, ", "))
			if l.Source != "" {
				fmt.Fprintf(w, "    %-16s (%s)\n", "", l.Source)
			}
		}
		fmt.Fprintf(w, "  actions:\n")
		for _, n := range sortedKeys(s.Actions) {
			a := s.Actions[n]
			var fields []string
			for _, k := range sortedKeys(a.Fields) {
				fields = append(fields, describeFieldShort(k, a.Fields[k], false))
			}
			for _, k := range sortedKeys(a.Creates) {
				fields = append(fields, describeFieldShort(k, a.Creates[k], true))
			}
			fmt.Fprintf(w, "    %-48s %s\n", n, orNone(fields))
		}
		fmt.Fprintln(w)
	}
}

func describeFieldShort(k string, f *Field, creates bool) string {
	s := k
	switch {
	case f.Template != "":
		s += "=<" + f.Template + ">"
	case len(f.Values) > 0:
		s += "=" + strings.Join(f.Values, "|")
	case f.Type != "":
		s += "=" + f.Type
	}
	if creates {
		s += " (creates)"
	}
	if f.Required {
		s += "*"
	}
	return s
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return slices.Clip(out)
}
