// Package shapes reduces JSON values to skeletons: keys, JSON types and nesting, with no values.
//
// A skeleton is what the corpus stores about a real record, so nothing from the record itself (name, IP,
// account id, ARN) can reach the repository. Skeletons are built from values returned by Decode, and
// combined across many records with Merge.
//
// Value kinds, shared by decoded values and skeletons:
//
//   - *Obj: a JSON object that remembers key order (first-seen order is part of the committed corpus).
//   - []any: a JSON array. A skeleton array holds zero elements (nothing seen) or exactly one (the merge of
//     every element seen).
//   - string, bool, nil, json.Number: JSON scalars in a decoded value. In a skeleton every scalar is a type
//     name string such as "str", "int", "float", "bool" or "null", or a "|"-joined union of them.
package shapes

import (
	"encoding/json"
	"sort"
	"strings"
)

// Obj is an insertion-ordered JSON object. The zero value is not usable; call NewObj.
type Obj struct {
	keys []string
	vals map[string]any
}

// NewObj returns an empty ordered object.
func NewObj() *Obj { return &Obj{vals: map[string]any{}} }

// Set stores v under k. A new key is appended to the order; an existing key keeps its position.
func (o *Obj) Set(k string, v any) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

// Get returns the value stored under k.
func (o *Obj) Get(k string) (any, bool) {
	v, ok := o.vals[k]
	return v, ok
}

// Has reports whether k is present, even when its value is null.
func (o *Obj) Has(k string) bool {
	_, ok := o.vals[k]
	return ok
}

// Keys returns the keys in insertion order. The slice is a copy.
func (o *Obj) Keys() []string { return append([]string(nil), o.keys...) }

// Len returns the number of keys.
func (o *Obj) Len() int { return len(o.keys) }

// Sorted returns a copy of o with its keys in byte order, which is also code point order for UTF-8.
func (o *Obj) Sorted() *Obj {
	out := NewObj()
	keys := o.Keys()
	sort.Strings(keys)
	for _, k := range keys {
		out.Set(k, o.vals[k])
	}
	return out
}

// Skel returns the skeleton of a decoded value: the same structure with every scalar replaced by its type
// name. An array becomes zero or one element holding the merge of its elements' skeletons. A number is
// "float" when its text has a fraction or exponent and "int" otherwise, as in Python's json module.
func Skel(v any) any {
	switch x := v.(type) {
	case *Obj:
		out := NewObj()
		for _, k := range x.keys {
			out.Set(k, Skel(x.vals[k]))
		}
		return out
	case []any:
		var inner any
		for _, e := range x {
			if inner == nil {
				inner = Skel(e)
			} else {
				inner = Merge(inner, Skel(e))
			}
		}
		if inner == nil {
			return []any{}
		}
		return []any{inner}
	case nil:
		return "null"
	case bool:
		return "bool"
	case json.Number:
		if strings.ContainsAny(string(x), ".eE") {
			return "float"
		}
		return "int"
	default:
		return "str"
	}
}

func types(s any) []string {
	switch x := s.(type) {
	case *Obj:
		return []string{"object"}
	case []any:
		return []string{"array"}
	case string:
		return strings.Split(x, "|")
	}
	return nil
}

// Merge combines two skeletons. Objects are merged key by key (keys of a first, then new keys of b).
// Arrays merge their single element; an empty array yields to a non-empty one. A null on one side keeps
// the structure of the other (an optional object). Anything else widens to a sorted "|" union of types.
// Merge does not modify its arguments.
func Merge(a, b any) any {
	switch x := a.(type) {
	case *Obj:
		if y, ok := b.(*Obj); ok {
			out := NewObj()
			for _, k := range x.keys {
				out.Set(k, x.vals[k])
			}
			for _, k := range y.keys {
				if cur, ok := out.vals[k]; ok {
					out.Set(k, Merge(cur, y.vals[k]))
				} else {
					out.Set(k, y.vals[k])
				}
			}
			return out
		}
	case []any:
		if y, ok := b.([]any); ok {
			if len(x) == 0 || len(y) == 0 {
				if len(x) == 0 {
					return y
				}
				return x
			}
			return []any{Merge(x[0], y[0])}
		}
	case string:
		if y, ok := b.(string); ok && x == y {
			return x
		}
		if x == "null" && isStructure(b) {
			return b
		}
	}
	if s, ok := b.(string); ok && s == "null" && isStructure(a) {
		return a
	}
	set := map[string]bool{}
	for _, t := range append(types(a), types(b)...) {
		set[t] = true
	}
	list := make([]string, 0, len(set))
	for t := range set {
		list = append(list, t)
	}
	sort.Strings(list)
	return strings.Join(list, "|")
}

func isStructure(v any) bool {
	switch v.(type) {
	case *Obj, []any:
		return true
	}
	return false
}

// Types returns the set of type names a skeleton node stands for ("object", "array" or the members of a
// scalar union), sorted. It lets conformance tests compare a generated value with a corpus node.
func Types(s any) []string {
	t := types(s)
	sort.Strings(t)
	return t
}
