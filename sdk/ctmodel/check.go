package ctmodel

import (
	"sort"
	"strings"
)

// Mismatch is one key of a record that the model, read by the protocol rules, does not place.
type Mismatch struct {
	Path string // dotted path of the key in the record ([] for a list element)
	Kind string // "case": a member of that name in other casing (Want); "unknown": no member at all; "missing": the <Operation>Request or Response wrapper EC2 logs is absent
	Want string // the key the rules give, for a case mismatch
}

func (x Mismatch) String() string {
	switch x.Kind {
	case "case":
		return x.Path + " (case: want " + x.Want + ")"
	case "missing":
		return x.Path + " (missing)"
	}
	return x.Path + " (unknown)"
}

// CheckRequest compares a record's requestParameters with what the model and the protocol rules give for
// operation, and returns every key they do not place, sorted by path. It is the reverse of Request: it reads an
// existing record, so values are not checked, only keys and nesting.
func CheckRequest(service, operation string, params map[string]any) ([]Mismatch, error) {
	return check(service, operation, false, params)
}

// CheckResponse is CheckRequest for responseElements.
func CheckResponse(service, operation string, resp map[string]any) ([]Mismatch, error) {
	return check(service, operation, true, resp)
}

func check(service, operation string, output bool, rec map[string]any) ([]Mismatch, error) {
	m, err := Load(service)
	if err != nil {
		return nil, err
	}
	op, err := m.op(operation)
	if err != nil {
		return nil, err
	}
	c := &checker{m: m}
	shapeName := op.Input
	if output {
		shapeName = op.Output
	}
	sh := Shape{Type: "structure"}
	if shapeName != "" {
		if sh, err = m.shape(shapeName); err != nil {
			return nil, err
		}
	}
	md, wrapper := m.top(operation, output)
	body, prefix := rec, ""
	if wrapper != "" {
		for _, k := range sortedKeys(rec) {
			if k != wrapper {
				c.add(k, "unknown", "")
			}
		}
		v, ok := rec[wrapper]
		if !ok {
			c.add(wrapper, "missing", "")
		}
		// A refused call logs the wrapper with an empty string: nothing more to compare.
		body, _ = v.(map[string]any)
		prefix = wrapper
	}
	switch {
	case md == modeXML:
		c.restXML(operation, op, sh, output, body)
	case output && md == modeJSON:
		if inner, name, ok := m.unwrapped(sh); ok {
			c.structure(inner, md, sh.Members[name].Shape, body, prefix, nil)
			break
		}
		c.structure(sh, md, shapeName, body, prefix, nil)
	default:
		extras := m.extras(output)
		if md == modeEC2WireOut {
			extras = append(extras, "xmlns")
		}
		c.structure(sh, md, shapeName, body, prefix, extras)
	}
	sort.Slice(c.out, func(i, j int) bool { return c.out[i].Path < c.out[j].Path })
	return c.out, nil
}

func (c *checker) restXML(operation string, op Operation, sh Shape, output bool, rec map[string]any) {
	keys := map[string]string{}
	grantWires := map[string]bool{}
	for _, name := range sortedMembers(sh) {
		mem := sh.Members[name]
		if !output && isS3GrantHeader(mem) {
			grantWires[mem.LocationName] = true
			continue
		}
		keys[c.m.restXMLKey(operation, sh, name)] = name
	}
	extras := c.m.extras(output)
	if !output {
		for k := range subresources(op.URI) {
			extras = append(extras, k)
		}
	}
	for _, k := range sortedKeys(rec) {
		if !output && len(grantWires) > 0 && k == "accessControlList" {
			obj, ok := rec[k].(map[string]any)
			if !ok {
				c.add(k, "unknown", "")
				continue
			}
			for _, hk := range sortedKeys(obj) {
				if !grantWires[hk] {
					c.miss(join(k, hk), hk, map[string]string{}) // report each unknown header
				}
			}
			continue
		}
		name, ok := keys[k]
		if !ok {
			if !contains(extras, k) {
				c.miss(k, k, keys)
			}
			continue
		}
		mem := sh.Members[name]
		v := rec[k]
		if obj, isObj := v.(map[string]any); isObj && name == sh.Payload && mem.XMLNamespace != "" {
			v = without(obj, "xmlns")
		}
		c.value(mem, modeXML, v, k)
	}
}

type checker struct {
	m   *Model
	out []Mismatch
}

func (c *checker) add(path, kind, want string) {
	c.out = append(c.out, Mismatch{Path: path, Kind: kind, Want: want})
}

// miss records a key no member has: a case mismatch when one member's key differs only in casing.
func (c *checker) miss(path, k string, keys map[string]string) {
	for want := range keys {
		if strings.EqualFold(want, k) {
			c.add(path, "case", want)
			return
		}
	}
	c.add(path, "unknown", "")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func without(obj map[string]any, k string) map[string]any {
	out := make(map[string]any, len(obj))
	for kk, v := range obj {
		if kk != k {
			out[kk] = v
		}
	}
	return out
}

func (c *checker) structure(sh Shape, md mode, shapeName string, rec map[string]any, path string, extras []string) {
	keys := c.m.keys(md, shapeName, sh)
	if md == modeEC2Out && path == "" {
		if _, ok := keys["return"]; ok {
			keys["_return"] = keys["return"]
		}
	}
	for _, k := range sortedKeys(rec) {
		name, ok := keys[k]
		if !ok {
			// An XML namespace declaration (xmlns:xsi on an S3 grantee) is no member.
			if !contains(extras, k) && (md != modeXML || !strings.HasPrefix(k, "xmlns:")) {
				c.miss(join(path, k), k, keys)
			}
			continue
		}
		_, child := c.m.key(md, shapeName, name, sh.Members[name])
		c.value(sh.Members[name], child, rec[k], join(path, k))
	}
}

// value walks one value of the record against its member's shape. A value whose kind does not fit (a redacted
// string in place of a structure) is not walked further.
func (c *checker) value(mem Member, md mode, v any, path string) {
	sh, ok := c.m.Shapes[mem.Shape]
	if !ok {
		return
	}
	switch sh.Type {
	case "structure":
		if obj, ok := v.(map[string]any); ok {
			inner := md
			if md == modeEC2Plain {
				inner = modeEC2
			}
			c.structure(sh, inner, mem.Shape, obj, path, nil)
		}
	case "map":
		if obj, ok := v.(map[string]any); ok && sh.Value != nil {
			for _, k := range sortedKeys(obj) {
				c.value(*sh.Value, md, obj[k], path+"."+k)
			}
		}
	case "list":
		if sh.Member == nil {
			return
		}
		for _, it := range c.items(mem, sh, md, v, path) {
			c.element(mem, *sh.Member, md, it, path+"[]")
		}
	}
}

// items unwraps a list as the mode logs it. A container that does not fit is reported.
func (c *checker) items(mem Member, sh Shape, md mode, v any, path string) []any {
	switch md {
	case modeEC2, modeEC2Out:
		return c.unwrapList(v, "items", path, false)
	case modeEC2WireOut:
		return c.unwrapList(v, "item", path, true)
	case modeEC2Wire:
		return many(v)
	case modeXML:
		if mem.Flattened || sh.Flattened {
			return many(v)
		}
		return c.unwrapList(v, firstNonEmpty(sh.Member.LocationName, "member"), path, true)
	}
	items, _ := v.([]any)
	return items
}

// unwrapList reads {el: [...]} (or {el: item} when one is allowed).
func (c *checker) unwrapList(v any, el, path string, oneAllowed bool) []any {
	obj, ok := v.(map[string]any)
	if !ok {
		if _, isList := v.([]any); isList {
			c.add(path, "unknown", "") // a plain array where the protocol logs {el: ...}
		}
		return nil
	}
	var out []any
	for _, k := range sortedKeys(obj) {
		if k != el {
			c.add(path+"."+k, "unknown", "")
			continue
		}
		if oneAllowed {
			out = append(out, many(obj[k])...)
		} else {
			out, _ = obj[k].([]any)
		}
	}
	return out
}

func many(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	if v == nil {
		return nil
	}
	return []any{v}
}

func (c *checker) element(holder, el Member, md mode, v any, path string) {
	sh, ok := c.m.Shapes[el.Shape]
	if !ok {
		return
	}
	obj, isObj := v.(map[string]any)
	switch {
	case md == modeEC2Wire && isObj && sh.Type == "structure":
		c.structure(sh, md, el.Shape, without(obj, "tag"), path, nil)
	case md == modeEC2Wire && isObj && isScalar(sh): // {"content": v, "tag": n}
		for _, k := range sortedKeys(obj) {
			if k != "content" && k != "tag" {
				c.add(path+"."+k, "unknown", "")
			}
		}
	case md == modeEC2 && isObj && isScalar(sh): // {"<locationName>": v}
		want := lowerFirst(holder.LocationName)
		for _, k := range sortedKeys(obj) {
			if k != want {
				c.miss(path+"."+k, k, map[string]string{want: ""})
			}
		}
	default:
		c.value(el, md, v, path)
	}
}
