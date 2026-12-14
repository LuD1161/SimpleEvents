package scenario

import (
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// JSONSchemaID is where the generated schema is published in the repository.
const JSONSchemaID = "https://github.com/LuD1161/SimpleEvents/docs/scenario.schema.json"

type obj = map[string]any

const namePattern = `[a-z][a-z0-9_]*`

// JSONSchema generates a JSON Schema (draft 2020-12) for scenario and fragment files from the loaded provider
// schemas (design 6.7). It carries the type names allowed under entities, each type's keys and bind keys, the
// action ids allowed in do with their fields, the named values as enums, the reserved names, and for each entity
// field a pattern for the full reference of the right type. It is a hint for editors: the checker is the
// authority, and nothing in a run reads it.
func (r *Registry) JSONSchema() ([]byte, error) {
	g := &jsGen{r: r, defs: obj{}}
	return json.MarshalIndent(g.root(), "", "  ")
}

type jsGen struct {
	r    *Registry
	defs obj
}

func (g *jsGen) schemas() []*Schema {
	out := []*Schema{g.r.core}
	for _, p := range g.r.Providers() {
		name, ver, _ := strings.Cut(p, ":")
		for _, s := range g.r.schemas[name] {
			if itoa(s.Version) == ver {
				out = append(out, s)
			}
		}
	}
	return out
}

func (g *jsGen) named(list string) []string {
	for _, s := range g.schemas() {
		if l := s.Named[list]; l != nil {
			return l.Values
		}
	}
	return nil
}

// reserved lists the names refused as plain names: the reserved words and the type roots.
func (g *jsGen) reserved() []string {
	out := []string{"person", "caller", "core"}
	for n := range reservedNames {
		out = append(out, n)
	}
	for p := range g.r.schemas {
		out = append(out, p)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func (g *jsGen) root() obj {
	g.defs["plain_name"] = obj{"type": "string", "pattern": "^" + namePattern + "$", "not": obj{"enum": g.reserved()},
		"description": "A plain name: a variable, time, event, repeat or fragment use. Reserved words and type roots are refused."}
	g.defs["entity_name"] = obj{"type": "string", "pattern": "^" + namePattern + "$", "not": obj{"enum": []string{"start", "each", "index", "prev", "on", "off", "yes", "no", "y", "n", "null", "true", "false"}}}
	g.defs["time"] = obj{"type": "string", "description": "anchor { + span }: start, each, a time, an event, <repeat>.first|last|end|each, <type>.<session>.expires, after_all(a, b); spans such as 1m or 5s..2m"}
	g.defs["duration"] = obj{"type": "string", "pattern": `^([0-9]+(\.[0-9]+)?[smhd]|` + namePattern + `)$`}
	g.defs["span"] = obj{"type": "string", "pattern": `^\s*([0-9]+(\.[0-9]+)?[smhd]|` + namePattern + `)(\s*\.\.\s*([0-9]+(\.[0-9]+)?[smhd]|` + namePattern + `))?\s*$`}
	g.defs["size"] = obj{"anyOf": []any{obj{"type": "integer", "minimum": 1}, obj{"$ref": "#/$defs/plain_name"}}}
	g.defs["cond"] = g.cond()
	g.defs["var"] = g.variable()
	g.defs["entities"] = g.entities()
	g.defs["item"] = g.item()
	g.defs["assert"] = obj{"type": "object", "additionalProperties": false, "required": []string{"from", "to"},
		"properties": obj{"from": obj{"$ref": "#/$defs/time"}, "to": obj{"$ref": "#/$defs/time"},
			"min": obj{"$ref": "#/$defs/duration"}, "max": obj{"$ref": "#/$defs/duration"}}}
	g.defs["labels"] = g.labels()
	schemaProps := obj{}
	for p, vs := range g.r.schemas {
		var vers []int
		for v := range vs {
			vers = append(vers, v)
		}
		sort.Ints(vers)
		schemaProps[p] = obj{"enum": vers}
	}
	body := obj{
		"vars":     obj{"type": "object", "propertyNames": obj{"$ref": "#/$defs/plain_name"}, "additionalProperties": obj{"$ref": "#/$defs/var"}},
		"entities": obj{"$ref": "#/$defs/entities"},
		"times":    obj{"type": "object", "propertyNames": obj{"$ref": "#/$defs/plain_name"}, "additionalProperties": obj{"$ref": "#/$defs/time"}},
		"events":   obj{"type": "array", "items": obj{"$ref": "#/$defs/item"}},
		"assert":   obj{"type": "array", "items": obj{"$ref": "#/$defs/assert"}},
	}
	scenario := obj{"type": "object", "additionalProperties": false,
		"required": []string{"language", "scenario", "summary", "schema", "labels", "events"},
		"properties": merge(obj{
			"language": obj{"const": languageVersion},
			"scenario": obj{"$ref": "#/$defs/plain_name"},
			"summary":  obj{"type": "string", "minLength": 1},
			"opt_in":   obj{"type": "boolean"},
			"schema":   obj{"type": "object", "minProperties": 1, "additionalProperties": false, "properties": schemaProps},
			"labels":   obj{"$ref": "#/$defs/labels"},
		}, body)}
	var entityTypes []string
	for _, s := range g.schemas() {
		for n := range s.EntityTypes {
			entityTypes = append(entityTypes, n)
		}
	}
	sort.Strings(entityTypes)
	inputType := obj{"anyOf": []any{obj{"enum": append([]string{"time", "duration", "int", "string", "bool"}, entityTypes...)},
		obj{"type": "object", "additionalProperties": false, "required": []string{"type"},
			"properties": obj{"type": obj{"enum": []string{"duration", "int"}}, "range": obj{"type": "string"}}}}}
	fragment := obj{"type": "object", "additionalProperties": false, "required": []string{"fragment"},
		"properties": merge(obj{
			"language": obj{"const": languageVersion},
			"fragment": obj{"$ref": "#/$defs/plain_name"},
			"inputs":   obj{"type": "object", "propertyNames": obj{"$ref": "#/$defs/entity_name"}, "additionalProperties": inputType},
			"outputs": obj{"type": "object", "additionalProperties": false, "properties": obj{
				"entities": obj{"type": "array", "items": obj{"type": "string"}},
				"times":    obj{"type": "object", "propertyNames": obj{"$ref": "#/$defs/plain_name"}, "additionalProperties": obj{"$ref": "#/$defs/plain_name"}}}},
		}, body)}
	return obj{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"$id":         JSONSchemaID,
		"title":       "SimpleEvents scenario file (language 1)",
		"description": "Generated from the provider schemas by `simple-events scenarios schema`. A hint for editors: `simple-events scenarios check` is the authority.",
		"if":          obj{"type": "object", "required": []string{"fragment"}},
		"then":        fragment,
		"else":        scenario,
		"$defs":       g.defs,
	}
}

func merge(a, b obj) obj {
	for k, v := range b {
		a[k] = v
	}
	return a
}

// refPattern is the pattern of a full reference to an entity of one type: an optional scope (a fragment use or a
// repeat), the type, the name and an optional member.
func refPattern(typ string) string {
	return `^(` + namePattern + `\.)?` + regexp.QuoteMeta(typ) + `\.` + namePattern + `(\[[0-9]+\]|\.first|\.last)?$`
}

func (g *jsGen) refDef(typ string) obj {
	key := "ref:" + typ
	if _, ok := g.defs[key]; !ok {
		g.defs[key] = obj{"type": "string", "pattern": refPattern(typ), "description": "a full reference to a " + typ + ", such as " + typ + ".name"}
	}
	return obj{"$ref": "#/$defs/" + jsonPointerEscape(key)}
}

func jsonPointerEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// def stores a schema under a name in $defs once and returns a reference to it.
func (g *jsGen) def(name string, build func() obj) obj {
	if _, ok := g.defs[name]; !ok {
		g.defs[name] = obj{} // reserve the name: build may recurse
		g.defs[name] = build()
	}
	return obj{"$ref": "#/$defs/" + jsonPointerEscape(name)}
}

// fieldSig names a field schema by what it accepts, so equal fields share one definition.
func fieldSig(f *Field) string {
	sig := f.Type + "|" + f.Template + "|" + strings.Join(f.Values, ",") + "|" + strings.Join(f.Kinds, ",")
	if f.Min != nil {
		sig += "|min" + itoa(*f.Min)
	}
	return sig
}

// anyRef matches a full reference of any type.
func (g *jsGen) anyRef(kinds []string) obj {
	return g.def("refs:"+orDash(strings.Join(kinds, "+")), func() obj { return g.anyRefInline(kinds) })
}

func (g *jsGen) anyRefInline(kinds []string) obj {
	var types []string
	for _, s := range g.schemas() {
		for n, t := range s.EntityTypes {
			if len(kinds) == 0 || (slices.Contains(kinds, "credential") && t.Credential) || (slices.Contains(kinds, "identity") && t.Actor && n != "person") {
				types = append(types, n)
			}
		}
	}
	sort.Strings(types)
	var alts []any
	for _, t := range types {
		alts = append(alts, g.refDef(t))
	}
	return obj{"anyOf": alts}
}

// scalar is the schema of one plain value of a field.
func (g *jsGen) scalar(f *Field) obj {
	switch {
	case f.Template != "":
		return obj{"enum": g.named(f.Template)}
	case len(f.Values) > 0:
		vals := make([]any, len(f.Values))
		for i, v := range f.Values {
			vals[i] = v
		}
		if slices.Equal(f.Values, []string{"true", "false"}) {
			return obj{"type": "boolean"}
		}
		return obj{"enum": vals}
	}
	switch f.Type {
	case "string":
		return obj{"type": "string"}
	case "bool":
		return obj{"anyOf": []any{obj{"type": "boolean"}, obj{"$ref": "#/$defs/plain_name"}}}
	case "int":
		m := obj{"type": "integer"}
		if f.Min != nil {
			m["minimum"] = *f.Min
		}
		return obj{"anyOf": []any{m, obj{"$ref": "#/$defs/plain_name"}}}
	case "duration":
		return obj{"$ref": "#/$defs/duration"}
	case "port":
		return obj{"type": "integer", "minimum": 1, "maximum": 65535}
	case "cidr":
		return obj{"type": "string", "pattern": `^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$`}
	case "account":
		return obj{"enum": g.named("account")}
	case "duration_range":
		return obj{"$ref": "#/$defs/span"}
	case "int_range":
		return obj{"anyOf": []any{obj{"type": "integer", "minimum": 0}, obj{"type": "string", "pattern": `^[0-9]+\.\.[0-9]+$`}}}
	case "any":
		return g.anyRef(f.Kinds)
	}
	return g.refDef(f.Type)
}

// field is the schema of an action field: a value, or {one_of}, {by_index}, {prev} for an entity.
func (g *jsGen) field(f *Field) obj {
	return g.def("field:"+fieldSig(f), func() obj { return g.fieldInline(f) })
}

func (g *jsGen) fieldInline(f *Field) obj {
	v := g.def("value:"+fieldSig(f), func() obj { return g.scalar(f) })
	alts := []any{v,
		obj{"type": "object", "additionalProperties": false, "required": []string{"one_of"}, "properties": obj{"one_of": obj{"type": "array", "minItems": 1, "items": v}}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"by_index"}, "properties": obj{"by_index": obj{"type": "array", "minItems": 1, "items": v}}},
	}
	if f.Template == "" && len(f.Values) == 0 && !isScalarType(f.Type) {
		alts = append(alts, obj{"type": "object", "additionalProperties": false, "required": []string{"prev"},
			"properties": obj{"prev": v, "back": obj{"type": "integer", "minimum": 1}}})
	}
	return obj{"anyOf": alts}
}

func isScalarType(t string) bool {
	switch t {
	case "string", "bool", "int", "duration", "port", "cidr", "account", "duration_range", "int_range":
		return true
	}
	return false
}

// bindValue is the schema of a bind value: a value or one matcher.
func (g *jsGen) bindValue(f *Field) obj {
	v := g.scalar(f)
	list := obj{"type": "array", "minItems": 1, "items": v}
	return obj{"anyOf": []any{v,
		obj{"type": "object", "additionalProperties": false, "minProperties": 1, "maxProperties": 1,
			"properties": obj{"in": list, "not_in": list, "one_of": list, "not": v}}}}
}

func (g *jsGen) entities() obj {
	props := obj{}
	for _, s := range g.schemas() {
		for _, n := range sortedKeys(s.EntityTypes) {
			t := s.EntityTypes[n]
			eprops := obj{
				"set":    obj{"$ref": "#/$defs/size"},
				"shared": obj{"type": "boolean"},
				"pick":   obj{"type": "integer", "minimum": 1},
				"from":   g.refDef(n),
			}
			if !t.NeverBound && !t.Declared {
				bk := obj{}
				for _, k := range sortedKeys(t.BindKeys) {
					bk[k] = g.bindValue(t.BindKeys[k])
				}
				eprops["bind"] = obj{"type": "object", "additionalProperties": false, "properties": bk}
			}
			if t.Named {
				eprops["name"] = obj{"type": "string", "pattern": `\{hex:([4-9]|1[0-6])\}`, "description": "a name template with {hex:N}, N from 4 to 16"}
			}
			if !t.Declared {
				eprops["account"] = obj{"enum": g.named("account")}
				eprops["region"] = obj{"type": "string"}
			}
			for _, k := range sortedKeys(t.Keys) {
				eprops[k] = g.scalar(t.Keys[k])
			}
			def := "entity:" + n
			g.defs[def] = obj{"type": []string{"object", "null"}, "additionalProperties": false, "properties": eprops}
			doc := t.Doc
			if doc == "" {
				doc = "entities of type " + n
			}
			props[n] = obj{"type": "object", "description": doc, "propertyNames": obj{"$ref": "#/$defs/entity_name"},
				"additionalProperties": obj{"$ref": "#/$defs/" + jsonPointerEscape(def)}}
		}
	}
	return obj{"type": "object", "additionalProperties": false, "properties": props}
}

func (g *jsGen) variable() obj {
	return obj{"type": "object", "additionalProperties": false, "required": []string{"type"},
		"properties": obj{"type": obj{"enum": []string{"int", "bool", "duration", "string"}},
			"range": obj{"type": "string"}, "chance": obj{"type": "number", "minimum": 0, "maximum": 1},
			"one_of": obj{"type": "array", "minItems": 1}}}
}

func (g *jsGen) cond() obj {
	ref := obj{"$ref": "#/$defs/cond"}
	return obj{"anyOf": []any{
		obj{"$ref": "#/$defs/plain_name"},
		obj{"type": "object", "additionalProperties": false, "required": []string{"var", "is"}, "properties": obj{"var": obj{"$ref": "#/$defs/plain_name"}, "is": obj{}}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"entity", "attr", "is"}, "properties": obj{"entity": obj{"type": "string"}, "attr": obj{"type": "string"}, "is": obj{}}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"item", "in"}, "properties": obj{"item": obj{"type": "string"}, "in": obj{"type": "string"}}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"index"}, "properties": obj{"index": obj{"anyOf": []any{
			obj{"type": "integer", "minimum": 1},
			obj{"type": "object", "additionalProperties": false, "properties": obj{"min": obj{"type": "integer"}, "max": obj{"type": "integer"}}}}}}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"not"}, "properties": obj{"not": ref}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"all"}, "properties": obj{"all": obj{"type": "array", "minItems": 1, "items": ref}}},
		obj{"type": "object", "additionalProperties": false, "required": []string{"any"}, "properties": obj{"any": obj{"type": "array", "minItems": 1, "items": ref}}},
	}}
}

func (g *jsGen) labels() obj {
	var actions []string
	for _, s := range g.schemas() {
		actions = append(actions, sortedKeys(s.Actions)...)
	}
	person := g.refDef("person")
	return obj{"type": "object", "additionalProperties": false, "required": []string{"class"}, "properties": obj{
		"class":          obj{"enum": []string{"attack", "misconfiguration", "notable_change", "attribution_case", "benign_control"}},
		"technique":      obj{"type": "object", "additionalProperties": false, "properties": obj{"attack": obj{"type": "string", "pattern": attackIDRe.String()}, "stratus": obj{"type": "string"}}},
		"detections":     obj{"type": "array", "items": obj{"type": "string"}},
		"anchors":        obj{"type": "object", "additionalProperties": obj{"type": "array", "items": obj{"enum": actions}}},
		"person":         obj{"anyOf": []any{person, obj{"type": "array", "items": person}}},
		"visibility_gap": obj{"type": "boolean"},
	}}
}

// item is an entry of events: a repeat, a fragment use or an event, told apart by their keys.
func (g *jsGen) item() obj {
	repeat := obj{"type": "object", "additionalProperties": false, "required": []string{"repeat", "events"}, "properties": obj{
		"repeat":   obj{"$ref": "#/$defs/plain_name"},
		"count":    obj{"$ref": "#/$defs/size"},
		"for_each": obj{"anyOf": []any{obj{"type": "string"}, obj{"type": "array", "minItems": 1}}},
		"as":       obj{"$ref": "#/$defs/entity_name"},
		"first":    obj{"$ref": "#/$defs/time"},
		"gap":      obj{"$ref": "#/$defs/span"},
		"spread":   obj{"$ref": "#/$defs/span"},
		"when":     obj{"$ref": "#/$defs/cond"},
		"vars":     obj{"type": "object", "additionalProperties": obj{"$ref": "#/$defs/var"}},
		"entities": obj{"$ref": "#/$defs/entities"},
		"events":   obj{"type": "array", "items": obj{"$ref": "#/$defs/item"}},
	}}
	use := obj{"type": "object", "additionalProperties": false, "required": []string{"use", "as"}, "properties": obj{
		"use": obj{"$ref": "#/$defs/plain_name"}, "as": obj{"$ref": "#/$defs/plain_name"},
		"with": obj{"type": "object"}, "when": obj{"$ref": "#/$defs/cond"}}}
	return obj{
		"if":   obj{"type": "object", "required": []string{"repeat"}},
		"then": repeat,
		"else": obj{
			"if":   obj{"type": "object", "required": []string{"use"}},
			"then": use,
			"else": g.event(),
		},
	}
}

func (g *jsGen) event() obj {
	common := obj{}
	for k, v := range g.commonInline() {
		common[k] = g.def("common:"+k, func() obj { return v.(obj) })
	}
	return g.eventWith(common)
}

func (g *jsGen) commonInline() obj {
	return obj{
		"id":         obj{"$ref": "#/$defs/plain_name"},
		"do":         obj{"type": "string"},
		"at":         obj{"$ref": "#/$defs/time"},
		"actor":      obj{"anyOf": []any{g.anyRef([]string{"identity"}), g.refDef("person"), obj{"type": "object", "additionalProperties": false, "required": []string{"service"}, "properties": obj{"service": obj{"enum": g.named("service")}, "resource": obj{"type": "string"}}}}},
		"account":    obj{"enum": g.named("account")},
		"credential": g.anyRef([]string{"credential"}),
		"as":         g.anyRef([]string{"identity"}),
		"caller":     g.refDef("caller"),
		"network":    obj{"enum": g.named("network")},
		"expect": obj{"type": "object", "additionalProperties": false, "required": []string{"result"}, "properties": obj{
			"result": obj{"type": "string"}, "error": obj{"type": "string"}, "logged": obj{"type": "boolean"}}},
		"visible":    obj{"type": "boolean"},
		"when":       obj{"$ref": "#/$defs/cond"},
		"region":     obj{"type": "string"},
		"detections": obj{"type": "array", "items": obj{"type": "string"}},
	}
}

func (g *jsGen) eventWith(common obj) obj {
	var ids []string
	var cases []any
	for _, s := range g.schemas() {
		for _, n := range sortedKeys(s.Actions) {
			a := s.Actions[n]
			ids = append(ids, n)
			// the common fields sit on the event schema; each action adds its own, and unevaluatedProperties
			// refuses anything neither names
			props := obj{}
			var req []string
			if !a.Fact {
				req = append(req, "actor")
			}
			for _, m := range []map[string]*Field{a.Fields, a.Creates} {
				for _, k := range sortedKeys(m) {
					props[k] = g.field(m[k])
					if m[k].Required {
						req = append(req, k)
					}
				}
			}
			for _, k := range sortedKeys(s.PersonFields) {
				pf := s.PersonFields[k]
				props[k] = g.def("value:"+fieldSig(pf), func() obj { return g.scalar(pf) })
			}
			results := append(slices.Clone(s.DefaultResults), a.Results...)
			results = append(results, "derived")
			props["expect"] = g.def("expect:"+strings.Join(results, ","), func() obj {
				return obj{"type": "object", "additionalProperties": false, "required": []string{"result"}, "properties": obj{
					"result": obj{"enum": results}, "error": obj{"type": "string"}, "logged": obj{"type": "boolean"}}}
			})
			then := obj{"properties": props}
			if len(req) > 0 {
				then["required"] = req
			}
			if a.Doc != "" {
				then["description"] = a.Doc
			}
			cases = append(cases, obj{"if": obj{"properties": obj{"do": obj{"const": n}}, "required": []string{"do"}}, "then": then})
		}
	}
	top := obj{}
	for k, v := range common {
		top[k] = v
	}
	top["do"] = obj{"enum": ids}
	return obj{"type": "object", "required": []string{"id", "do", "at"},
		"properties":            top,
		"allOf":                 cases,
		"unevaluatedProperties": false}
}
