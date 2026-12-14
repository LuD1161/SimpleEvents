package scenario

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// nameRe is the NAME rule: a lowercase letter, then lowercase letters, digits or "_".
var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// reservedNames may not name anything. The YAML 1.1 words read as booleans in other tools.
var reservedNames = map[string]string{
	"start": "reserved: it is the incident's start time", "each": "reserved: it is the iteration's start time",
	"index": "reserved: it is the iteration number", "prev": "reserved: it names the previous iteration",
	"on": yaml11Hint, "off": yaml11Hint, "yes": yaml11Hint, "no": yaml11Hint, "y": yaml11Hint, "n": yaml11Hint,
	"null": "refused: the YAML library would drop it", "true": "refused: it is a boolean", "false": "refused: it is a boolean",
}

const yaml11Hint = "reserved: YAML 1.1 reads it as a boolean; try `count_n`"

// yaml11Words may not be written unquoted as values either: other YAML tools read them as booleans.
var yaml11Words = map[string]bool{"on": true, "off": true, "yes": true, "no": true, "y": true, "n": true}

type pos struct{ line, col int }

func at(n *yaml.Node) pos { return pos{n.Line, n.Column} }

// File is one parsed scenario or fragment file.
type File struct {
	Path     string
	Size     int
	Fragment bool

	Language    int
	LanguagePos pos
	Name        string
	NamePos     pos
	Summary     string
	SummaryPos  pos
	OptIn       bool
	Schema      []SchemaRef
	SchemaPos   pos
	Labels      *Labels
	Vars        []*VarDecl
	Entities    []*EntityDecl
	Times       []*TimeDecl
	Events      []*Item
	Asserts     []*Assert
	Inputs      []*Input
	Outputs     []*Output
	top         pos
	eventsPos   pos
}

// SchemaRef pins one provider schema version.
type SchemaRef struct {
	Provider string
	Version  int
	pos
}

// Labels is the metadata the compiler copies into the truth.
type Labels struct {
	pos
	Class         string
	ClassPos      pos
	Attack        string
	AttackPos     pos
	Stratus       string
	StratusPos    pos
	Detections    []Named
	Anchors       []Anchor
	Person        []Named
	PersonPos     pos
	VisibilityGap bool
}

// Named is a name with its position.
type Named struct {
	Name string
	pos
}

// Anchor maps a detection to the actions that anchor it.
type Anchor struct {
	Detection Named
	Actions   []Named
}

// VarDecl is one variable.
type VarDecl struct {
	Name string
	pos
	Type    string
	TypePos pos
	Range   string
	Chance  *float64
	OneOf   []*yaml.Node
	node    *yaml.Node
}

// EntityDecl is one entity.
type EntityDecl struct {
	Name string
	pos
	Type    string
	TypePos pos
	Bind    []BindKV
	HasBind bool
	BindPos pos
	Set     *yaml.Node
	Shared  bool
	NameT   string
	NameTP  pos
	Keys    map[string]*yaml.Node // account, region, network, kind
	keyPos  map[string]pos
	// a pick: a keyed draw of Pick members from the set From (a set itself when Pick > 1)
	Pick    int
	PickPos pos
	From    string
	node    *yaml.Node
}

// key is the entity's name in its type's namespace.
func (e *EntityDecl) key() string { return e.Type + "." + e.Name }

// BindKV is one bind key and its raw value.
type BindKV struct {
	Key string
	pos
	Val *yaml.Node
}

// TimeDecl is one named time.
type TimeDecl struct {
	Name string
	pos
	Expr *TimeExpr
}

// ItemKind tells events, repeats and fragment uses apart.
type ItemKind int

const (
	itemEvent ItemKind = iota
	itemRepeat
	itemUse
)

// Item is one entry of an events list: an event, a repeat or a fragment use.
type Item struct {
	Kind ItemKind
	pos

	// event
	ID         string
	IDPos      pos
	Do         string
	DoPos      pos
	At         *TimeExpr
	Actor      *yaml.Node
	Fields     []FieldVal // every key that is not a common one, in file order
	Common     map[string]*yaml.Node
	Expect     *Expect
	Visible    *bool
	VisiblePos pos
	Detections []Named

	// repeat
	Name     string
	Count    *yaml.Node
	ForEach  *yaml.Node
	As       string
	AsPos    pos
	First    *TimeExpr
	Gap      *SpanExpr
	Spread   *SpanExpr
	Vars     []*VarDecl
	Entities []*EntityDecl
	Body     []*Item
	keys     map[string]pos

	// use
	Use     string
	With    []FieldVal
	WithPos pos

	When *Cond
}

// FieldVal is one key of an event and its raw value.
type FieldVal struct {
	Key string
	pos
	Val *yaml.Node
}

// Expect declares a result other than success.
type Expect struct {
	pos
	Result    string
	ResultPos pos
	Error     string
	Logged    *bool
	LoggedPos pos
}

// Assert is a checked timing constraint.
type Assert struct {
	pos
	From, To *TimeExpr
	Min, Max *Dur
	MinPos   pos
	MaxPos   pos
}

// Input is a typed fragment input.
type Input struct {
	Name string
	pos
	Type  string
	Range string
}

// Output is one name a fragment exports.
// An entity output is written in full (Inner is <type>.<name>, Name is its key in the use's namespace); a time
// output maps a plain name to a time or an event.
type Output struct {
	Name, Inner string
	Entity      bool
	pos
}

// commonFields are the fields every event may take (design section 4); every other key is an action field.
var commonFields = []string{"id", "do", "at", "actor", "as", "account", "credential", "caller", "network", "expect",
	"visible", "when", "region", "detections"}

func isCommon(k string) bool {
	for _, c := range commonFields {
		if c == k {
			return true
		}
	}
	return false
}

// parser turns YAML nodes into a File, collecting S-PARSE-001 problems with their lines.
type parser struct {
	file string
	ds   *diags
}

func (p *parser) errf(id string, ps pos, format string, a ...any) {
	p.ds.add(Diagnostic{ID: id, File: p.file, Line: ps.line, Col: ps.col, Msg: fmt.Sprintf(format, a...)})
}

// lineOfYAMLError pulls the line out of a yaml.v3 error message ("yaml: line 7: ...").
var yamlLineRe = regexp.MustCompile(`line (\d+)`)

// parseFile reads one file. A syntax error, an alias, an anchor or a merge key is S-PARSE-001.
func parseFile(path string, src []byte, ds *diags) *File {
	p := &parser{file: path, ds: ds}
	f := &File{Path: path, Size: len(src)}
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(src))
	err := dec.Decode(&root)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err == nil {
		var next yaml.Node
		if derr := dec.Decode(&next); derr == nil {
			p.errf(ParseSyntax, pos{max(next.Line, 1), 1}, "a second YAML document (after ---); a file holds one scenario or one fragment")
			return nil
		} else if !errors.Is(derr, io.EOF) {
			err = derr
		}
	}
	if err != nil {
		line := 1
		if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
			line, _ = strconv.Atoi(m[1])
		}
		p.errf(ParseSyntax, pos{line, 1}, "YAML syntax: %s", strings.TrimPrefix(err.Error(), "yaml: "))
		return nil
	}
	if len(root.Content) == 0 {
		p.errf(ParseSyntax, pos{1, 1}, "the file is empty")
		return nil
	}
	doc := root.Content[0]
	if !p.noAliases(doc) {
		return nil
	}
	if doc.Kind != yaml.MappingNode {
		p.errf(ParseSyntax, at(doc), "expected a mapping of keys at the top level, got %s", kindOf(doc))
		return nil
	}
	f.top = at(doc)
	if _, ok := lookup(doc, "fragment"); ok {
		f.Fragment = true
		p.parseFragment(doc, f)
	} else {
		p.parseScenario(doc, f)
	}
	return f
}

// noAliases rejects anchors, aliases and merge keys anywhere in the tree.
func (p *parser) noAliases(n *yaml.Node) bool {
	ok := true
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		switch {
		case n.Kind == yaml.AliasNode:
			p.errf(ParseSyntax, at(n), "aliases are not supported; write the value out")
			ok = false
			return
		case n.Anchor != "":
			p.errf(ParseSyntax, at(n), "anchors are not supported; write the value out")
			ok = false
		case n.Tag == "!!merge" || (n.Kind == yaml.ScalarNode && n.Value == "<<" && n.Style == 0):
			p.errf(ParseSyntax, at(n), "merge keys are not supported; write the keys out")
			ok = false
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(n)
	return ok
}

func kindOf(n *yaml.Node) string {
	switch n.Kind {
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a list"
	}
	return fmt.Sprintf("%q", n.Value)
}

func lookup(m *yaml.Node, key string) (*yaml.Node, bool) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1], true
		}
	}
	return nil, false
}

// kv is one key of a mapping with its value.
type kv struct {
	key string
	k   *yaml.Node
	v   *yaml.Node
}

// mapping returns the keys of m in order. With known set, an unknown key is S-PARSE-001 with a suggestion. A
// duplicate key is S-PARSE-001 too (S-RESOLVE-002 where the keys are names, see names).
func (p *parser) mapping(m *yaml.Node, where string, known []string) []kv {
	if m.Kind != yaml.MappingNode {
		p.errf(ParseSyntax, at(m), "%s: expected a mapping of keys, got %s", where, kindOf(m))
		return nil
	}
	var out []kv
	seen := map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if known != nil {
			ok := false
			for _, kn := range known {
				if kn == k.Value {
					ok = true
				}
			}
			if !ok {
				msg := fmt.Sprintf("unknown key %q in %s", k.Value, where)
				if s := config.Suggest(k.Value, known); s != "" {
					msg += fmt.Sprintf(" (did you mean %q?)", s)
				}
				p.errf(ParseSyntax, at(k), "%s", msg)
				continue
			}
			if seen[k.Value] {
				p.errf(ParseSyntax, at(k), "key %q is given twice in %s", k.Value, where)
				continue
			}
		}
		seen[k.Value] = true
		out = append(out, kv{k.Value, k, v})
	}
	return out
}

// names checks the keys of a mapping that declares names: the NAME rule, reserved words, and duplicates.
func (p *parser) checkName(n *yaml.Node, what string) bool {
	name := n.Value
	if n.Tag == "!!null" || name == "" {
		p.errf(ParseSyntax, at(n), "%s name %q is refused: the YAML library would drop it", what, name)
		return false
	}
	if hint, ok := reservedNames[name]; ok {
		p.errf(ParseSyntax, at(n), "%s name %q is %s", what, name, hint)
		return false
	}
	if !nameRe.MatchString(name) {
		p.errf(ParseSyntax, at(n), "%s name %q breaks the NAME rule: a lowercase letter, then lowercase letters, digits or \"_\"", what, name)
		return false
	}
	return true
}

func (p *parser) str(n *yaml.Node, where string) (string, bool) {
	if n.Kind != yaml.ScalarNode {
		p.errf(ParseSyntax, at(n), "%s: expected a single value, got %s", where, kindOf(n))
		return "", false
	}
	return n.Value, true
}

func (p *parser) list(n *yaml.Node, where string) []*yaml.Node {
	if n.Kind != yaml.SequenceNode {
		p.errf(ParseSyntax, at(n), "%s: expected a list, got %s", where, kindOf(n))
		return nil
	}
	return n.Content
}

var scenarioKeys = []string{"language", "scenario", "summary", "opt_in", "schema", "labels", "vars", "entities", "times", "events", "assert"}
var fragmentKeys = []string{"language", "fragment", "inputs", "vars", "entities", "times", "events", "assert", "outputs"}

func (p *parser) parseScenario(doc *yaml.Node, f *File) {
	for _, e := range p.mapping(doc, "the top level", scenarioKeys) {
		switch e.key {
		case "language":
			f.LanguagePos = at(e.v)
			n, err := strconv.Atoi(e.v.Value)
			if err != nil || e.v.Kind != yaml.ScalarNode {
				p.errf(ParseLimit, at(e.v), "language: expected a version number, got %s", kindOf(e.v))
				f.Language = -1
				continue
			}
			f.Language = n
		case "scenario":
			f.NamePos = at(e.v)
			if p.checkName(e.v, "scenario") {
				f.Name = e.v.Value
			}
		case "summary":
			f.SummaryPos = at(e.v)
			f.Summary, _ = p.str(e.v, "summary")
		case "opt_in":
			f.OptIn = e.v.Value == "true"
			if e.v.Value != "true" && e.v.Value != "false" {
				p.errf(ParseSyntax, at(e.v), "opt_in: expected true or false, got %q", e.v.Value)
			}
		case "schema":
			f.SchemaPos = at(e.v)
			for _, s := range p.mapping(e.v, "schema", nil) {
				n, err := strconv.Atoi(s.v.Value)
				if err != nil || s.v.Kind != yaml.ScalarNode {
					p.errf(ParseLimit, at(s.v), "schema %s: expected a version number, got %s", s.key, kindOf(s.v))
					continue
				}
				f.Schema = append(f.Schema, SchemaRef{s.key, n, at(s.k)})
			}
		case "labels":
			f.Labels = p.parseLabels(e.v)
		default:
			p.parseBodyKey(e, f)
		}
	}
	if f.LanguagePos.line == 0 {
		p.errf(ParseLimit, f.top, "language: missing; write `language: 1`")
	}
}

func (p *parser) parseFragment(doc *yaml.Node, f *File) {
	for _, e := range p.mapping(doc, "the top level of a fragment", fragmentKeys) {
		switch e.key {
		case "language":
			n, err := strconv.Atoi(e.v.Value)
			if err != nil {
				n = -1
			}
			f.Language, f.LanguagePos = n, at(e.v)
		case "fragment":
			f.NamePos = at(e.v)
			if p.checkName(e.v, "fragment") {
				f.Name = e.v.Value
			}
		case "inputs":
			for _, in := range p.mapping(e.v, "inputs", nil) {
				if !p.checkName(in.k, "input") {
					continue
				}
				i := &Input{Name: in.key, pos: at(in.k)}
				if in.v.Kind == yaml.MappingNode {
					for _, k := range p.mapping(in.v, "input "+in.key, []string{"type", "range"}) {
						if k.key == "type" {
							i.Type = k.v.Value
						} else {
							i.Range = k.v.Value
						}
					}
				} else {
					i.Type, _ = p.str(in.v, "input "+in.key)
				}
				f.Inputs = append(f.Inputs, i)
			}
		case "outputs":
			for _, o := range p.mapping(e.v, "outputs", []string{"entities", "times"}) {
				if o.key == "entities" {
					for _, x := range p.list(o.v, "outputs.entities") {
						f.Outputs = append(f.Outputs, &Output{Name: x.Value, Inner: x.Value, Entity: true, pos: at(x)})
					}
					continue
				}
				for _, t := range p.mapping(o.v, "outputs.times", nil) {
					if p.checkName(t.k, "output") {
						inner, _ := p.str(t.v, "output "+t.key)
						f.Outputs = append(f.Outputs, &Output{Name: t.key, Inner: inner, pos: at(t.k)})
					}
				}
			}
		default:
			p.parseBodyKey(e, f)
		}
	}
	if f.Language == 0 {
		f.Language = 1
	}
}

func (p *parser) parseBodyKey(e kv, f *File) {
	switch e.key {
	case "vars":
		f.Vars = p.parseVars(e.v)
	case "entities":
		f.Entities = p.parseEntities(e.v)
	case "times":
		for _, t := range p.mapping(e.v, "times", nil) {
			if !p.checkName(t.k, "time") {
				continue
			}
			s, ok := p.str(t.v, "time "+t.key)
			if !ok {
				continue
			}
			te := p.timeExpr(s, at(t.v))
			if te != nil {
				f.Times = append(f.Times, &TimeDecl{Name: t.key, pos: at(t.k), Expr: te})
			}
		}
	case "events":
		f.eventsPos = at(e.k)
		f.Events = p.parseItems(e.v)
	case "assert":
		for _, a := range p.list(e.v, "assert") {
			if as := p.parseAssert(a); as != nil {
				f.Asserts = append(f.Asserts, as)
			}
		}
	}
}

func (p *parser) parseLabels(n *yaml.Node) *Labels {
	l := &Labels{pos: at(n)}
	for _, e := range p.mapping(n, "labels", []string{"class", "technique", "detections", "anchors", "person", "visibility_gap"}) {
		switch e.key {
		case "class":
			l.Class, _ = p.str(e.v, "labels.class")
			l.ClassPos = at(e.v)
		case "technique":
			for _, t := range p.mapping(e.v, "labels.technique", []string{"attack", "stratus"}) {
				if t.v.Kind != yaml.ScalarNode || t.v.Value == "" {
					p.errf(MetaClass, at(t.v), "technique.%s: expected one id, got %s", t.key, kindOf(t.v))
					continue
				}
				if t.key == "attack" {
					l.Attack, l.AttackPos = t.v.Value, at(t.v)
				} else {
					l.Stratus, l.StratusPos = t.v.Value, at(t.v)
				}
			}
		case "detections":
			for _, d := range p.list(e.v, "labels.detections") {
				l.Detections = append(l.Detections, Named{d.Value, at(d)})
			}
		case "anchors":
			for _, a := range p.mapping(e.v, "labels.anchors", nil) {
				an := Anchor{Detection: Named{a.key, at(a.k)}}
				for _, act := range p.list(a.v, "labels.anchors."+a.key) {
					an.Actions = append(an.Actions, Named{act.Value, at(act)})
				}
				l.Anchors = append(l.Anchors, an)
			}
		case "person":
			l.PersonPos = at(e.v)
			if e.v.Kind == yaml.SequenceNode {
				for _, x := range e.v.Content {
					l.Person = append(l.Person, Named{x.Value, at(x)})
				}
			} else if s, ok := p.str(e.v, "labels.person"); ok {
				l.Person = append(l.Person, Named{s, at(e.v)})
			}
		case "visibility_gap":
			l.VisibilityGap = e.v.Value == "true"
		}
	}
	return l
}

func (p *parser) parseVars(n *yaml.Node) []*VarDecl {
	var out []*VarDecl
	for _, e := range p.mapping(n, "vars", nil) {
		if !p.checkName(e.k, "variable") {
			continue
		}
		v := &VarDecl{Name: e.key, pos: at(e.k), node: e.v}
		for _, k := range p.mapping(e.v, "variable "+e.key, []string{"type", "range", "chance", "one_of"}) {
			switch k.key {
			case "type":
				v.Type, v.TypePos = k.v.Value, at(k.v)
			case "range":
				v.Range = k.v.Value
			case "chance":
				c, err := strconv.ParseFloat(k.v.Value, 64)
				if err != nil {
					c = -1
				}
				v.Chance = &c
			case "one_of":
				v.OneOf = p.list(k.v, "variable "+e.key+" one_of")
				if v.OneOf == nil {
					v.OneOf = []*yaml.Node{}
				}
			}
		}
		out = append(out, v)
	}
	return out
}

var entityKeys = []string{"bind", "set", "shared", "name", "account", "region", "network", "kind", "pick", "from"}

// typeNameRe is the form of an entity type name: person, caller, or provider.service.name.
var typeNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)

// parseEntities reads entities grouped under their type, Terraform-style:
//
//	entities:
//	  aws.iam.user:
//	    svc: {bind: {account: prod}}
func (p *parser) parseEntities(n *yaml.Node) []*EntityDecl {
	var out []*EntityDecl
	for _, g := range p.mapping(n, "entities", nil) {
		if !typeNameRe.MatchString(g.key) {
			p.errf(ParseSyntax, at(g.k), "entities: %q is not an entity type; entities are grouped under their type, such as aws.iam.user: {svc: {bind: ...}}", g.key)
			continue
		}
		for _, e := range p.mapping(g.v, "entities of type "+g.key, nil) {
			if !p.checkName(e.k, "entity") {
				continue
			}
			d := &EntityDecl{Name: e.key, pos: at(e.k), Type: g.key, TypePos: at(g.k), Keys: map[string]*yaml.Node{}, keyPos: map[string]pos{}, node: e.v}
			if e.v.Kind == yaml.ScalarNode && e.v.Tag == "!!null" {
				out = append(out, d) // `name:` with no keys: a created entity of the group's type
				continue
			}
			for _, k := range p.mapping(e.v, "entity "+e.key, entityKeys) {
				switch k.key {
				case "bind":
					d.HasBind, d.BindPos = true, at(k.k)
					for _, b := range p.mapping(k.v, "bind of "+e.key, nil) {
						d.Bind = append(d.Bind, BindKV{b.key, at(b.k), b.v})
					}
				case "set":
					d.Set = k.v
				case "shared":
					d.Shared = k.v.Value == "true"
				case "name":
					d.NameT, d.NameTP = k.v.Value, at(k.v)
				case "pick":
					d.PickPos = at(k.v)
					if n, err := strconv.Atoi(k.v.Value); err == nil && n > 0 {
						d.Pick = n
					} else {
						d.Pick = -1
					}
				case "from":
					d.From = k.v.Value
				default:
					d.Keys[k.key] = k.v
					d.keyPos[k.key] = at(k.k)
				}
			}
			out = append(out, d)
		}
	}
	return out
}

var repeatKeys = []string{"repeat", "count", "for_each", "as", "first", "gap", "spread", "when", "entities", "vars", "events"}

func (p *parser) parseItems(n *yaml.Node) []*Item {
	var out []*Item
	for _, it := range p.list(n, "events") {
		if it.Kind != yaml.MappingNode {
			p.errf(ParseSyntax, at(it), "an event must be a mapping of keys, got %s", kindOf(it))
			continue
		}
		var item *Item
		if _, ok := lookup(it, "repeat"); ok {
			item = p.parseRepeat(it)
		} else if _, ok := lookup(it, "use"); ok {
			item = p.parseUse(it)
		} else {
			item = p.parseEvent(it)
		}
		if item != nil {
			out = append(out, item)
		}
	}
	return out
}

func (p *parser) parseRepeat(n *yaml.Node) *Item {
	r := &Item{Kind: itemRepeat, pos: at(n), keys: map[string]pos{}}
	for _, e := range p.mapping(n, "a repeat", repeatKeys) {
		r.keys[e.key] = at(e.k)
		switch e.key {
		case "repeat":
			r.pos = at(e.v)
			if p.checkName(e.v, "repeat") {
				r.Name = e.v.Value
			}
		case "count":
			r.Count = e.v
		case "for_each":
			r.ForEach = e.v
		case "as":
			r.AsPos = at(e.v)
			if p.checkName(e.v, "item") {
				r.As = e.v.Value
			}
		case "first":
			if s, ok := p.str(e.v, "first"); ok {
				r.First = p.timeExpr(s, at(e.v))
			}
		case "gap":
			if s, ok := p.str(e.v, "gap"); ok {
				r.Gap = p.spanExpr(s, at(e.v))
			}
		case "spread":
			if s, ok := p.str(e.v, "spread"); ok {
				r.Spread = p.spanExpr(s, at(e.v))
			}
		case "when":
			r.When = p.parseCond(e.v, 1)
		case "entities":
			r.Entities = p.parseEntities(e.v)
		case "vars":
			r.Vars = p.parseVars(e.v)
		case "events":
			r.Body = p.parseItems(e.v)
		}
	}
	return r
}

func (p *parser) parseUse(n *yaml.Node) *Item {
	u := &Item{Kind: itemUse, pos: at(n), keys: map[string]pos{}}
	for _, e := range p.mapping(n, "a fragment use", []string{"use", "as", "with", "when"}) {
		u.keys[e.key] = at(e.k)
		switch e.key {
		case "use":
			u.Use, _ = p.str(e.v, "use")
			u.pos = at(e.v)
		case "as":
			u.AsPos = at(e.v)
			if p.checkName(e.v, "fragment use") {
				u.As = e.v.Value
			}
		case "with":
			u.WithPos = at(e.k)
			for _, w := range p.mapping(e.v, "with", nil) {
				u.With = append(u.With, FieldVal{w.key, at(w.k), w.v})
			}
		case "when":
			u.When = p.parseCond(e.v, 1)
		}
	}
	return u
}

func (p *parser) parseEvent(n *yaml.Node) *Item {
	ev := &Item{Kind: itemEvent, pos: at(n), Common: map[string]*yaml.Node{}, keys: map[string]pos{}}
	for _, e := range p.mapping(n, "an event", nil) {
		if ev.keys[e.key] != (pos{}) {
			p.errf(ParseSyntax, at(e.k), "key %q is given twice in an event", e.key)
			continue
		}
		ev.keys[e.key] = at(e.k)
		if !isCommon(e.key) {
			ev.Fields = append(ev.Fields, FieldVal{e.key, at(e.k), e.v})
			continue
		}
		ev.Common[e.key] = e.v
		switch e.key {
		case "id":
			ev.IDPos = at(e.v)
			if p.checkName(e.v, "event") {
				ev.ID = e.v.Value
			}
		case "do":
			ev.Do, _ = p.str(e.v, "do")
			ev.DoPos = at(e.v)
		case "at":
			if s, ok := p.str(e.v, "at"); ok {
				ev.At = p.timeExpr(s, at(e.v))
			}
		case "actor":
			ev.Actor = e.v
		case "expect":
			ev.Expect = &Expect{pos: at(e.k)}
			for _, x := range p.mapping(e.v, "expect", []string{"result", "error", "logged"}) {
				switch x.key {
				case "result":
					ev.Expect.Result, ev.Expect.ResultPos = x.v.Value, at(x.v)
				case "error":
					ev.Expect.Error = x.v.Value
				case "logged":
					b := x.v.Value == "true"
					ev.Expect.Logged, ev.Expect.LoggedPos = &b, at(x.v)
					if x.v.Value != "true" && x.v.Value != "false" {
						p.errf(ParseSyntax, at(x.v), "expect.logged: expected true or false, got %q", x.v.Value)
					}
				}
			}
		case "visible":
			b := e.v.Value == "true"
			ev.Visible, ev.VisiblePos = &b, at(e.v)
			if e.v.Value != "true" && e.v.Value != "false" {
				p.errf(ParseSyntax, at(e.v), "visible: expected true or false, got %q", e.v.Value)
			}
		case "when":
			ev.When = p.parseCond(e.v, 1)
		case "detections":
			for _, d := range p.list(e.v, "detections") {
				ev.Detections = append(ev.Detections, Named{d.Value, at(d)})
			}
		}
	}
	return ev
}

func (p *parser) parseAssert(n *yaml.Node) *Assert {
	a := &Assert{pos: at(n)}
	for _, e := range p.mapping(n, "an assertion", []string{"from", "to", "min", "max"}) {
		s, ok := p.str(e.v, "assert."+e.key)
		if !ok {
			return nil
		}
		switch e.key {
		case "from":
			a.From = p.timeExpr(s, at(e.v))
		case "to":
			a.To = p.timeExpr(s, at(e.v))
		case "min", "max":
			d, err := parseDur(s)
			if err != nil || d.Var != "" {
				p.errf(ParseSyntax, at(e.v), "assert.%s: expected a duration such as 30s or 1h, got %q", e.key, s)
				return nil
			}
			if e.key == "min" {
				a.Min, a.MinPos = &d, at(e.v)
			} else {
				a.Max, a.MaxPos = &d, at(e.v)
			}
		}
	}
	if a.From == nil || a.To == nil {
		p.errf(ParseSyntax, a.pos, "an assertion needs from and to")
		return nil
	}
	if a.Min == nil && a.Max == nil {
		p.errf(ParseSyntax, a.pos, "an assertion needs min, max or both")
		return nil
	}
	return a
}
