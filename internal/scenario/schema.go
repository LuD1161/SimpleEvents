package scenario

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Schema is one provider schema version, read from embedded YAML. The checker core knows seven concepts (entity
// type, bind key, state, attribute, action, result, outcome) and reads everything else from here.
type Schema struct {
	Provider       string                 `yaml:"provider"`
	Version        int                    `yaml:"version"`
	EventKind      string                 `yaml:"event_kind"`
	Precision      string                 `yaml:"precision"`
	Identity       *Identity              `yaml:"identity"`
	PersonFields   map[string]*Field      `yaml:"person_fields"`
	DeniedResult   string                 `yaml:"denied_result"`
	EntityTypes    map[string]*EntityType `yaml:"entity_types"`
	DefaultResults []string               `yaml:"default_results"`
	Results        map[string]*ResultDef  `yaml:"results"`
	Outcomes       []*Outcome             `yaml:"outcomes"`
	Gaps           []*Gap                 `yaml:"gaps"`
	Visibility     []*VisRule             `yaml:"visibility"`
	Named          map[string]*NamedList  `yaml:"named_values"`
	Actions        map[string]*Action     `yaml:"actions"`
}

// Identity is the identity type a person has in a provider, and the bind key that ties it to the person.
type Identity struct {
	Type      string `yaml:"type"`
	PersonKey string `yaml:"person_key"`
	// PersonActsAs says a person actor acts as this identity: an event with actor person.X in the provider needs
	// X's identity there to be live. False where a person acts through something else (AWS single sign-on).
	PersonActsAs bool `yaml:"person_acts_as"`
}

// EntityType describes one kind of entity: its states, parent, limits, bind keys and attributes.
type EntityType struct {
	Doc                string                       `yaml:"doc"`
	States             []string                     `yaml:"states"`
	Live               []string                     `yaml:"live"`
	Terminal           []string                     `yaml:"terminal"`
	BoundState         string                       `yaml:"bound_state"`
	Parent             string                       `yaml:"parent"`
	ParentKey          string                       `yaml:"parent_key"`
	Credential         bool                         `yaml:"credential"`
	Actor              bool                         `yaml:"actor"`
	Named              bool                         `yaml:"named"`
	Declared           bool                         `yaml:"declared"`
	NeverBound         bool                         `yaml:"never_bound"`
	BoundOnly          bool                         `yaml:"bound_only"`
	DeletableWhenBound bool                         `yaml:"deletable_when_bound"`
	Limit              *Limit                       `yaml:"limit"`
	BindKeys           map[string]*Field            `yaml:"bind_keys"`
	StateBinds         map[string]map[string]string `yaml:"state_binds"`
	Attributes         map[string]*Attribute        `yaml:"attributes"`
	Keys               map[string]*Field            `yaml:"keys"`
	Lifetime           *Lifetime                    `yaml:"lifetime"`

	name     string
	provider string
}

// Limit is a counted limit on the children of one parent, such as two access keys per IAM user.
type Limit struct {
	In             []string `yaml:"in"`
	Max            int      `yaml:"max"`
	Result         string   `yaml:"result"`
	InitialKey     string   `yaml:"initial_key"`
	InitialDefault int      `yaml:"initial_default"`
}

// Attribute is a plan-time attribute of an entity, with its values and its value when a file creates the entity.
type Attribute struct {
	Values      []string `yaml:"values"`
	WhenCreated string   `yaml:"when_created"`
}

// Lifetime makes an entity expire: mint time plus a duration taken from a field of the minting event.
type Lifetime struct {
	Field     string `yaml:"field"`
	Default   string `yaml:"default"`
	Min       string `yaml:"min"`
	ChainMax  string `yaml:"chain_max"`
	DeadState string `yaml:"dead_state"`
}

// ResultDef is one result kind an action may end in.
type ResultDef struct {
	Logged   bool   `yaml:"logged"`
	Error    string `yaml:"error"`
	Evidence string `yaml:"evidence"`
	Dead     bool   `yaml:"dead"`
	Doc      string `yaml:"doc"`
}

// Outcome is one row of the outcome table: what a credential in a state gets from a service family.
type Outcome struct {
	Credential string   `yaml:"credential"`
	State      []string `yaml:"state"`
	Kind       string   `yaml:"kind"`
	Family     []string `yaml:"family"`
	Result     string   `yaml:"result"`
	Error      string   `yaml:"error"`
	Logged     bool     `yaml:"logged"`
	Evidence   string   `yaml:"evidence"`
	Source     string   `yaml:"source"`
}

// Gap is a floor between a change of an entity and a later event that a squeeze must not shrink.
type Gap struct {
	Entity      string   `yaml:"entity"`
	After       []string `yaml:"after"`
	Before      string   `yaml:"before"`
	Seconds     float64  `yaml:"seconds"`
	Evidence    string   `yaml:"evidence"`
	Propagation bool     `yaml:"propagation"`
	Note        string   `yaml:"note"`
}

// VisRule says which states of an entity hide the events it covers, and with which NoEvent reason.
type VisRule struct {
	Entity   string   `yaml:"entity"`
	HiddenIn []string `yaml:"hidden_in"`
	Reason   string   `yaml:"reason"`
	Covers   string   `yaml:"covers"`
}

// NamedList is a list of accepted values for a field: templates, settings, networks.
type NamedList struct {
	Values   []string `yaml:"values"`
	ReadOnly []string `yaml:"read_only"`
	Public   []string `yaml:"public"`
	Source   string   `yaml:"source"`
}

// Action is one provider event type.
type Action struct {
	Doc         string            `yaml:"doc"`
	Catalog     string            `yaml:"catalog"`
	Group       string            `yaml:"group"`
	Write       bool              `yaml:"write"`
	Fact        bool              `yaml:"fact"`
	Logged      *Logged           `yaml:"logged"`
	Fields      map[string]*Field `yaml:"fields"`
	Creates     map[string]*Field `yaml:"creates"`
	Results     []string          `yaml:"results"`
	Transitions []*Transition     `yaml:"transitions"`
	Sets        []*SetEffect      `yaml:"sets"`
	DeniedWhen  []*Denied         `yaml:"denied_when"`
	Mints       *Mint             `yaml:"mints"`
	Change      *ChangeEffect     `yaml:"change"`

	name     string
	provider string
	family   string
}

// Logged overrides whether an action's events reach the log. Never names the NoEvent reason.
type Logged struct {
	Never string `yaml:"never"`
}

// Field is a typed field of an action, a bind key or a declaration key.
type Field struct {
	Type     string   `yaml:"type"`
	Values   []string `yaml:"values"`
	Template string   `yaml:"template"`
	Kinds    []string `yaml:"kinds"`
	Required bool     `yaml:"required"`
	Min      *int     `yaml:"min"`
	State    string   `yaml:"state"`
	Parent   string   `yaml:"parent"`
}

// UnmarshalYAML reads a field written as a type name ("string", "aws_iam_user"), a list of values, or a mapping.
func (f *Field) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		f.Type = n.Value
		return nil
	case yaml.SequenceNode:
		return n.Decode(&f.Values)
	}
	type plain Field
	var p plain
	if err := decodeStrict(n, &p); err != nil {
		return err
	}
	*f = Field(p)
	return nil
}

// Transition moves an entity named by a field from one of the From states to To, optionally only for some
// field values.
type Transition struct {
	Entity string              `yaml:"entity"`
	From   []string            `yaml:"from"`
	To     string              `yaml:"to"`
	When   map[string][]string `yaml:"when"`
}

// SetEffect sets an attribute of the entity named by a field. A value "$field" copies that field's value.
type SetEffect struct {
	Entity string              `yaml:"entity"`
	Attr   string              `yaml:"attr"`
	Value  string              `yaml:"value"`
	When   map[string][]string `yaml:"when"`
}

// Denied says when a success is impossible: attribute values of entities named by fields, and field values.
type Denied struct {
	Attr  map[string]map[string]string `yaml:"attr"`
	Field map[string][]string          `yaml:"field"`
}

// Mint says which created field is a session, which field (or "actor") is its parent, and its kind.
type Mint struct {
	Session string `yaml:"session"`
	Parent  string `yaml:"parent"`
	Kind    string `yaml:"kind"`
}

// ChangeEffect is the change-timeline row a successful event of the action writes (docs/timeline-truth.md): the
// entity named by a field or a created key, the normalized verb, and, for an update, the record's field that
// changes and how (set replaces it; add and remove change one member of a collection). Op defaults to set.
type ChangeEffect struct {
	Entity string `yaml:"entity"`
	Action string `yaml:"action"`
	Path   string `yaml:"path"`
	Op     string `yaml:"op"`
}

// changeActions and changeOps are the verbs and ops a change effect may name.
var (
	changeActions = []string{"create", "update", "delete"} // hub ADR-0002: the three verbs, nothing else
	changeOps     = []string{"set", "add", "remove"}
)

// decodeStrict decodes n into v and rejects unknown keys, as the configuration loader does.
func decodeStrict(n *yaml.Node, v any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(v)
}

//go:embed core.yaml
var coreYAML []byte

// Registry holds every loaded schema, keyed by provider and version, plus the built-in core schema.
type Registry struct {
	core    *Schema
	schemas map[string]map[int]*Schema
	types   map[string]*EntityType
}

// NewRegistry loads the core schema and each provider's versions from fsys (one folder v<N> per version,
// holding schema.yaml). Any schema that does not decode strictly or is inconsistent is an error.
func NewRegistry(providers map[string]fs.FS) (*Registry, error) {
	core, err := parseSchema("core.yaml", coreYAML)
	if err != nil {
		return nil, err
	}
	r := &Registry{core: core, schemas: map[string]map[int]*Schema{}}
	names := make([]string, 0, len(providers))
	for p := range providers {
		names = append(names, p)
	}
	sort.Strings(names)
	var errs []error
	for _, p := range names {
		dirs, err := fs.ReadDir(providers[p], ".")
		if err != nil {
			return nil, fmt.Errorf("schema %s: %w", p, err)
		}
		for _, d := range dirs {
			v, ok := strings.CutPrefix(d.Name(), "v")
			n, err := strconv.Atoi(v)
			if !ok || err != nil || !d.IsDir() {
				continue
			}
			file := path.Join(d.Name(), "schema.yaml")
			b, err := fs.ReadFile(providers[p], file)
			if err != nil {
				return nil, fmt.Errorf("schema %s: %w", p, err)
			}
			s, err := parseSchema(p+"/"+file, b)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if s.Provider != p || s.Version != n {
				errs = append(errs, fmt.Errorf("schema %s/%s: says provider %q version %d", p, file, s.Provider, s.Version))
				continue
			}
			if err := addActionFiles(providers[p], d.Name(), s); err != nil {
				errs = append(errs, fmt.Errorf("schema %s: %w", p, err))
				continue
			}
			if r.schemas[p] == nil {
				r.schemas[p] = map[int]*Schema{}
			}
			r.schemas[p][n] = s
		}
	}
	for _, p := range names {
		for _, s := range r.schemas[p] {
			if err := r.validate(s); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := r.validate(core); err != nil {
		errs = append(errs, err)
	}
	var tnames []string
	for n := range r.allTypes() {
		tnames = append(tnames, n)
	}
	sort.Strings(tnames)
	for _, a := range tnames {
		for _, b := range tnames {
			if strings.HasPrefix(b, a+".") {
				errs = append(errs, fmt.Errorf("type %s is a dotted prefix of type %s; a reference could not be split", a, b))
			}
		}
	}
	return r, errors.Join(errs...)
}

func parseSchema(name string, b []byte) (*Schema, error) {
	var s Schema
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("schema %s: %w", name, err)
	}
	for n, t := range s.EntityTypes {
		t.name, t.provider = n, s.Provider
	}
	for n, a := range s.Actions {
		a.name, a.provider = n, s.Provider
		// An action id is the provider, a dot, then the event's name in the provider's catalog. The service
		// family is the segment after the provider when there is one (aws.s3.GetObject: s3).
		parts := strings.SplitN(n, ".", 3)
		if len(parts) < 2 || parts[0] != s.Provider {
			return nil, fmt.Errorf("schema %s: action %q must be %s.<name>", name, n, s.Provider)
		}
		a.family = parts[1]
	}
	return &s, nil
}

// addActionFiles adds the actions of every <dir>/*.actions.yaml to s: a file of more actions only (a provider
// generates one from data it ships, as aws lists its captured calls), checked like the schema's own. An action
// that the schema or another such file already has is an error.
func addActionFiles(fsys fs.FS, dir string, s *Schema) error {
	files, err := fs.Glob(fsys, path.Join(dir, "*.actions.yaml"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, file := range files {
		b, err := fs.ReadFile(fsys, file)
		if err != nil {
			return err
		}
		var more struct {
			Actions map[string]*Action `yaml:"actions"`
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&more); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, n := range sortedKeys(more.Actions) {
			if _, dup := s.Actions[n]; dup {
				return fmt.Errorf("%s: action %q is already in the schema", file, n)
			}
			a := more.Actions[n]
			a.name, a.provider = n, s.Provider
			parts := strings.SplitN(n, ".", 3)
			if len(parts) < 2 || parts[0] != s.Provider {
				return fmt.Errorf("%s: action %q must be %s.<name>", file, n, s.Provider)
			}
			a.family = parts[1]
			if s.Actions == nil {
				s.Actions = map[string]*Action{}
			}
			s.Actions[n] = a
		}
	}
	return nil
}

// Providers lists the loaded providers and their versions, sorted.
func (r *Registry) Providers() []string {
	var out []string
	for p, vs := range r.schemas {
		for v := range vs {
			out = append(out, fmt.Sprintf("%s:%d", p, v))
		}
	}
	sort.Strings(out)
	return out
}

// Schema returns one provider schema, or nil.
func (r *Registry) Schema(provider string, version int) *Schema {
	return r.schemas[provider][version]
}

// allTypes lists every entity type of every loaded schema, core included, for splitting references.
func (r *Registry) allTypes() map[string]*EntityType {
	if r.types == nil {
		r.types = map[string]*EntityType{}
		for n, t := range r.core.EntityTypes {
			r.types[n] = t
		}
		for _, vs := range r.schemas {
			for _, s := range vs {
				for n, t := range s.EntityTypes {
					r.types[n] = t
				}
			}
		}
	}
	return r.types
}

// anyType finds an entity type in any loaded schema.
func (r *Registry) anyType(name string) (*EntityType, bool) {
	t, ok := r.allTypes()[name]
	return t, ok
}

// hasProvider reports whether any version of the provider is loaded.
func (r *Registry) hasProvider(p string) bool { return len(r.schemas[p]) > 0 }

// validate checks a schema against itself and the core: every referenced type, state, field and result exists.
func (r *Registry) validate(s *Schema) error {
	var errs []string
	bad := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	typeKnown := func(t string) bool {
		if _, ok := s.EntityTypes[t]; ok {
			return true
		}
		_, ok := r.core.EntityTypes[t]
		return ok
	}
	typeOf := func(t string) *EntityType {
		if et, ok := s.EntityTypes[t]; ok {
			return et
		}
		return r.core.EntityTypes[t]
	}
	scalar := map[string]bool{"string": true, "bool": true, "int": true, "duration": true, "port": true, "cidr": true,
		"account": true, "duration_range": true, "int_range": true, "any": true}
	named := func(t string) bool {
		if _, ok := s.Named[t]; ok {
			return true
		}
		_, ok := r.core.Named[t]
		return ok
	}
	checkField := func(where string, f *Field) {
		switch {
		case f.Template != "":
			if !named(f.Template) {
				bad("%s: unknown named list %q", where, f.Template)
			}
		case len(f.Values) > 0:
		case f.Type == "":
			bad("%s: no type", where)
		case !scalar[f.Type] && !typeKnown(f.Type):
			bad("%s: unknown type %q", where, f.Type)
		}
	}
	results := map[string]bool{}
	for k := range s.Results {
		results[k] = true
	}
	for _, d := range s.DefaultResults {
		if !results[d] {
			bad("default result %q has no definition", d)
		}
	}
	for n, t := range s.EntityTypes {
		states := map[string]bool{}
		for _, st := range t.States {
			states[st] = true
		}
		for _, l := range [][]string{t.Live, t.Terminal} {
			for _, st := range l {
				if !states[st] {
					bad("entity type %s: state %q is not in its states", n, st)
				}
			}
		}
		if t.BoundState != "" && !states[t.BoundState] {
			bad("entity type %s: bound_state %q is not a state", n, t.BoundState)
		}
		if len(t.Live) == 0 {
			bad("entity type %s: no live state", n)
		}
		if t.Parent != "" && !typeKnown(t.Parent) {
			bad("entity type %s: unknown parent %q", n, t.Parent)
		}
		if t.Limit != nil && !results[t.Limit.Result] {
			bad("entity type %s: limit result %q has no definition", n, t.Limit.Result)
		}
		for k, f := range t.BindKeys {
			checkField("entity type "+n+" bind key "+k, f)
		}
		for k, f := range t.Keys {
			checkField("entity type "+n+" key "+k, f)
		}
		for a, at := range t.Attributes {
			if at.WhenCreated != "" && !slices.Contains(at.Values, at.WhenCreated) {
				bad("entity type %s attribute %s: when_created %q is not a value", n, a, at.WhenCreated)
			}
		}
	}
	for n, a := range s.Actions {
		all := map[string]*Field{}
		for k, f := range a.Fields {
			checkField("action "+n+" field "+k, f)
			all[k] = f
		}
		for k, f := range a.Creates {
			checkField("action "+n+" creates "+k, f)
			all[k] = f
			if f.Parent != "" && a.Fields[f.Parent] == nil {
				bad("action %s creates %s: parent field %q does not exist", n, k, f.Parent)
			}
		}
		for _, res := range a.Results {
			if !results[res] {
				bad("action %s: result %q has no definition", n, res)
			}
		}
		for _, t := range a.Transitions {
			if all[t.Entity] == nil {
				bad("action %s: transition names field %q, which it does not have", n, t.Entity)
			}
		}
		for _, se := range a.Sets {
			if all[se.Entity] == nil {
				bad("action %s: sets names field %q, which it does not have", n, se.Entity)
			}
		}
		if a.Mints != nil && (all[a.Mints.Session] == nil || (a.Mints.Parent != "actor" && all[a.Mints.Parent] == nil)) {
			bad("action %s: mints names a field it does not have", n)
		}
		if ch := a.Change; ch != nil {
			switch f := all[ch.Entity]; {
			case f == nil:
				bad("action %s: change names field %q, which it does not have", n, ch.Entity)
			case !typeKnown(f.Type):
				bad("action %s: change names field %q, which is not an entity", n, ch.Entity)
			}
			if !slices.Contains(changeActions, ch.Action) {
				bad("action %s: change action %q is not one of %s", n, ch.Action, strings.Join(changeActions, ", "))
			}
			if ch.Op != "" && !slices.Contains(changeOps, ch.Op) {
				bad("action %s: change op %q is not one of %s", n, ch.Op, strings.Join(changeOps, ", "))
			}
			if ch.Op != "" && ch.Path == "" {
				bad("action %s: change op %q needs a path", n, ch.Op)
			}
			// Hub ADR-0002, "Noun and verb": create and delete are written only on the noun the call creates or
			// deletes, and that noun's row is the create or the delete. The schema says which noun that is: the
			// key the action creates, or the field a transition moves to a terminal state of its type.
			_, created := a.Creates[ch.Entity]
			ended := false
			if f := all[ch.Entity]; f != nil {
				if t := typeOf(f.Type); t != nil {
					for _, tr := range a.Transitions {
						ended = ended || (tr.Entity == ch.Entity && slices.Contains(t.Terminal, tr.To))
					}
				}
			}
			switch {
			case ch.Action == "create" && !created:
				bad("action %s: change action create on %q, which the action does not create", n, ch.Entity)
			case ch.Action == "delete" && !ended:
				bad("action %s: change action delete on %q, which the action does not move to a terminal state", n, ch.Entity)
			case ch.Action != "create" && created:
				bad("action %s: change action %s on %q, which the action creates: its row is create", n, ch.Action, ch.Entity)
			case ch.Action != "delete" && ended:
				bad("action %s: change action %s on %q, which the action ends: its row is delete", n, ch.Action, ch.Entity)
			}
		}
	}
	for _, o := range s.Outcomes {
		if !typeKnown(o.Credential) || !results[o.Result] {
			bad("outcome row for %s/%s: unknown credential type or result", o.Credential, o.Result)
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return fmt.Errorf("schema %s %d: %s", s.Provider, s.Version, strings.Join(errs, "; "))
	}
	return nil
}

// view is the merged schema set one file loads: core plus every provider it names.
type view struct {
	reg     *Registry
	types   map[string]*EntityType
	actions map[string]*Action
	named   map[string]*NamedList
	schemas map[string]*Schema // by provider
}

func (r *Registry) view(refs map[string]int) *view {
	v := &view{reg: r, types: map[string]*EntityType{}, actions: map[string]*Action{}, named: map[string]*NamedList{},
		schemas: map[string]*Schema{"core": r.core}}
	add := func(s *Schema) {
		for n, t := range s.EntityTypes {
			v.types[n] = t
		}
		for n, a := range s.Actions {
			v.actions[n] = a
		}
		for n, l := range s.Named {
			v.named[n] = l
		}
	}
	add(r.core)
	for p, ver := range refs {
		if s := r.Schema(p, ver); s != nil {
			add(s)
			v.schemas[p] = s
		}
	}
	return v
}

// results returns the results an action offers: its provider's defaults plus its own.
func (v *view) results(a *Action) []string {
	s := v.schemas[a.provider]
	if s == nil {
		return nil
	}
	return append(slices.Clone(s.DefaultResults), a.Results...)
}

func (v *view) resultDef(a *Action, res string) *ResultDef {
	if s := v.schemas[a.provider]; s != nil {
		return s.Results[res]
	}
	return nil
}

// outcome finds the row for a credential type in a state, for an action's family and a session kind.
func (v *view) outcome(a *Action, credType, state, kind string) *Outcome {
	t := v.types[credType]
	if t == nil {
		return nil
	}
	s := v.schemas[t.provider]
	if s == nil {
		s = v.schemas[a.provider]
	}
	if s == nil {
		return nil
	}
	var wild *Outcome
	for _, o := range s.Outcomes {
		if o.Credential != credType || !slices.Contains(o.State, state) || (o.Kind != "" && o.Kind != kind) {
			continue
		}
		if slices.Contains(o.Family, a.family) {
			return o
		}
		if slices.Contains(o.Family, "*") && wild == nil {
			wild = o
		}
	}
	return wild
}

// forcedOutcome finds a row that decides the result of a live credential, such as a GetSessionToken session on IAM.
func (v *view) forcedOutcome(a *Action, credType, state, kind string) *Outcome {
	t := v.types[credType]
	if t == nil || !slices.Contains(t.Live, state) {
		return nil
	}
	s := v.schemas[t.provider]
	if s == nil {
		return nil
	}
	for _, o := range s.Outcomes {
		if o.Credential == credType && o.Kind != "" && o.Kind == kind && slices.Contains(o.State, state) && slices.Contains(o.Family, a.family) {
			return o
		}
	}
	return nil
}
