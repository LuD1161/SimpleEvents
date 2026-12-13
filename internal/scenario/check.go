// Package scenario is the static checker of the scenario language: a scenario is a YAML file that lists events
// (who does what, to which entity, when), and the checker proves it valid for every seed, variable value and
// branch before anything is rendered. What "valid" means is data: the provider schemas in sources/<name>/schema.
//
// The checker runs its phases in order, each only if the one before passed: parse, resolve, type, expand,
// metadata, time and state. Every diagnostic carries one of 34 stable ids and a file:line in the file the author
// wrote. Plan-time checks, which need the seed, the window or the world, run later through the Plan interface.
package scenario

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	yaml "go.yaml.in/yaml/v3"
)

// Limits on the expanded file (design section 3.7). Over a limit the file is refused with S-PARSE-002.
const (
	maxFileBytes      = 256 << 10
	maxEvents         = 1024
	maxEntities       = 256
	maxIterations     = 256
	maxVariants       = 64
	maxEventsChecked  = 200_000
	minHexDigits      = 4
	maxHexDigits      = 16
	languageVersion   = 1
	defaultFragSuffix = ".fragment.yaml"
)

// Options tunes one check.
type Options struct {
	// ReadFragment reads a fragment by name. Nil looks for <name>.fragment.yaml beside the scenario file.
	ReadFragment FragmentReader
}

// Result is the outcome of one check.
type Result struct {
	Name        string
	Fragment    bool
	Diagnostics []Diagnostic
	// MaxSpan is the upper bound of the last event over all variants and counts; MinScale the smallest squeeze
	// at which every gap still holds; MinWindow the shortest window the file fits in.
	MaxSpan   time.Duration
	MinScale  float64
	MinWindow time.Duration
	// Preconditions are the facts a bind must meet at plan time, derived from what the file needs.
	Preconditions []string
	Telemetry     Telemetry
	prog          *program
}

// Errors counts the diagnostics that refuse the file.
func (r *Result) Errors() int {
	n := 0
	for _, d := range r.Diagnostics {
		if d.Severity == Error {
			n++
		}
	}
	return n
}

// OK reports whether the file passed the static checker.
func (r *Result) OK() bool { return r.Errors() == 0 }

type fileInfo struct {
	path string
	src  []byte
}

type evRef struct {
	it  *Item
	sc  *scope
	sym *symbol
}

// checker holds the state of one check.
type checker struct {
	reg  *Registry
	v    *view
	ds   *diags
	opts Options
	main *File

	fragSrc       map[string]*fileInfo
	crefs         map[*Cond]*entRef
	inRefs        map[*Cond]*entRef
	files         []fileInfo
	readFragment  func(name string) (string, []byte, error)
	top           *scope
	events        []evRef
	repeats       []*symbol
	uses          []*useInst
	formedOutside map[*symbol]bool
	prevUsers     map[*symbol]bool

	// resolved references, filled by the resolve phase and read by the later ones
	trefs    map[*TimeExpr][]*timeTarget
	erefs    map[*yaml.Node]*entRef
	actions  map[*Item]*Action
	timeDeps map[*symbol][]*symbol

	tele Telemetry
}

func (c *checker) errf(id, file string, p pos, format string, a ...any) {
	c.ds.add(Diagnostic{ID: id, File: file, Line: p.line, Col: p.col, Msg: fmt.Sprintf(format, a...)})
}

func (c *checker) notef(id, file string, p pos, format string, a ...any) {
	c.ds.add(Diagnostic{ID: id, Severity: Note, File: file, Line: p.line, Col: p.col, Msg: fmt.Sprintf(format, a...)})
}

// CheckFile reads and checks one scenario file.
func CheckFile(reg *Registry, path string, opts Options) (*Result, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Check(reg, path, src, opts), nil
}

// Check runs the static checker over one scenario (or fragment) file.
func Check(reg *Registry, path string, src []byte, opts Options) *Result {
	c := &checker{reg: reg, ds: &diags{}, opts: opts, fragSrc: map[string]*fileInfo{}, crefs: map[*Cond]*entRef{}, inRefs: map[*Cond]*entRef{}, formedOutside: map[*symbol]bool{}, prevUsers: map[*symbol]bool{},
		trefs: map[*TimeExpr][]*timeTarget{}, erefs: map[*yaml.Node]*entRef{}, actions: map[*Item]*Action{},
		timeDeps: map[*symbol][]*symbol{}}
	c.readFragment = opts.ReadFragment
	if c.readFragment == nil {
		dir := filepath.Dir(path)
		c.readFragment = func(name string) (string, []byte, error) {
			p := filepath.Join(dir, name+defaultFragSuffix)
			b, err := os.ReadFile(p)
			return p, b, err
		}
	}
	c.files = append(c.files, fileInfo{path: path, src: src})
	res := &Result{}
	started := time.Now()
	c.run(path, src, res)
	c.tele.Phases.Total = time.Since(started)
	sortDiags(c.ds.list)
	res.Diagnostics = c.ds.list
	for _, f := range c.files {
		sum := sha256.Sum256(f.src)
		c.tele.Files = append(c.tele.Files, FileDigest{Path: f.path, SHA256: hex.EncodeToString(sum[:]), Bytes: len(f.src)})
	}
	c.tele.Diagnostics = map[string]int{}
	for _, d := range res.Diagnostics {
		c.tele.Diagnostics[d.ID]++
	}
	c.tele.MaxSpanSeconds = res.MaxSpan.Seconds()
	c.tele.MinScale = res.MinScale
	res.Telemetry = c.tele
	return res
}

// phase runs one phase, timing it, and reports whether the checker may go on.
func (c *checker) phase(d *time.Duration, f func()) bool {
	t := time.Now()
	f()
	*d += time.Since(t)
	return c.ds.errors() == 0
}

func (c *checker) run(path string, src []byte, res *Result) {
	ph := &c.tele.Phases
	var f *File
	if !c.phase(&ph.Parse, func() {
		if len(src) > maxFileBytes {
			c.errf(ParseLimit, path, pos{1, 1}, "the file is %d bytes; the limit is %d (256 KiB)", len(src), maxFileBytes)
			return
		}
		f = parseFile(path, src, c.ds)
		if f == nil {
			return
		}
		c.main = f
		res.Name, res.Fragment = f.Name, f.Fragment
		c.checkVersions(f)
	}) {
		return
	}
	if f.Fragment {
		// A fragment alone is checked for shape when it is used; on its own, only parsing applies.
		c.notef(ParseSyntax, path, f.NamePos, "fragment %q parsed; it is checked in full where a scenario uses it", f.Name)
		return
	}
	refs := map[string]int{}
	for _, s := range f.Schema {
		refs[s.Provider] = s.Version
	}
	c.v = c.reg.view(refs)
	c.tele.FilesCompiled = 1
	if !c.phase(&ph.Resolve, func() { c.resolve(f) }) {
		return
	}
	c.tele.Fragments = len(c.uses)
	if !c.phase(&ph.Type, func() { c.typecheck(f) }) {
		return
	}
	var progs []*program
	if !c.phase(&ph.Expand, func() { progs = c.expandAll(f) }) {
		return
	}
	if !c.phase(&ph.Meta, func() { c.metaStatic(f) }) {
		return
	}
	if !c.phase(&ph.Time, func() {
		for _, p := range progs {
			c.timeCheck(p)
		}
	}) {
		return
	}
	if !c.phase(&ph.State, func() {
		for _, p := range progs {
			c.stateCheck(p)
		}
	}) {
		return
	}
	c.phase(&ph.Meta, func() { c.metaVariants(f, progs) })
	c.summarize(progs, res)
}

// checkVersions checks language and schema versions: an unknown provider is S-TYPE-002, an unknown version of a
// known provider S-PARSE-002.
func (c *checker) checkVersions(f *File) {
	if f.Language != languageVersion && f.LanguagePos.line != 0 {
		c.errf(ParseLimit, f.Path, f.LanguagePos, "language %d is not supported; this checker reads language %d", f.Language, languageVersion)
	}
	if f.Fragment {
		return
	}
	if len(f.Schema) == 0 && f.SchemaPos.line == 0 {
		c.errf(TypeMissing, f.Path, f.top, "schema: missing; name the providers the file uses, such as schema: {aws: 1}")
	}
	for _, s := range f.Schema {
		switch {
		case s.Provider == "core":
			c.errf(TypeUnknown, f.Path, s.pos, "core is built in; do not list it under schema")
		case !c.reg.hasProvider(s.Provider):
			var known []string
			for _, p := range c.reg.Providers() {
				known = append(known, p)
			}
			c.errf(TypeUnknown, f.Path, s.pos, "unknown provider %q; known: %v", s.Provider, known)
		case c.reg.Schema(s.Provider, s.Version) == nil:
			c.errf(ParseLimit, f.Path, s.pos, "%s schema version %d does not exist", s.Provider, s.Version)
		}
	}
}

func (c *checker) summarize(progs []*program, res *Result) {
	var maxSpan int64
	scale := 0.0
	pre := map[string]bool{}
	for _, p := range progs {
		maxSpan = max(maxSpan, p.maxSpan)
		scale = max(scale, p.minScale)
		for _, s := range p.preconds {
			pre[s] = true
		}
	}
	res.MaxSpan = time.Duration(maxSpan) * time.Microsecond
	res.MinScale = scale
	res.MinWindow = time.Duration(float64(maxSpan)*max(scale, 0)) * time.Microsecond
	for s := range pre {
		res.Preconditions = append(res.Preconditions, s)
	}
	sort.Strings(res.Preconditions)
	if len(progs) > 0 {
		res.prog = progs[len(progs)-1]
	}
}

// ---- the resolve phase ----

func (c *checker) resolve(f *File) {
	c.top = newScope(nil, f.Path)
	c.declareBody(c.top, f.Vars, f.Entities, f.Times, f.Events)
	c.resolveScope(c.top, f.Vars, f.Entities, f.Times, f.Events, f.Asserts)
	for _, u := range c.uses {
		if u.frag == nil {
			continue
		}
		c.resolveScope(u.sc, u.frag.Vars, u.frag.Entities, u.frag.Times, u.frag.Events, u.frag.Asserts)
		for _, a := range u.args {
			c.resolveArg(u, a)
		}
	}
	if l := f.Labels; l != nil {
		for _, p := range l.Person {
			if ref := c.resolveEntityText(c.top, p.Name, p.pos); ref != nil && c.refType(ref) != "person" {
				c.errf(TypeValue, f.Path, p.pos, "labels.person names %q, which is not a person", p.Name)
			}
		}
	}
	c.checkCycles()
}

func (c *checker) isPersonSym(s *symbol) bool {
	return s.kind == symEntity && s.ent.Type == "person"
}

func (c *checker) resolveArg(u *useInst, a *useArg) {
	in := c.inputOf(u, a.key)
	if in == nil {
		return
	}
	switch in.Type {
	case "time":
		s, ok := scalar(a.node)
		if !ok {
			c.errf(TypeValue, a.sc.file, a.pos, "input %q is a time; give a time expression", a.key)
			return
		}
		p := &parser{file: a.sc.file, ds: c.ds}
		te := p.timeExpr(s, at(a.node))
		if te == nil {
			return
		}
		a.te = te
		c.resolveTime(a.sc, te, a.sc.enclosingRepeat(), u.sym.guardKeys(), "input "+a.key)
	}
}

func (c *checker) inputOf(u *useInst, name string) *Input {
	for _, in := range u.frag.Inputs {
		if in.Name == name {
			return in
		}
	}
	return nil
}

func scalar(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", false
	}
	return n.Value, true
}

func (c *checker) resolveScope(sc *scope, vars []*VarDecl, ents []*EntityDecl, times []*TimeDecl, items []*Item, asserts []*Assert) {
	for _, v := range vars {
		c.resolveVar(sc, v)
	}
	for _, e := range ents {
		c.resolveEntity(sc, e)
	}
	for _, t := range times {
		c.resolveTime(sc, t.Expr, nil, nil, "time "+t.Name)
	}
	for _, a := range asserts {
		c.resolveTime(sc, a.From, nil, nil, "assertion")
		c.resolveTime(sc, a.To, nil, nil, "assertion")
	}
	c.resolveItems(sc, items)
}

func (c *checker) resolveVar(sc *scope, v *VarDecl) {}

func (c *checker) resolveEntity(sc *scope, e *EntityDecl) {
	if e.From != "" {
		if ref := c.resolveEntityText(sc, e.From, e.PickPos); ref != nil {
			c.erefs[e.node] = ref
		}
	}
	t := c.v.types[e.Type]
	for _, b := range e.Bind {
		if t == nil {
			continue
		}
		f := t.BindKeys[b.Key]
		if f == nil || !c.entityTyped(f) {
			continue
		}
		if s, ok := scalar(b.Val); ok {
			if ref := c.resolveEntityText(sc, s, at(b.Val)); ref != nil {
				c.erefs[b.Val] = ref
			}
		}
	}
	if e.Set != nil && e.Set.Kind == yaml.ScalarNode {
		if _, err := atoiStrict(e.Set.Value); err != nil {
			c.resolveName(sc, e.Set.Value, at(e.Set), "set size")
		}
	}
}

// entityTyped reports whether a field holds an entity.
func (c *checker) entityTyped(f *Field) bool {
	if f.Type == "any" {
		return true
	}
	_, ok := c.v.types[f.Type]
	return ok
}

func (c *checker) resolveTime(sc *scope, te *TimeExpr, each *scope, guards []string, what string) {
	if te == nil {
		return
	}
	var out []*timeTarget
	for _, r := range te.Anchors {
		out = append(out, c.resolveRef(sc, r, te.pos, each, guards, what))
	}
	for _, sp := range te.Spans {
		for _, d := range []Dur{sp.Lo, sp.Hi} {
			if d.Var != "" {
				c.resolveDurVar(sc, d.Var, te.pos)
			}
		}
	}
	c.trefs[te] = out
}

func (c *checker) resolveDurVar(sc *scope, name string, p pos) *symbol {
	s := c.resolveName(sc, name, p, "duration variable")
	if s == nil {
		return nil
	}
	ok := (s.kind == symVar && s.v.Type == "duration") || (s.kind == symInput && s.in.Type == "duration")
	if !ok {
		c.errf(TypeValue, sc.file, p, "%q is used as a duration but is a %s", name, describeSym(s))
		return nil
	}
	return s
}

func describeSym(s *symbol) string {
	switch s.kind {
	case symVar:
		return s.v.Type + " variable"
	case symEntity:
		if s.ent.Pick != 0 {
			return "pick"
		}
		return s.ent.Type
	case symInput:
		return s.in.Type + " input"
	}
	return symKindName[s.kind]
}

func (c *checker) resolveItems(sc *scope, items []*Item) {
	for _, it := range items {
		switch it.Kind {
		case itemEvent:
			s := sc.syms[it.ID]
			var g []string
			if s != nil {
				g = s.guardKeys()
			}
			c.resolveTime(sc, it.At, sc.enclosingRepeat(), g, "event "+it.ID)
			c.resolveCond(sc, it.When)
			c.resolveEventRefs(sc, it)
		case itemRepeat:
			s := sc.syms[it.Name]
			if s == nil || s.body == nil {
				continue
			}
			g := s.guardKeys()
			outer := sc.enclosingRepeat()
			c.resolveTime(sc, it.First, outer, g, "repeat "+it.Name)
			if it.Gap != nil && it.Gap.Span.Lo.Var != "" {
				c.resolveDurVar(sc, it.Gap.Span.Lo.Var, it.Gap.pos)
			}
			c.resolveCond(sc, it.When)
			if it.Count != nil {
				if _, err := atoiStrict(it.Count.Value); err != nil && it.Count.Kind == yaml.ScalarNode {
					c.resolveName(sc, it.Count.Value, at(it.Count), "count")
				}
			}
			if it.ForEach != nil && it.ForEach.Kind == yaml.ScalarNode {
				if ref := c.resolveEntityText(sc, it.ForEach.Value, at(it.ForEach)); ref != nil {
					c.erefs[it.ForEach] = ref
				}
			}
			for _, v := range it.Vars {
				c.resolveVar(s.body, v)
			}
			for _, e := range it.Entities {
				c.resolveEntity(s.body, e)
			}
			c.resolveItems(s.body, it.Body)
		case itemUse:
			c.resolveCond(sc, it.When)
		}
	}
}

func (c *checker) resolveCond(sc *scope, cd *Cond) {
	if cd == nil {
		return
	}
	switch cd.Kind {
	case condVar, condIs:
		c.resolveName(sc, cd.Var, cd.pos, "variable")
	case condAttr:
		if ref := c.resolveEntityText(sc, cd.Entity, cd.pos); ref != nil {
			c.crefs[cd] = ref
		}
	case condItem:
		if ref := c.resolveEntityText(sc, cd.Item, cd.pos); ref != nil {
			c.crefs[cd] = ref
		}
		if ref := c.resolveEntityText(sc, cd.In, cd.pos); ref != nil {
			c.inRefs[cd] = ref
		}
	case condNot, condAll, condAny:
		for _, s := range cd.Sub {
			c.resolveCond(sc, s)
		}
	}
}

// resolveEventRefs resolves the names an event's entity fields hold: actor, credential, caller and the action's
// entity-typed fields.
func (c *checker) resolveEventRefs(sc *scope, it *Item) {
	a := c.v.actions[it.Do]
	c.actions[it] = a
	res := func(n *yaml.Node) {
		if n == nil {
			return
		}
		switch n.Kind {
		case yaml.ScalarNode:
			if ref := c.resolveEntityText(sc, n.Value, at(n)); ref != nil {
				c.erefs[n] = ref
			}
		case yaml.MappingNode:
			if v, ok := lookup(n, "prev"); ok {
				if ref := c.resolveEntityText(sc, v.Value, at(v)); ref != nil {
					c.erefs[n] = ref
				}
			}
			if v, ok := lookup(n, "one_of"); ok && v.Kind == yaml.SequenceNode {
				for _, x := range v.Content {
					if ref := c.resolveEntityText(sc, x.Value, at(x)); ref != nil {
						c.erefs[x] = ref
					}
				}
			}
			if v, ok := lookup(n, "resource"); ok {
				if ref := c.resolveEntityText(sc, v.Value, at(v)); ref != nil {
					c.erefs[v] = ref
				}
			}
		}
	}
	res(it.Actor)
	res(it.Common["credential"])
	res(it.Common["caller"])
	if a == nil {
		return
	}
	for _, fv := range it.Fields {
		f := a.Fields[fv.Key]
		if f == nil {
			f = a.Creates[fv.Key]
		}
		if f != nil && c.entityTyped(f) {
			res(fv.Val)
		}
	}
}

// ---- cycles among times ----

// checkCycles finds a cycle among named times, events and repeats: a time that depends on itself.
func (c *checker) checkCycles() {
	const (
		white = iota
		grey
		black
	)
	color := map[*symbol]int{}
	var stack []*symbol
	var visit func(s *symbol) bool
	visit = func(s *symbol) bool {
		switch color[s] {
		case grey:
			var names []string
			start := 0
			for i, x := range stack {
				if x == s {
					start = i
				}
			}
			for _, x := range stack[start:] {
				names = append(names, x.name)
			}
			names = append(names, s.name)
			c.errf(ResolveDuplicate, s.file, s.pos, "times form a cycle: %v", names)
			return false
		case black:
			return true
		}
		color[s] = grey
		stack = append(stack, s)
		for _, d := range c.depsOf(s) {
			if !visit(d) {
				return false
			}
		}
		stack = stack[:len(stack)-1]
		color[s] = black
		return true
	}
	var all []*symbol
	for _, sc := range c.allScopes() {
		for _, s := range sc.syms {
			if s.kind == symTime || s.kind == symEvent || s.kind == symRepeat {
				all = append(all, s)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].file != all[j].file {
			return all[i].file < all[j].file
		}
		return all[i].pos.line < all[j].pos.line
	})
	for _, s := range all {
		if !visit(s) {
			return
		}
	}
}

func (c *checker) allScopes() []*scope {
	out := []*scope{c.top}
	for _, r := range c.repeats {
		out = append(out, r.body)
	}
	for _, u := range c.uses {
		out = append(out, u.sc)
	}
	return out
}

// depsOf lists the symbols a time-like symbol's value depends on.
func (c *checker) depsOf(s *symbol) []*symbol {
	var out []*symbol
	fromExpr := func(te *TimeExpr) {
		for _, t := range c.trefs[te] {
			if t == nil {
				continue
			}
			if t.sym != nil && (t.kind == "time" || t.kind == "event" || t.kind == "first" || t.kind == "last" || t.kind == "end") {
				out = append(out, t.sym)
			}
			if t.kind == "input" && t.sym.arg != nil && t.sym.arg.te != nil {
				for _, x := range c.trefs[t.sym.arg.te] {
					if x != nil && x.sym != nil {
						out = append(out, x.sym)
					}
				}
			}
			if t.kind == "expires" {
				if m := c.minterOf(t.sym); m != nil {
					out = append(out, m)
				}
			}
		}
	}
	switch s.kind {
	case symTime:
		fromExpr(s.t.Expr)
	case symEvent:
		fromExpr(s.it.At)
		if r := s.sc.repSym; r != nil {
			fromExpr(r.it.First)
		}
	case symRepeat:
		fromExpr(s.it.First)
		if s.body != nil {
			for _, x := range s.body.syms {
				if x.kind == symEvent || x.kind == symRepeat {
					out = append(out, x)
				}
			}
		}
	}
	return out
}

// minterOf finds the event that mints a session entity.
func (c *checker) minterOf(s *symbol) *symbol {
	for _, e := range c.events {
		a := c.v.actions[e.it.Do]
		if a == nil || a.Mints == nil {
			continue
		}
		for _, fv := range e.it.Fields {
			if fv.Key == a.Mints.Session {
				if ref := c.erefs[fv.Val]; ref != nil && ref.sym == s {
					return e.sym
				}
			}
		}
	}
	return nil
}
