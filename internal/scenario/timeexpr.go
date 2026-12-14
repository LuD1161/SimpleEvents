package scenario

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// The time grammar, fixed by the design (section 3.1):
//
//	time   := anchor { "+" span }                  at most 4 spans
//	anchor := ref | "after_all(" ref { "," ref } ")"
//	span   := dur | dur ".." dur
//	ref    := "start" | "each" | NAME | NAME "." NAME
//	dur    := DECIMAL ("s" | "m" | "h" | "d") | NAME

const maxSpans = 4

// micro is one microsecond, the unit every time is held in.
const (
	usSecond int64 = 1_000_000
	usMinute       = 60 * usSecond
	usHour         = 60 * usMinute
	usDay          = 24 * usHour
)

// Dur is a duration literal (in microseconds) or the name of a duration variable.
type Dur struct {
	Micros int64
	Var    string
}

// Span is one term of a time expression: a fixed duration or a range drawn once per incident.
type Span struct {
	Lo, Hi Dur
	Range  bool
}

// Ref names a time: start, each, a time or event, or a dotted form (repeat.end, session.expires, use.output).
type Ref struct {
	Parts []string
}

func (r Ref) String() string { return strings.Join(r.Parts, ".") }

// TimeExpr is a parsed time expression.
type TimeExpr struct {
	pos
	Src      string
	Anchors  []Ref
	AfterAll bool
	Spans    []Span
}

// SpanExpr is a parsed gap or spread: one span.
type SpanExpr struct {
	pos
	Src  string
	Span Span
}

func (p *parser) timeExpr(s string, ps pos) *TimeExpr {
	te, err := parseTime(s)
	if err != nil {
		p.errf(ParseSyntax, ps, "time %q: %v", s, err)
		return nil
	}
	te.pos = ps
	return te
}

func (p *parser) spanExpr(s string, ps pos) *SpanExpr {
	sp, err := parseSpan(strings.TrimSpace(s))
	if err != nil {
		p.errf(ParseSyntax, ps, "duration %q: %v", s, err)
		return nil
	}
	return &SpanExpr{pos: ps, Src: s, Span: sp}
}

func parseTime(s string) (*TimeExpr, error) {
	src := s
	if strings.Contains(s, "-") {
		return nil, errors.New("times cannot subtract: anchor the earlier time on the later one instead (write a: b + 1m, not b: a - 1m)")
	}
	s = strings.TrimSpace(s)
	te := &TimeExpr{Src: src}
	var anchor string
	if rest, ok := strings.CutPrefix(s, "after_all("); ok {
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return nil, errors.New("after_all( has no closing ); inside a {flow: mapping} the comma ends the value, so quote the time: at: \"after_all(a, b) + 1m\"")
		}
		te.AfterAll = true
		for _, r := range strings.Split(rest[:end], ",") {
			ref, err := parseRef(strings.TrimSpace(r))
			if err != nil {
				return nil, err
			}
			te.Anchors = append(te.Anchors, ref)
		}
		if len(te.Anchors) < 2 {
			return nil, errors.New("after_all needs two or more refs")
		}
		s = strings.TrimSpace(rest[end+1:])
		if s != "" && !strings.HasPrefix(s, "+") {
			return nil, fmt.Errorf("expected + after after_all(...), got %q", s)
		}
	} else {
		i := strings.IndexByte(s, '+')
		if i < 0 {
			anchor, s = s, ""
		} else {
			anchor, s = strings.TrimSpace(s[:i]), s[i:]
		}
		ref, err := parseRef(anchor)
		if err != nil {
			return nil, err
		}
		te.Anchors = []Ref{ref}
	}
	if s != "" {
		parts := strings.Split(strings.TrimPrefix(s, "+"), "+")
		if len(parts) > maxSpans {
			return nil, fmt.Errorf("%d spans; at most %d are allowed", len(parts), maxSpans)
		}
		for _, part := range parts {
			sp, err := parseSpan(strings.TrimSpace(part))
			if err != nil {
				return nil, err
			}
			te.Spans = append(te.Spans, sp)
		}
	}
	return te, nil
}

func parseRef(s string) (Ref, error) {
	if s == "" {
		return Ref{}, errors.New("a time needs an anchor: start, each, a time, an event or a dotted ref")
	}
	parts := strings.Split(s, ".")
	if len(parts) > 6 {
		return Ref{}, fmt.Errorf("ref %q has too many dots", s)
	}
	for _, p := range parts {
		if !nameRe.MatchString(p) {
			return Ref{}, fmt.Errorf("ref %q: %q is not a NAME", s, p)
		}
	}
	return Ref{Parts: parts}, nil
}

func parseSpan(s string) (Span, error) {
	if lo, hi, ok := strings.Cut(s, ".."); ok {
		a, err := parseDur(strings.TrimSpace(lo))
		if err != nil {
			return Span{}, err
		}
		b, err := parseDur(strings.TrimSpace(hi))
		if err != nil {
			return Span{}, err
		}
		return Span{Lo: a, Hi: b, Range: true}, nil
	}
	d, err := parseDur(s)
	if err != nil {
		return Span{}, err
	}
	return Span{Lo: d, Hi: d}, nil
}

// parseDur reads a duration literal such as 0.5s, 10m, 1.5d, or a duration variable name.
func parseDur(s string) (Dur, error) {
	if s == "" {
		return Dur{}, errors.New("an empty duration")
	}
	if nameRe.MatchString(s) {
		if _, reserved := reservedNames[s]; reserved {
			return Dur{}, fmt.Errorf("%q is reserved and cannot name a duration", s)
		}
		return Dur{Var: s}, nil
	}
	unit := s[len(s)-1]
	var mult int64
	switch unit {
	case 's':
		mult = usSecond
	case 'm':
		mult = usMinute
	case 'h':
		mult = usHour
	case 'd':
		mult = usDay
	default:
		return Dur{}, fmt.Errorf("duration %q needs a unit: s, m, h or d", s)
	}
	num := s[:len(s)-1]
	if num == "" || strings.ContainsAny(num, "eE+-_ ") {
		return Dur{}, fmt.Errorf("duration %q is not a decimal number with a unit", s)
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || f < 0 {
		return Dur{}, fmt.Errorf("duration %q is not a decimal number with a unit", s)
	}
	return Dur{Micros: int64(f * float64(mult))}, nil
}

// fmtDur prints microseconds the way an author writes them.
func fmtDur(us int64) string {
	neg := us < 0
	if neg {
		us = -us
	}
	var s string
	switch {
	case us == 0:
		s = "0s"
	case us%usDay == 0:
		s = fmt.Sprintf("%dd", us/usDay)
	case us%usHour == 0:
		s = fmt.Sprintf("%dh", us/usHour)
	case us%usMinute == 0:
		s = fmt.Sprintf("%dm", us/usMinute)
	case us%usSecond == 0:
		s = fmt.Sprintf("%ds", us/usSecond)
	default:
		s = strconv.FormatFloat(float64(us)/float64(usSecond), 'f', -1, 64) + "s"
	}
	if neg {
		return "-" + s
	}
	return s
}

// CondKind tells the five condition shapes apart.
type CondKind int

const (
	condVar CondKind = iota
	condIs
	condAttr
	condItem
	condIndex
	condNot
	condAll
	condAny
)

// Cond is one when condition. It has five shapes and no expression syntax.
type Cond struct {
	pos
	Kind   CondKind
	Var    string
	Is     *yaml.Node
	Entity string
	Attr   string
	Item   string
	In     string
	Min    *int
	Max    *int
	Sub    []*Cond
}

// key renders a condition as a canonical string, so two guards can be compared for sameness.
func (c *Cond) key() string {
	if c == nil {
		return ""
	}
	switch c.Kind {
	case condVar:
		return c.Var
	case condIs:
		return "var:" + c.Var + "=" + c.Is.Value
	case condAttr:
		return "attr:" + c.Entity + "." + c.Attr + "=" + c.Is.Value
	case condItem:
		return "item:" + c.Item + " in " + c.In
	case condIndex:
		return fmt.Sprintf("index:%v-%v", deref(c.Min), deref(c.Max))
	case condNot:
		return "not(" + c.Sub[0].key() + ")"
	}
	parts := make([]string, len(c.Sub))
	for i, s := range c.Sub {
		parts[i] = s.key()
	}
	op := "all"
	if c.Kind == condAny {
		op = "any"
	}
	return op + "(" + strings.Join(parts, ",") + ")"
}

func deref(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// conjuncts splits a condition into the parts that must all hold.
func (c *Cond) conjuncts() []string {
	if c == nil {
		return nil
	}
	if c.Kind == condAll {
		var out []string
		for _, s := range c.Sub {
			out = append(out, s.conjuncts()...)
		}
		return out
	}
	return []string{c.key()}
}

const maxCondDepth = 3

// parseCond reads a when condition. A bad shape is S-TYPE-005.
func (p *parser) parseCond(n *yaml.Node, depth int) *Cond {
	c := &Cond{pos: at(n)}
	if depth > maxCondDepth+1 {
		p.errf(TypeCond, at(n), "condition nests deeper than %d levels of not, all and any", maxCondDepth)
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		c.Kind, c.Var = condVar, n.Value
		return c
	}
	if n.Kind != yaml.MappingNode {
		p.errf(TypeCond, at(n), "a condition is a bool variable or a mapping, got %s", kindOf(n))
		return nil
	}
	keys := map[string]*yaml.Node{}
	var order []string
	for i := 0; i+1 < len(n.Content); i += 2 {
		keys[n.Content[i].Value] = n.Content[i+1]
		order = append(order, n.Content[i].Value)
	}
	has := func(ks ...string) bool {
		if len(keys) != len(ks) {
			return false
		}
		for _, k := range ks {
			if keys[k] == nil {
				return false
			}
		}
		return true
	}
	switch {
	case has("var", "is"):
		c.Kind, c.Var, c.Is = condIs, keys["var"].Value, keys["is"]
	case has("entity", "attr", "is"):
		c.Kind, c.Entity, c.Attr, c.Is = condAttr, keys["entity"].Value, keys["attr"].Value, keys["is"]
	case has("item", "in"):
		c.Kind, c.Item, c.In = condItem, keys["item"].Value, keys["in"].Value
	case has("index"):
		c.Kind = condIndex
		ix := keys["index"]
		if ix.Kind == yaml.ScalarNode {
			v, err := strconv.Atoi(ix.Value)
			if err != nil {
				p.errf(TypeCond, at(ix), "index: expected a whole number or {min, max}, got %q", ix.Value)
				return nil
			}
			c.Min, c.Max = &v, &v
		} else {
			for _, e := range p.mapping(ix, "index", []string{"min", "max"}) {
				v, err := strconv.Atoi(e.v.Value)
				if err != nil {
					p.errf(TypeCond, at(e.v), "index.%s: expected a whole number, got %q", e.key, e.v.Value)
					return nil
				}
				if e.key == "min" {
					c.Min = &v
				} else {
					c.Max = &v
				}
			}
		}
	case has("not"):
		c.Kind = condNot
		s := p.parseCond(keys["not"], depth+1)
		if s == nil {
			return nil
		}
		c.Sub = []*Cond{s}
	case has("all"), has("any"):
		c.Kind = condAll
		k := "all"
		if keys["any"] != nil {
			c.Kind, k = condAny, "any"
		}
		l := keys[k]
		if l.Kind != yaml.SequenceNode || len(l.Content) == 0 {
			p.errf(TypeCond, at(l), "%s: expected a non-empty list of conditions", k)
			return nil
		}
		for _, x := range l.Content {
			s := p.parseCond(x, depth+1)
			if s == nil {
				return nil
			}
			c.Sub = append(c.Sub, s)
		}
	default:
		p.errf(TypeCond, at(n), "unknown condition shape with keys %v: use a bool variable, {var, is}, {entity, attr, is}, {item, in}, {index}, {not}, {all} or {any}", order)
		return nil
	}
	return c
}
