package scenario

import (
	"fmt"
	"sort"
	"strings"
)

// The 34 stable check ids of the scenario language (design section 5). A diagnostic always carries one.
const (
	ParseSyntax = "S-PARSE-001" // syntax, unknown key or bad name
	ParseLimit  = "S-PARSE-002" // version or limit

	ResolveUnknown   = "S-RESOLVE-001" // unknown name
	ResolveDuplicate = "S-RESOLVE-002" // duplicate name or cycle
	ResolveFragment  = "S-RESOLVE-003" // fragment cycle, depth or missing input

	TypeMissing  = "S-TYPE-001" // missing required field
	TypeUnknown  = "S-TYPE-002" // unknown field, bind key or provider
	TypeValue    = "S-TYPE-003" // wrong type or value
	TypeTemplate = "S-TYPE-004" // created name without {hex:N}
	TypeCond     = "S-TYPE-005" // bad variable or condition

	MetaSummary    = "S-META-001" // summary present, class in the vocabulary
	MetaDetections = "S-META-002" // detections declared and used
	MetaVisible    = "S-META-003" // a detection sits only on a visible event
	MetaAnchor     = "S-META-004" // anchors name an action a visible event uses
	MetaClass      = "S-META-005" // the class rule, technique ids, labels.person

	TimeImpossible = "S-TIME-001" // a requirement fails for every draw
	TimeSome       = "S-TIME-002" // a requirement fails for some draws
	TimeOrder      = "S-TIME-003" // two touching events, one changes the entity, order not guaranteed
	TimeAssert     = "S-TIME-004" // an assert is not guaranteed

	StateCreate     = "S-STATE-001" // create before use
	StateDeleted    = "S-STATE-002" // no use after delete
	StateCredential = "S-STATE-003" // a success needs a live credential
	StateOutcome    = "S-STATE-004" // a declared result matches the outcome table
	StateLive       = "S-STATE-005" // no dead-credential result on a live credential
	StateLimit      = "S-STATE-006" // counted limits
	StateExpiry     = "S-STATE-007" // session expiry
	StateParent     = "S-STATE-008" // session parent
	StateOwner      = "S-STATE-009" // ownership
	StatePropagate  = "S-STATE-010" // propagation window
	StateEvidence   = "S-STATE-011" // an Assumed outcome row (a note statically, an error at plan time)
	StateTracked    = "S-STATE-012" // deletes need a tracked type
	StateAttr       = "S-STATE-013" // attribute requirement
	StateVisible    = "S-STATE-014" // visibility assertion
	StateResult     = "S-STATE-015" // result not offered
)

// CheckIDs lists every check id in order: 2 parse, 3 resolve, 5 type, 5 metadata, 4 time and 15 state.
var CheckIDs = []string{
	ParseSyntax, ParseLimit,
	ResolveUnknown, ResolveDuplicate, ResolveFragment,
	TypeMissing, TypeUnknown, TypeValue, TypeTemplate, TypeCond,
	MetaSummary, MetaDetections, MetaVisible, MetaAnchor, MetaClass,
	TimeImpossible, TimeSome, TimeOrder, TimeAssert,
	StateCreate, StateDeleted, StateCredential, StateOutcome, StateLive, StateLimit, StateExpiry, StateParent,
	StateOwner, StatePropagate, StateEvidence, StateTracked, StateAttr, StateVisible, StateResult,
}

// Severity says whether a diagnostic refuses the file.
type Severity int

const (
	// Error refuses the file.
	Error Severity = iota
	// Note informs and refuses nothing.
	Note
)

// Diagnostic is one finding, at a position in the file the author wrote (never in the expansion).
type Diagnostic struct {
	ID       string
	Severity Severity
	File     string
	Line     int
	Col      int
	Msg      string
	// Detail lines: where in the expansion (variant, iteration), the facts the checker used, and a fix.
	Detail []string
}

func (d Diagnostic) String() string {
	sev := "error"
	if d.Severity == Note {
		sev = "note"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s:%d:%d: %s[%s]: %s", d.File, d.Line, max(d.Col, 1), sev, d.ID, d.Msg)
	for _, l := range d.Detail {
		b.WriteString("\n  ")
		b.WriteString(l)
	}
	return b.String()
}

// diags collects diagnostics without duplicates: a check repeated over variants and iterations reports once.
type diags struct {
	list []Diagnostic
	seen map[string]bool
}

func (ds *diags) add(d Diagnostic) {
	if ds.seen == nil {
		ds.seen = map[string]bool{}
	}
	k := fmt.Sprintf("%s|%s|%d|%s", d.ID, d.File, d.Line, d.Msg)
	if ds.seen[k] {
		return
	}
	ds.seen[k] = true
	ds.list = append(ds.list, d)
}

func (ds *diags) errors() int {
	n := 0
	for _, d := range ds.list {
		if d.Severity == Error {
			n++
		}
	}
	return n
}

func sortDiags(l []Diagnostic) {
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].File != l[j].File {
			return l[i].File < l[j].File
		}
		if l[i].Line != l[j].Line {
			return l[i].Line < l[j].Line
		}
		return l[i].ID < l[j].ID
	})
}
