// Package conformance is where a source registers its strict, vendor-typed record check: a function that takes
// one emitted JSON record and returns what disagrees with the vendor's own type (an unknown field, a value of
// the wrong type, a typed field that did not survive decoding).
//
// Checks pull in vendor SDKs, so a source keeps its check in a test-only subpackage, sources/<service>/conformance,
// which registers at init. The generator binary never links it; the source's tests, the shared spec tests and the
// evaluation harness do.
//
// Experimental: may change before v1.0.
package conformance

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

// Violation is one failed check with a human-readable detail.
type Violation struct{ Check, Detail string }

// Check is one source's registered conformance check.
type Check struct {
	Kind      string                        // event kind, for example gcp.audit
	Reference string                        // the vendor type the check decodes into, for reports
	Fn        func(line []byte) []Violation // nil result: the record conforms
}

var (
	mu     sync.Mutex
	checks = map[string]Check{}
)

// Register records c. Registering a kind twice panics.
func Register(c Check) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := checks[c.Kind]; dup {
		panic("conformance: check for " + c.Kind + " registered twice")
	}
	checks[c.Kind] = c
}

// Lookup returns the check registered for kind.
func Lookup(kind string) (Check, bool) {
	mu.Lock()
	defer mu.Unlock()
	c, ok := checks[kind]
	return c, ok
}

// Kinds lists the kinds with a registered check, sorted.
func Kinds() []string {
	mu.Lock()
	defer mu.Unlock()
	out := make([]string, 0, len(checks))
	for k := range checks {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// StrictDecode decodes b into v rejecting unknown fields, which is what turns a vendor type into a spec.
func StrictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// FirstLine returns the first line of s.
func FirstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
