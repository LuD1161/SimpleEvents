// Package speccheck holds the strict, vendor-typed conformance checks for the sources whose record shape is
// defined by a Go type or protobuf message: GitHub, Google Workspace, Okta and GCP. Each check takes one
// emitted JSON record and returns what disagrees with the vendor type: an unknown field, a value of the wrong
// type, or a typed field that did not survive decoding. AWS is checked against the corpus in
// internal/sources/aws, which needs the corpus files rather than a vendor type.
//
// Two callers use it so the allow-lists live in exactly one place: every source package runs the check over
// its baseline and scenario records in normal CI (TestSpecConformance), and the evaluation harness in
// eval/accuracy runs the same check over whole generated data sets.
//
// Every allow-list entry is path-aware (it names where the field may appear, not just its name), carries a
// comment, and cites the documentation that defines the field. An entry is never added to make a test pass.
package speccheck

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Violation is one failed check with a human-readable detail.
type Violation struct{ Check, Detail string }

// strictDecode decodes b into v rejecting unknown fields, which is what turns a vendor type into a spec.
func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
