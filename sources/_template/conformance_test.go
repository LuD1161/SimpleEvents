package acme

// Conformance: every emitted record decodes into the vendor's own record type with unknown fields rejected.
// A misspelled field, an invented field or a value of the wrong JSON type fails.
//
// The reference type matters more than anything else in this folder. Prefer, in this order:
//
//  1. The vendor's official SDK type for the record (go-github's AuditEntry, the Okta SDK's LogEvent, the Google
//     API client's Activity). Then move this check into a test-only subpackage, sources/<name>/conformance, that
//     calls conformance.Register (sdk/conformance), and add its blank import to
//     sources/all/conformance/conformance.go. The evaluation harness runs registered checks too, and the vendor
//     SDK stays out of the generator binary. See sources/github/conformance.
//  2. When no SDK type exists, a local struct written field by field from the vendor's record reference, as
//     below. Link the reference on every struct.
//
// Never derive the reference type from the generator's own output, and never from a real tenant's records.
//
// TODO(vendor): replace auditRecord with the vendor's type, or rewrite it from the vendor's reference.

import (
	"encoding/json"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/conformance"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// auditRecord is the documented acme.audit record. Pointers mark fields that must be present: a nil
// pointer after decoding means the record left the field out.
// Reference: TODO(vendor) link to the record reference.
type auditRecord struct {
	ID        *string `json:"id"`
	Published *string `json:"published"`
	Action    *string `json:"action"`
	Actor     *struct {
		Type  *string `json:"type"`
		ID    *string `json:"id"`
		Email *string `json:"email"`
	} `json:"actor"`
	Target *struct {
		Type *string `json:"type"`
		ID   *string `json:"id"`
		Name *string `json:"name"`
	} `json:"target"`
	Client *struct {
		IP        *string `json:"ip"`
		UserAgent *string `json:"user_agent"`
	} `json:"client"`
	Outcome *string `json:"outcome"`
}

// check decodes one record line strictly and lists what disagrees with the reference type.
func check(line []byte) []conformance.Violation {
	var r auditRecord
	if err := conformance.StrictDecode(line, &r); err != nil {
		return []conformance.Violation{{Check: "strict_decode", Detail: err.Error()}}
	}
	if r.ID == nil || r.Published == nil || r.Action == nil || r.Outcome == nil ||
		r.Actor == nil || r.Actor.Email == nil || r.Target == nil || r.Client == nil || r.Client.IP == nil {
		return []conformance.Violation{{Check: "required_fields", Detail: "a required field is missing"}}
	}
	return nil
}

// emitted returns baseline records and every scenario's records from one seeded context.
func emitted(t *testing.T) []sdk.Ev {
	t.Helper()
	var s sdk.Source = source{}
	c := sdktest.Ctx(1)
	var out []sdk.Ev
	for i := range 500 {
		out = append(out, s.Baseline(c, testStart+float64(i)*60))
	}
	for _, sc := range s.Scenarios() {
		out = append(out, sdk.GenerateIncident(c, sc, testStart, sc.Name+"-1")...)
	}
	return out
}

func TestRecordsConformToVendorType(t *testing.T) {
	for _, e := range emitted(t) {
		line, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range check(line) {
			t.Errorf("%s %s: %s: %s", e.Label.Scenario, *e.Label.EventID, v.Check, conformance.FirstLine(v.Detail))
		}
	}
}

// The check itself rejects what it promises to: an unknown field and a value of the wrong type.
func TestConformanceCheckCatches(t *testing.T) {
	good, _ := json.Marshal(emitted(t)[0].Record)
	if v := check(good); v != nil {
		t.Fatalf("a generated record fails: %v", v)
	}
	for name, mutate := range map[string]func(m map[string]any){
		"unknown field": func(m map[string]any) { m["actorr"] = m["actor"] },
		"wrong type":    func(m map[string]any) { m["published"] = 1793491200 },
		"missing field": func(m map[string]any) { delete(m, "action") },
	} {
		var m map[string]any
		_ = json.Unmarshal(good, &m)
		mutate(m)
		bad, _ := json.Marshal(m)
		if check(bad) == nil {
			t.Errorf("%s: the check accepted %s", name, bad)
		}
	}
}
