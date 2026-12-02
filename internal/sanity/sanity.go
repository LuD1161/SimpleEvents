// Package sanity checks the VALUES of generated records: identifier syntax (ARNs, ids, e-mail forms), cross-field
// consistency inside one record (the account in an ARN against userIdentity.accountId, client.ipAddress against
// the first hop of request.ipChain), consistency across a run (one Workspace customer, unique insertIds) and the
// synthetic-values promise (example domains, RFC 5737 addresses, configured accounts, documentation ASNs).
//
// It complements the conformance checks (sdk/conformance, registered from sources/<service>/conformance), which
// check record SHAPES against vendor types (field names and JSON types). A record can have a perfect shape and
// still carry an IAM role ARN with a region in it, a temporary session signed with a long-term AKIA key, or a
// sign-in flagged as a proxy from the company's home network.
//
// Every rule carries an id, the source it applies to, a one-line description and the documentation page the
// pattern comes from. The rule types, the record helpers and the single-value validators are public, in
// sdk/sanity. Each service registers its rules there with sanity.Register, from sources/<service>/sanity.go.
// Cross-source rules are in cross.go and stay here.
//
// Check is the entry point: it runs every rule over a slice of generated events and returns the violations.
package sanity

import (
	"fmt"
	"sort"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// The rule types live in sdk/sanity so a source folder can own its rules.
type (
	Rule      = sanity.Rule
	Violation = sanity.Violation
	Env       = sanity.Env
	Rec       = sanity.Rec
)

// Options are the inputs of Check.
type Options struct {
	// World is the configuration the events were generated from. nil means world.Default().
	World *world.World
	// Start and End bound the run window in epoch seconds. Both zero disables the window check.
	Start, End float64
	// AllowRealValues turns off the synthetic-values rule, as --allow-real-values does for the configuration.
	AllowRealValues bool
	// Rules to run. nil means All().
	Rules []Rule
}

// NewEnv builds the rule environment for o.
func NewEnv(o Options) *Env { return sanity.NewEnv(o.World, o.Start, o.End, o.AllowRealValues) }

// All returns every rule: each registered service's rules, then the cross-source ones.
func All() []Rule { return append(sanity.Registered(), CrossRules()...) }

// Decode turns e.Record into plain JSON values.
func Decode(e *core.Ev) (*Rec, error) { return sanity.Decode(e) }

// Check runs the rules over evs. Poison records and label-only NoEvent changes are skipped: poison is broken on
// purpose, and NoEvent has no record. Violations come back in event order, then rule order.
func Check(evs []core.Ev, o Options) []Violation {
	x := NewEnv(o)
	rules := o.Rules
	if rules == nil {
		rules = All()
	}
	var recs []*Rec
	var out []Violation
	for i := range evs {
		e := &evs[i]
		if e.NoEvent || e.Label.Poison != "" {
			continue
		}
		r, err := Decode(e)
		if err != nil || r.M == nil {
			id := ""
			if e.Label.EventID != nil {
				id = *e.Label.EventID
			}
			out = append(out, Violation{Rule: "decode", EventID: id, Source: e.Source, Message: fmt.Sprintf("record is not a JSON object: %v", err)})
			continue
		}
		recs = append(recs, r)
	}
	for _, r := range recs {
		for _, rule := range rules {
			if rule.Event == nil || !applies(rule, r) {
				continue
			}
			for _, m := range rule.Event(x, r) {
				out = append(out, Violation{Rule: rule.ID, EventID: r.ID, Source: r.Ev.Source, Message: m})
			}
		}
	}
	for _, rule := range rules {
		if rule.Run == nil {
			continue
		}
		var sub []*Rec
		for _, r := range recs {
			if applies(rule, r) {
				sub = append(sub, r)
			}
		}
		out = append(out, rule.Run(x, sub)...)
	}
	return out
}

func applies(rule Rule, r *Rec) bool { return rule.Source == "*" || rule.Source == r.Ev.Source }

// ByRule groups violations by rule id.
func ByRule(vs []Violation) map[string][]Violation {
	out := map[string][]Violation{}
	for _, v := range vs {
		out[v.Rule] = append(out[v.Rule], v)
	}
	return out
}

// RuleIDs lists the ids of rules, sorted.
func RuleIDs(rules []Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.ID
	}
	sort.Strings(out)
	return out
}
