package okta

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// The realism test: what this source emits, compared with real Okta System Log records captured from a dedicated
// developer org (testdata/real/records.json; values scrubbed to synthetic ones, shapes and enumerations kept; see
// testdata/real/README.md). For every event type both sides have, it compares
//
//   - structure: the set of JSON key paths, each with its JSON kinds (string, number, bool, object, array, null).
//     Array elements are "[]"; target elements are keyed by their type, "target[User]", because Okta's targets of
//     different types carry different keys;
//   - enumerations: the sets of values of realismEnums.
//
// Every difference found today is listed in realismKnown with what real records show and what the source emits.
// The test fails on a difference that is not listed (new drift) and on a listed one that no longer occurs (a gap
// was closed: remove its entry). The list is therefore the current record of how far the generator is from real
// records, by event type.
//
// One capture is a sample: a value real records show that the source never emits is a gap; a value the source
// emits that the sample lacks (a failure outcome, another reason) is listed too, but is not by itself wrong.

// realismEnums are the paths whose value sets are compared. targetTypes is the ordered list of target types of a
// record, joined with commas.
var realismEnums = []string{
	"outcome.result", "outcome.reason", "severity", "actor.type", "targetTypes", "legacyEventType", "displayMessage",
	"transaction.type", "authenticationContext.credentialType", "authenticationContext.authenticationProvider",
	"authenticationContext.credentialProvider", "authenticationContext.authenticationStep", "client.device",
	"client.zone", "client.userAgent.browser", "version",
}

// realismOverlap are the event types both the capture and the source have. Pinned so that a newly generated type
// that the capture also has, or a type the source stops emitting, shows up here first.
var realismOverlap = []string{
	"app.oauth2.token.grant.access_token", "app.oauth2.token.grant.refresh_token", "application.user_membership.remove",
	"group.user_membership.add", "policy.evaluate_sign_on", "system.push.send_factor_verify_push",
	"user.account.privilege.grant", "user.account.privilege.revoke", "user.authentication.auth_via_mfa",
	"user.authentication.sso", "user.lifecycle.activate", "user.lifecycle.create",
	"user.lifecycle.deactivate", "user.lifecycle.delete.initiated", "user.mfa.factor.activate",
	"user.mfa.factor.reset_all", "user.session.end", "user.session.start",
}

// realismDiff is one difference for one event type. Check is "missing" (real records have the path, the source
// never emits it), "extra" (the source emits a path real records lack), "kind" (both have the path with different
// JSON kinds) or "value" (an enumeration's value sets differ). Real and Generated are what each side shows.
type realismDiff struct {
	Type, Check, Path, Real, Generated string
}

func (d realismDiff) String() string {
	return fmt.Sprintf("{%q, %q, %q, %q, %q},", d.Type, d.Check, d.Path, d.Real, d.Generated)
}

func loadRealRecords(t *testing.T) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "real", "records.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatal(err)
	}
	return recs
}

// realismFacts are the key paths (with kinds) and enumeration values of a set of records of one event type.
type realismFacts struct {
	kinds map[string]map[string]bool
	enums map[string]map[string]bool
}

func newRealismFacts() *realismFacts {
	return &realismFacts{kinds: map[string]map[string]bool{}, enums: map[string]map[string]bool{}}
}

func addTo(m map[string]map[string]bool, k, v string) {
	if m[k] == nil {
		m[k] = map[string]bool{}
	}
	m[k][v] = true
}

func (f *realismFacts) walk(path string, v any) {
	if path != "" {
		addTo(f.kinds, path, valueKind(v))
	}
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			f.walk(strings.TrimPrefix(path+"."+k, "."), c)
		}
	case []any:
		for _, c := range x {
			el := path + "[]"
			if m, ok := c.(map[string]any); ok && path == "target" {
				el = fmt.Sprintf("target[%v]", m["type"])
			}
			f.walk(el, c)
		}
	}
}

func (f *realismFacts) add(rec map[string]any) {
	f.walk("", rec)
	for _, p := range realismEnums {
		var v any
		if p == "targetTypes" {
			var ts []string
			ta, _ := rec["target"].([]any)
			for _, x := range ta {
				m, _ := x.(map[string]any)
				ts = append(ts, fmt.Sprint(m["type"]))
			}
			v = strings.Join(ts, ",")
		} else {
			v = at(rec, p)
		}
		if v == nil {
			addTo(f.enums, p, "null")
		} else {
			addTo(f.enums, p, fmt.Sprint(v))
		}
	}
}

func setString(s map[string]bool) string {
	if len(s) == 0 {
		return "absent"
	}
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, " | ")
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// parents are the ancestor paths of p, nearest first: "a.b[x].c" has "a.b[x]" and "a".
func parents(p string) []string {
	var out []string
	for {
		i := strings.LastIndexAny(p, ".[")
		if i <= 0 {
			return out
		}
		p = p[:i]
		out = append(out, p)
	}
}

// holds reports whether kinds (of a path on one side) can hold child keys: an object or an array.
func holds(kinds map[string]bool) bool { return kinds["object"] || kinds["array"] }

// realismDiffs compares real and generated facts of one event type. A path missing on one side is reported once,
// at the shallowest level: the keys below a missing object (or below one that is null on that side) are not
// reported again.
func realismDiffs(typ string, real, gen *realismFacts) []realismDiff {
	var out []realismDiff
	paths := map[string]bool{}
	for p := range real.kinds {
		paths[p] = true
	}
	for p := range gen.kinds {
		paths[p] = true
	}
	under := func(p string, side map[string]map[string]bool) bool {
		for _, a := range parents(p) {
			if !holds(side[a]) {
				return true
			}
		}
		return false
	}
	for p := range paths {
		r, g := real.kinds[p], gen.kinds[p]
		if (g == nil && under(p, gen.kinds)) || (r == nil && under(p, real.kinds)) {
			continue
		}
		switch {
		case g == nil:
			out = append(out, realismDiff{typ, "missing", p, setString(r), "absent"})
		case r == nil:
			out = append(out, realismDiff{typ, "extra", p, "absent", setString(g)})
		case !sameSet(r, g) && !slices.Contains(realismEnums, p): // an enumeration's value diff says it already
			out = append(out, realismDiff{typ, "kind", p, setString(r), setString(g)})
		}
	}
	for _, p := range realismEnums {
		if r, g := real.enums[p], gen.enums[p]; !sameSet(r, g) {
			out = append(out, realismDiff{typ, "value", p, setString(r), setString(g)})
		}
	}
	return out
}

// realismGenerated is a broad sample of what the source emits (shapeEmitted: two weeks of baseline under two seeds,
// every scenario and story half, the lookalike sequences, every scenario-file action), lowered to JSON and back so
// both sides hold the same Go types.
func realismGenerated(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range shapeEmitted(t) {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestRealismAgainstCapturedRecords(t *testing.T) {
	realF, genF := map[string]*realismFacts{}, map[string]*realismFacts{}
	for _, r := range loadRealRecords(t) {
		typ, _ := r["eventType"].(string)
		if realF[typ] == nil {
			realF[typ] = newRealismFacts()
		}
		realF[typ].add(r)
	}
	for _, r := range realismGenerated(t) {
		typ, _ := r["eventType"].(string)
		if genF[typ] == nil {
			genF[typ] = newRealismFacts()
		}
		genF[typ].add(r)
	}
	var overlap []string
	for typ := range genF {
		if realF[typ] != nil {
			overlap = append(overlap, typ)
		}
	}
	sort.Strings(overlap)
	if !slices.Equal(overlap, realismOverlap) {
		t.Fatalf("event types both captured and generated changed:\n got %q\nwant %q", overlap, realismOverlap)
	}

	known := map[realismDiff]bool{}
	for _, d := range realismKnown {
		if known[d.realismDiff] {
			t.Errorf("realismKnown lists %v twice", d.realismDiff)
		}
		known[d.realismDiff] = true
	}
	var found []realismDiff
	for _, typ := range overlap {
		found = append(found, realismDiffs(typ, realF[typ], genF[typ])...)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].String() < found[j].String() })
	var fresh []string
	seen := map[realismDiff]bool{}
	for _, d := range found {
		seen[d] = true
		if !known[d] {
			fresh = append(fresh, d.String())
		}
	}
	if len(fresh) > 0 {
		t.Errorf("%d difference(s) from the captured records are new; fix the generator, or list them in "+
			"realismKnown if they are understood:\n%s", len(fresh), strings.Join(fresh, "\n"))
	}
	for _, d := range realismKnown {
		if !seen[d.realismDiff] {
			t.Errorf("realismKnown entry no longer occurs (the gap is closed or changed; remove or update it): %v", d.realismDiff)
		}
	}
}

// TestRealismKnownHygiene keeps the realismKnown allowlist honest. Every accepted gap must name a reason in
// reasonCatalog, and every reason carries a reviewed size (Count), a first-seen date, an explanation, and a
// review date. The Count is the growth gate: a reason's actual number of referencing rows must equal its
// declared Count, and the Counts must sum to the total number of rows. So a new row cannot slip in by reusing
// an existing broad reason — its reason's Count has to be bumped too, which is a reviewed catalog edit — and a
// new reason brings its own reviewed Count/FirstSeen/Review. Expiry is a calendar-date check: a reason is
// expired only once the current UTC day is strictly past its Review day, so the Review date itself is the last
// valid day. The date comparison is deliberately wall-clock and confined to this test — generated records and
// their byte-for-byte determinism are unaffected.
func TestRealismKnownHygiene(t *testing.T) {
	const dateFmt = "2006-01-02"
	todayDay := time.Now().UTC().Truncate(24 * time.Hour)
	counts := map[string]int{}
	expired := map[string]bool{}
	for _, c := range reasonCatalog {
		if strings.TrimSpace(c.Text) == "" {
			t.Errorf("reasonCatalog has an entry with empty Text")
		}
		if c.Count <= 0 {
			t.Errorf("reasonCatalog has an entry with non-positive Count %d", c.Count)
		}
		fs, err := time.Parse(dateFmt, c.FirstSeen)
		if err != nil {
			t.Errorf("reasonCatalog FirstSeen %q is not %s: %v", c.FirstSeen, dateFmt, err)
		}
		rv, err := time.Parse(dateFmt, c.Review)
		if err != nil {
			t.Errorf("reasonCatalog Review %q is not %s: %v", c.Review, dateFmt, err)
		}
		if err == nil && rv.Before(fs) {
			t.Errorf("reasonCatalog Review %q is before FirstSeen %q", c.Review, c.FirstSeen)
		}
	}
	total := 0
	for _, d := range realismKnown {
		c, ok := reasonCatalog[d.Reason]
		if !ok {
			t.Errorf("realismKnown entry %v names reason %q, which is not in reasonCatalog", d.realismDiff, d.Reason)
			continue
		}
		counts[d.Reason]++
		total++
		if rv, err := time.Parse(dateFmt, c.Review); err == nil && rv.Before(todayDay) && !expired[d.Reason] {
			expired[d.Reason] = true
			t.Errorf("known-gap reason %q review date %s has passed; re-confirm the gap still holds and bump Review, or close it", d.Reason, c.Review)
		}
	}
	sum := 0
	for r, c := range reasonCatalog {
		sum += c.Count
		if counts[r] != c.Count {
			t.Errorf("reason %q is referenced by %d realismKnown rows but its reviewed Count is %d; when you add or "+
				"remove rows, bump the Count in reasonCatalog (the growth gate) or fix the rows", r, counts[r], c.Count)
		}
	}
	if total != sum {
		t.Errorf("realismKnown has %d rows but the reasonCatalog Counts sum to %d", total, sum)
	}
}
