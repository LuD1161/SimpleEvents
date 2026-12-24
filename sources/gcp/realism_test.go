package gcp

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

// The realism test: what this source emits, compared with real Cloud Audit Log records captured from a dedicated
// sandbox project (testdata/real/records.json; values scrubbed to synthetic ones, shapes and enumerations kept;
// see testdata/real/README.md). GCP keys a record by its method, protoPayload.methodName. For every method both
// sides have, it compares
//
//   - structure: the set of JSON key paths, each with its JSON kinds (string, number, bool, object, array, null);
//     array elements are "[]";
//   - enumerations: the sets of values of realismEnums.
//
// Every difference found today is listed in realismKnown with what real records show and what the source emits.
// The test fails on a difference that is not listed (new drift) and on a listed one that no longer occurs (a gap
// was closed: remove its entry). The list is therefore the current record of how far the generator is from real
// records, by method.
//
// One capture is a sample: a value real records show that the source never emits is a gap; a value the source
// emits that the sample lacks (a denied outcome, another field) is listed too, but is not by itself wrong.
// int64-valued fields are strings on both sides because protojson and Cloud Logging both export them as strings.

// realismEnums are the scalar paths whose value sets are compared. They are low-cardinality categorical fields;
// identifiers (emails, ips, resource names, ids) are left to the structural comparison.
var realismEnums = []string{
	"severity", "resource.type", "protoPayload.@type", "protoPayload.serviceName", "protoPayload.status.code",
	"protoPayload.request.@type", "protoPayload.response.@type", "protoPayload.authorizationInfo[].permissionType",
	"protoPayload.authorizationInfo[].granted",
}

// realismType is the key that groups records: the Cloud Audit Log method.
func realismType(rec map[string]any) string {
	s, _ := at(rec, "protoPayload.methodName").(string)
	return s
}

// at walks a dotted path of object keys, returning nil if any segment is absent or not an object.
func at(m map[string]any, path string) any {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func valueKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "bool"
	case int, int64, float64:
		return "number"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	}
	return fmt.Sprintf("%T", v)
}

// realismDiff is one difference for one method. Check is "missing" (real records have the path, the source never
// emits it), "extra" (the source emits a path real records lack), "kind" (both have the path with different JSON
// kinds) or "value" (an enumeration's value sets differ). Real and Generated are what each side shows.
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

// realismFacts are the key paths (with kinds) and enumeration values of a set of records of one method.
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
			f.walk(path+"[]", c)
		}
	}
}

// enumValues collects the values at an enum path. A path with "[]" reads every element of the one array it names
// (one level), so authorizationInfo[].permissionType yields the permissionType of each authorizationInfo element.
func enumValues(rec map[string]any, path string) []any {
	i := strings.Index(path, "[]")
	if i < 0 {
		return []any{at(rec, path)}
	}
	arr, _ := at(rec, strings.TrimSuffix(path[:i], ".")).([]any)
	rest := strings.TrimPrefix(path[i+2:], ".")
	var out []any
	for _, el := range arr {
		m, ok := el.(map[string]any)
		if !ok {
			out = append(out, nil)
			continue
		}
		if rest == "" {
			out = append(out, m)
		} else {
			out = append(out, at(m, rest))
		}
	}
	return out
}

func (f *realismFacts) add(rec map[string]any) {
	f.walk("", rec)
	for _, p := range realismEnums {
		vs := enumValues(rec, p)
		if len(vs) == 0 {
			addTo(f.enums, p, "absent")
			continue
		}
		for _, v := range vs {
			if v == nil {
				addTo(f.enums, p, "null")
			} else {
				addTo(f.enums, p, fmt.Sprint(v))
			}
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

// parents are the ancestor paths of p, nearest first: "a.b[].c" has "a.b[]" and "a".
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

// realismDiffs compares real and generated facts of one method. A path missing on one side is reported once, at
// the shallowest level: the keys below a missing object (or below one that is null on that side) are not reported
// again.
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
		case !sameSet(r, g):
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

// realismGenerated is a broad sample of what the source emits (weeks of baseline and every scenario, allEmitted),
// lowered to JSON and back so both sides hold the same Go types.
func realismGenerated(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range allEmitted(t) {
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
		typ := realismType(r)
		if realF[typ] == nil {
			realF[typ] = newRealismFacts()
		}
		realF[typ].add(r)
	}
	for _, r := range realismGenerated(t) {
		typ := realismType(r)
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
		t.Fatalf("methods both captured and generated changed:\n got %#v\nwant %#v", overlap, realismOverlap)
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
