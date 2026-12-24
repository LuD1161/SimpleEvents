package okta

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// The per-record realism test. TestRealismAgainstCapturedRecords compares sets: the union of key paths and of
// enumeration values per type, so a generated record can combine fields or values that never occur together in
// one captured record and still pass. This test compares records one by one (sdktest.CooccurDiffs): which shared
// paths always come together, which never do (A xor B), and which pairs of known enumeration values occur in one
// record. Every combination found today is listed in cooccurKnown; the test fails on one that is not listed (new
// drift) and on a listed one that no longer occurs (remove it).

// cooccurFacts are the per-record facts of one record: its key paths and enumeration values, as the union
// comparison computes them (target elements keyed by type, array values joined).
func cooccurFacts(rec map[string]any) sdktest.Facts {
	f := newRealismFacts()
	f.add(rec)
	out := sdktest.Facts{Paths: map[string]bool{}, Enums: map[string]string{}}
	for p := range f.kinds {
		out.Paths[p] = true
	}
	for p, vs := range f.enums {
		out.Enums[p] = setString(vs)
	}
	return out
}

func cooccurByType(recs []map[string]any) map[string][]sdktest.Facts {
	out := map[string][]sdktest.Facts{}
	for _, r := range recs {
		typ, _ := r["eventType"].(string)
		out[typ] = append(out[typ], cooccurFacts(r))
	}
	return out
}

func TestRealismPerRecordCooccurrence(t *testing.T) {
	real, gen := cooccurByType(loadRealRecords(t)), cooccurByType(realismGenerated(t))
	var found []sdktest.Cooccur
	for _, typ := range realismOverlap {
		found = append(found, sdktest.CooccurDiffs(typ, real[typ], gen[typ])...)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].String() < found[j].String() })

	known := map[sdktest.Cooccur]bool{}
	for _, k := range cooccurKnown {
		if known[k.Cooccur] {
			t.Errorf("cooccurKnown lists %v twice", k.Cooccur)
		}
		if _, ok := cooccurReasons[k.Reason]; !ok {
			t.Errorf("cooccurKnown entry %v names reason %q, which is not in cooccurReasons", k.Cooccur, k.Reason)
		}
		known[k.Cooccur] = true
	}
	seen := map[sdktest.Cooccur]bool{}
	var fresh []string
	for _, c := range found {
		seen[c] = true
		if !known[c] {
			fresh = append(fresh, fmt.Sprintf("{co(%q, %q, %q, %q), \"<reason>\"},", c.Type, c.Check, c.A, c.B))
		}
	}
	if len(fresh) > 0 {
		t.Errorf("%d per-record combination(s) no captured record shows are new; fix the generator, or list them "+
			"in cooccurKnown if they are understood:\n%s", len(fresh), strings.Join(fresh, "\n"))
	}
	for _, k := range cooccurKnown {
		if !seen[k.Cooccur] {
			t.Errorf("cooccurKnown entry no longer occurs (remove it): %v", k.Cooccur)
		}
	}
}
