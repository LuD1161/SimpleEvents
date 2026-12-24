package sdktest

import (
	"fmt"
	"sort"
	"strings"
)

// Facts are what one record shows for the per-record realism comparison: the key paths it carries, and the value
// of each categorical field (an enumeration), as strings.
type Facts struct {
	Paths map[string]bool
	Enums map[string]string
}

// Cooccur is one way the generated records of a type combine fields or values that no captured record of that
// type combines. Check is
//
//   - "required": every captured record carries path B, and a generated one lacks it (A is empty);
//   - "implies": every captured record that carries path A also carries path B, and a generated one has A
//     without B;
//   - "exclusive": no captured record carries both A and B (each appears on its own), and a generated one
//     carries both: the captured records hold A xor B;
//   - "combo": enumeration A's value and enumeration B's value each occur in captured records, but never together
//     in one, and a generated record has that pair. A and B are written path=value.
//
// A comparison of value and path sets (unions) cannot see these: each field and value is real on its own, only
// their combination in one record is not.
type Cooccur struct {
	Type, Check, A, B string
}

func (c Cooccur) String() string {
	return fmt.Sprintf("{%q, %q, %q, %q},", c.Type, c.Check, c.A, c.B)
}

// CooccurDiffs compares the per-record co-occurrence of fields and values of one type between captured (real)
// and generated records. Only paths and values both sides show are considered: a path or value one side lacks
// entirely is a set difference, which the union comparison already reports. A path under one that is absent is
// not paired with it (a child is never present without its parent). The result is sorted and deterministic.
func CooccurDiffs(typ string, real, gen []Facts) []Cooccur {
	realPaths, genPaths := pathUnion(real), pathUnion(gen)
	var shared []string
	for p := range realPaths {
		if genPaths[p] {
			shared = append(shared, p)
		}
	}
	sort.Strings(shared)

	seen := map[Cooccur]bool{}
	var out []Cooccur
	add := func(c Cooccur) {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	// A path every captured record carries is required: a generated record without it is reported once, at the
	// shallowest such path, and is not paired again below.
	required := map[string]bool{}
	for _, b := range shared {
		if !inAll(real, b) {
			continue
		}
		required[b] = true
		if someLacks(gen, b) && !ancestorIn(b, func(p string) bool { return inAll(real, p) && someLacks(gen, p) }) {
			add(Cooccur{typ, "required", "", b})
		}
	}
	violated := func(a, b string) bool { return implies(real, a, b) && someHasWithout(gen, a, b) }
	for _, a := range shared {
		if required[a] {
			continue // a path on every record implies only the required paths, reported above
		}
		for _, b := range shared {
			if a == b || isUnder(a, b) || isUnder(b, a) {
				continue
			}
			// Each implication is reported at its shallowest form: not when a parent of a implies the same b
			// and breaks it too, nor when a implies a parent of b and breaks that.
			if !required[b] && violated(a, b) &&
				!ancestorIn(a, func(p string) bool { return !required[p] && violated(p, b) }) &&
				!ancestorIn(b, func(p string) bool { return !isUnder(a, p) && violated(a, p) }) {
				add(Cooccur{typ, "implies", a, b})
			}
			if a < b && exclusive(real, a, b) && someHasBoth(gen, a, b) &&
				!ancestorIn(a, func(p string) bool {
					return p != b && !isUnder(b, p) && exclusive(real, p, b) && someHasBoth(gen, p, b)
				}) &&
				!ancestorIn(b, func(p string) bool {
					return p != a && !isUnder(a, p) && exclusive(real, a, p) && someHasBoth(gen, a, p)
				}) {
				add(Cooccur{typ, "exclusive", a, b})
			}
		}
	}

	realVals, realPairs := enumPairs(real)
	_, genPairs := enumPairs(gen)
	for pair := range genPairs {
		if realPairs[pair] || !realVals[pair[0]] || !realVals[pair[1]] {
			continue
		}
		if enumPath(pair[0]) == enumPath(pair[1]) {
			continue
		}
		add(Cooccur{typ, "combo", pair[0], pair[1]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func pathUnion(fs []Facts) map[string]bool {
	u := map[string]bool{}
	for _, f := range fs {
		for p := range f.Paths {
			u[p] = true
		}
	}
	return u
}

// isUnder reports whether path c lies below path p ("a.b" and "a.b[]" are under "a"; "a.bc" is not).
func isUnder(c, p string) bool {
	return strings.HasPrefix(c, p) && len(c) > len(p) && (c[len(p)] == '.' || c[len(p)] == '[')
}

// ancestorIn reports whether some ancestor path of p satisfies ok.
func ancestorIn(p string, ok func(string) bool) bool {
	for {
		i := strings.LastIndexAny(p, ".[")
		if i <= 0 {
			return false
		}
		p = p[:i]
		if ok(p) {
			return true
		}
	}
}

func inAll(fs []Facts, p string) bool {
	for _, f := range fs {
		if !f.Paths[p] {
			return false
		}
	}
	return len(fs) > 0
}

func someLacks(fs []Facts, p string) bool {
	for _, f := range fs {
		if !f.Paths[p] {
			return true
		}
	}
	return false
}

func implies(fs []Facts, a, b string) bool {
	found := false
	for _, f := range fs {
		if f.Paths[a] {
			found = true
			if !f.Paths[b] {
				return false
			}
		}
	}
	return found
}

func exclusive(fs []Facts, a, b string) bool {
	var hasA, hasB bool
	for _, f := range fs {
		if f.Paths[a] && f.Paths[b] {
			return false
		}
		hasA, hasB = hasA || f.Paths[a], hasB || f.Paths[b]
	}
	return hasA && hasB
}

func someHasWithout(fs []Facts, a, b string) bool {
	for _, f := range fs {
		if f.Paths[a] && !f.Paths[b] {
			return true
		}
	}
	return false
}

func someHasBoth(fs []Facts, a, b string) bool {
	for _, f := range fs {
		if f.Paths[a] && f.Paths[b] {
			return true
		}
	}
	return false
}

// enumPairs are the path=value terms the records show and the ordered pairs of terms one record shows together.
func enumPairs(fs []Facts) (map[string]bool, map[[2]string]bool) {
	vals, pairs := map[string]bool{}, map[[2]string]bool{}
	for _, f := range fs {
		terms := make([]string, 0, len(f.Enums))
		for p, v := range f.Enums {
			terms = append(terms, p+"="+v)
		}
		sort.Strings(terms)
		for i, x := range terms {
			vals[x] = true
			for _, y := range terms[i+1:] {
				pairs[[2]string{x, y}] = true
			}
		}
	}
	return vals, pairs
}

func enumPath(term string) string {
	p, _, _ := strings.Cut(term, "=")
	return p
}
