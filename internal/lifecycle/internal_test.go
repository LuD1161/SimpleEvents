package lifecycle

import "testing"

// Collisions between external ids are about 2^-46 per pair, so the re-hash path is driven directly.
func TestDedupeExt(t *testing.T) {
	b := &Builder{extV: []uint64{5, 9, 5, 5, 1<<45 - 1, 9}}
	b.dedupeExt()
	seen := map[uint64]bool{}
	for _, v := range b.extV {
		if seen[v] || v >= 1<<45 {
			t.Fatalf("ids not unique 45-bit values: %v", b.extV)
		}
		seen[v] = true
	}
	if b.extV[0] != 5 || b.extV[1] != 9 {
		t.Fatalf("first occurrences changed: %v", b.extV)
	}
}

func TestStrings(t *testing.T) {
	for _, s := range []interface{ String() string }{Absent, Active, Disabled, Deleted, State(9),
		CauseRotation, CauseOffboarding, CauseCleanup, CauseScenario, Cause(0),
		OpCreate, OpSwitch, OpDisable, OpDelete, Op(0)} {
		if s.String() == "" {
			t.Fatal("empty name")
		}
	}
}
