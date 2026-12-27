package cli

import (
	"fmt"
	"path/filepath"
	"testing"
)

// The drift audit's D09 repro: a policy write, the trail stopped, restarted two minutes later, a second write. With
// almost no other traffic nothing of the account is delivered inside the window, so the truth says the second
// write's before is unknown (hub ADR-0002: "Across a gap, before is shown as unknown ... A coverage gap takes
// precedence over a tie"); it said known, from the first write. With routine traffic of the account delivered
// inside the window (seen only once the whole stream is out), the account was still recorded and the before is the
// first write again.
func TestTrailGapBefore(t *testing.T) {
	t.Parallel()
	for _, n := range []int{30, 20000} {
		dir := t.TempDir()
		truth := filepath.Join(dir, "t.jsonl")
		r := runDefault(t, t.Context(), nil, "generate", "--scenario-file", "../../sources/aws/testdata/drift/trail_gap_policy.scenario.yaml",
			"--scenarios", "trail_gap_policy", "--per-scenario", "1", "-n", fmt.Sprint(n), "--days", "1", "--end", "2026-12-01",
			"--sources", "aws=1", "--seed", "7", "--duplicates", "0", "--late", "0", "-q", "-o", filepath.Join(dir, "o.jsonl"), "--timeline-truth", truth)
		if r.code != 0 {
			t.Fatalf("n=%d: generate: code %d: %s", n, r.code, r.err)
		}
		var writes []string
		known := map[string]bool{}
		from := map[string]string{}
		for _, row := range truthRows(t, truth) {
			if row.SourceAction == "PutBucketPolicy" && row.Scenario == "trail_gap_policy" { // a routine policy write has its own row
				writes = append(writes, row.SourceEventID)
				known[row.SourceEventID], from[row.SourceEventID] = *row.Changed[0].BeforeKnown, row.Changed[0].BeforeFrom
			}
		}
		if len(writes) != 2 || !known[writes[0]] {
			t.Fatalf("n=%d: writes %v %v", n, writes, known)
		}
		switch second := writes[1]; {
		case n == 30 && (known[second] || from[second] != ""):
			t.Errorf("n=30: the write after the gap has a known before (from %s)", from[second])
		case n == 20000 && (!known[second] || from[second] != writes[0]):
			t.Errorf("n=20000: routine events inside the window: before %v from %q, want the first write %s", known[second], from[second], writes[0])
		}
	}
}
