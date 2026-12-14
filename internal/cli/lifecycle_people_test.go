package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/sanity"
)

// The leaver of the people tests: an active person of the default world who leaves inside the window ending at
// fixed (2026-11-01, seven days), owning two IAM users of their own; and an offboarded person whose times are set
// by hand, deactivated inside the window.
const (
	leaver      = "emily.carter@example.com"
	leaverLeft  = "2026-10-28T12:00:00Z"
	handLeft    = "2026-10-26T09:00:00Z"
	handDeact   = "2026-10-26T15:00:00Z"
	handLeaver  = "julia.santos@example.com"
	leaverUsers = "emily-ci"
)

var leavers = []string{
	"{handle: emily.carter, name: Emily Carter, team: frontend, home: New York}",
	`{handle: emily.carter, name: Emily Carter, team: frontend, home: New York, left_at: "` + leaverLeft + `"}`,
	"{handle: julia.santos, name: Júlia Santos, team: data, home: São Paulo, offboarded: true}",
	`{handle: julia.santos, name: Júlia Santos, team: data, home: São Paulo, offboarded: true, left_at: "` + handLeft + `", deactivated_at: "` + handDeact + `"}`,
	"    - {name: ravi-cli, owner: ravi.iyer}",
	"    - {name: ravi-cli, owner: ravi.iyer}\n    - {name: " + leaverUsers + ", owner: emily.carter}\n    - {name: julia-etl, owner: julia.santos}",
}

func withShare(share string, extra ...string) []string {
	return append(append(append([]string{}, leavers...), "missed_share: {aws: 0.2}", "missed_share: {aws: "+share+"}"), extra...)
}

func epochOf(t *testing.T, s string) float64 {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return float64(ts.UnixMicro()) / 1e6
}

// eventTime reads an event's own time in any source's format.
func eventTime(t *testing.T, raw json.RawMessage) float64 {
	t.Helper()
	var r map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"eventTime", "published", "timestamp"} {
		if s, ok := r[k].(string); ok {
			return epochOf(t, s)
		}
	}
	if ms, ok := r["@timestamp"].(float64); ok {
		return ms / 1000
	}
	if id, ok := r["id"].(map[string]any); ok {
		if s, ok := id["time"].(string); ok {
			return epochOf(t, s)
		}
	}
	t.Fatalf("no time in %s", raw[:min(len(raw), 200)])
	return 0
}

// No event acts as a person after their left_at, routine or planted: baseline picks and scenario picks skip people
// who have left (a scenario's pick looks to the end of its slot). Scripts running as an IAM user the person owns
// are not the person: their key keeps working until the offboarding cleanup (that gap is the offboarding story),
// so calls signed as an IAM user are left out. The sanity rule lifecycle.leaver_acts checks the same on the files.
func TestLifecycleLeaverStopsRoutineTraffic(t *testing.T) {
	cfg := lifecycleConfig(t, withShare("0.2")...)
	left := epochOf(t, leaverLeft)
	seeds := gateSeeds(8)
	if testing.Short() {
		seeds = min(seeds, 2)
	}
	for seed := 1; seed <= seeds; seed++ {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			t.Parallel()
			evs, labels, truth := genLifecycle(t, cfg, seed, 30000, "--scenarios", "all").parse(t)
			before := 0
			for _, e := range evs {
				if e.Label.Attribution == nil || e.Label.Attribution.Value != leaver ||
					bytes.Contains(e.Record.(json.RawMessage), []byte(`"type":"IAMUser"`)) {
					continue
				}
				if ts := eventTime(t, e.Record.(json.RawMessage)); ts >= left {
					t.Fatalf("%s acts at %s, after leaving at %s: %+v", leaver, core.ISO(ts, false), leaverLeft, e.Label)
				}
				before++
			}
			if before == 0 {
				t.Fatal("the leaver never acted before leaving, so the test shows nothing")
			}
			for _, v := range sanity.CheckLifecycle(evs, labels, truth).Violations {
				if v.Rule == sanity.RuleLeaverActs {
					t.Fatalf("%v", v)
				}
			}
		})
	}
}

type lcTruth struct {
	at   float64
	row  sanity.LifecycleTruthRow
	text string
}

func truthBy(t *testing.T, truth []sanity.LifecycleTruthRow, f func(r sanity.LifecycleTruthRow) bool) []lcTruth {
	t.Helper()
	var out []lcTruth
	for _, r := range truth {
		if f(r) {
			b, _ := json.Marshal(r)
			out = append(out, lcTruth{epochOf(t, r.OccurredAt), r, string(b)})
		}
	}
	return out
}

// The offboarding fan-out on real output: the Okta deactivation at the planned time after left_at, then each owned
// IAM user's keys and the user deleted at least the configured delay later, with cause offboarding, and the
// lifecycle invariants still hold. With every cleanup missed, the truth says so instead, and nothing is deleted.
func TestLifecycleOffboardingRecords(t *testing.T) {
	t.Parallel()
	const delayMin = 1 * 3600 // offboarding.cleanup_delay_hours.aws.min of lifecycle.yaml
	for _, share := range []string{"0", "1"} {
		t.Run("missed_share "+share, func(t *testing.T) {
			t.Parallel()
			evs, labels, truth := genLifecycle(t, lifecycleConfig(t, withShare(share)...), 5, 30000).parse(t)
			if v := lifecycleViolations(sanity.CheckLifecycle(evs, labels, truth)); len(v) > 0 {
				t.Fatalf("%d violations, first %v", len(v), v[:min(5, len(v))])
			}
			// The hand-set deactivation is rendered by Okta at exactly its time, after the hand-set left_at.
			deact := truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool {
				return r.SourceAction == "user.lifecycle.deactivate" && r.Cause == "offboarding" && r.EntityKey == core.PersonKey(handLeaver)
			})
			if len(deact) != 1 || deact[0].at != epochOf(t, handDeact) || deact[0].at < epochOf(t, handLeft) {
				t.Fatalf("hand-set deactivation: %+v", deact)
			}
			// Both leavers have a left fact; the in-window one is not pre-window.
			left := truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool {
				return r.Fact == core.FactLeft && r.EntityKey == core.PersonKey(leaver)
			})
			if len(left) != 1 || left[0].at != epochOf(t, leaverLeft) || left[0].row.PreWindow || left[0].row.Source != core.FactSource {
				t.Fatalf("left fact: %+v", left)
			}
			deactAt := map[string]float64{}
			for _, d := range truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool { return r.SourceAction == "user.lifecycle.deactivate" }) {
				deactAt[d.row.EntityKey] = d.at
			}
			cleanup := truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool {
				return r.Source == "aws.cloudtrail" && r.Cause == "offboarding" && r.Fact == ""
			})
			missed := truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool { return r.Fact == core.FactCleanupMissed })
			users := 0
			for _, c := range cleanup {
				owner := core.PersonKey(handLeaver)
				if bytes.Contains([]byte(c.row.Subject), []byte(leaverUsers)) {
					owner = core.PersonKey(leaver)
				} else if !bytes.Contains([]byte(c.row.Subject), []byte("julia-etl")) {
					continue // an offboarded person of the default world, whose deactivation may fall in the window
				}
				d, ok := deactAt[owner]
				if !ok || c.at < d+delayMin {
					t.Fatalf("cleanup %s at %s, deactivation at %v (want at least %d s before)", c.row.SourceAction, c.row.OccurredAt, d, delayMin)
				}
				if c.row.SourceAction == "DeleteUser" {
					users++
				}
			}
			switch share {
			case "0":
				// The hand-set leaver's two users (one per account) are cleaned up by the window's end (deactivated
				// 5.4 days before it, at most 96 hours of delay); the other leaver's may fall after it.
				if users < 2 {
					t.Fatalf("%d DeleteUser for the two leavers, want at least 2: %v", users, cleanup)
				}
			case "1":
				if len(cleanup) != 0 {
					t.Fatalf("every cleanup is missed, but %d cleanup records: %v", len(cleanup), cleanup[0].text)
				}
				n := 0
				for _, m := range missed {
					if m.row.Cause != "offboarding" || m.row.Action != "delete" {
						t.Fatalf("missed cleanup without its cause: %s", m.text)
					}
					if !m.row.PreWindow {
						n++
					}
				}
				if n < 2 {
					t.Fatalf("%d in-window missed cleanups, want at least 2: %v", n, missed)
				}
			}
		})
	}
}

// world.json shows the configured left_at and deactivated_at times.
func TestLifecyclePeopleFieldsInWorld(t *testing.T) {
	dir := t.TempDir()
	if r := runDefault(t, t.Context(), nil, "world", "--config", lifecycleConfig(t, leavers[:4]...), "-o", dir); r.code != 0 {
		t.Fatal(r.err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "world.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"left_at": "`+leaverLeft+`"`)) || !bytes.Contains(b, []byte(`"deactivated_at": "`+handDeact+`"`)) {
		t.Fatalf("world.json lacks the configured times:\n%s", b)
	}
}

// The offboarding gate: in-window leavers, cleanups done and missed, 3 seeds (50 at 100,000 events with
// SIMPLE_EVENTS_LIFECYCLE_GATE=1): no L1, L2, L3 or L5 violation. No scenario is planted, so every offboarding is
// the baseline's (planted deactivations own their person's leave); TestLifecycleGate covers every scenario.
func TestLifecycleOffboardingGate(t *testing.T) {
	seeds, n := gateSeeds(3), 20000
	if os.Getenv("SIMPLE_EVENTS_LIFECYCLE_GATE") == "1" {
		if testing.Short() {
			t.Skip("the 50-seed gate does not run under -short")
		}
		seeds, n = 50, 100000
	}
	cfg := lifecycleConfig(t, append(withShare("0.5"), fastRotation...)...)
	for seed := 1; seed <= seeds; seed++ {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			t.Parallel()
			evs, labels, truth := genLifecycle(t, cfg, seed, n, "--scenarios", "none").parse(t)
			if v := lifecycleViolations(sanity.CheckLifecycle(evs, labels, truth)); len(v) > 0 {
				t.Fatalf("%d violations, first %v", len(v), v[:min(5, len(v))])
			}
			off := truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool { return r.Cause == "offboarding" && r.Fact == "" })
			missed := truthBy(t, truth, func(r sanity.LifecycleTruthRow) bool { return r.Fact == core.FactCleanupMissed && !r.PreWindow })
			names := countNames(evs)
			t.Logf("seed %d: %d events, offboarding records %d, in-window missed cleanups %d, DeleteUser %d", seed, len(evs), len(off), len(missed), names["DeleteUser"])
			if len(off)+len(missed) < 4 {
				t.Errorf("too little offboarding: %d records, %d missed", len(off), len(missed))
			}
		})
	}
}
