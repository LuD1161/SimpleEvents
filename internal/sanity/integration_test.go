package sanity_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/sanity"
	"github.com/LuD1161/SimpleEvents/internal/world"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

const (
	runEnd = 1793491200.0 // 2026-11-01T00:00:00Z
	runDay = 86400.0
)

// knownFindings are rules the current generator violates. Each is a real realism gap recorded, with an example
// record and the citation, in docs/decisions.md (Sanity rules); the rule stays as documented and its integration case is
// skipped until the generator is fixed. Only violations whose message contains match are tolerated: any other
// violation of the same rule still fails, and every other rule is enforced.
var knownFindings = map[string]struct{ why, match string }{}

// defaultWeek generates the CLI's default backfill (100000 events over 7 days, 3 incidents of every scenario,
// default duplicate and late rates, no poison) for all five sources.
func defaultWeek(t *testing.T) ([]core.Ev, engine.Plan) {
	t.Helper()
	w := world.Default()
	reg := core.Default.For(w)
	mix := []core.Weighted{{Name: "aws", Weight: 0.5}, {Name: "gcp", Weight: 0.25}, {Name: "okta", Weight: 0.25},
		{Name: "github", Weight: 0.1}, {Name: "workspace", Weight: 0.1}}
	names := map[string]bool{}
	for _, m := range mix {
		names[m.Name] = true
	}
	plan := engine.Plan{Count: 100000, Start: runEnd - 7*runDay, End: runEnd, Mix: mix, Scenarios: reg.Selectable(names),
		PerScenario: 3, DuplicateRate: w.Delivery.Duplicates, LateRate: w.Delivery.Late}
	it, err := engine.Generate(reg, core.NewCtxWorld(1, w), plan)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Ev
	for _, e := range it {
		out = append(out, *e)
	}
	return out, plan
}

// The default week of every source, every scenario included, breaks no sanity rule.
func TestDefaultWeekIsSane(t *testing.T) {
	if testing.Short() {
		t.Skip("generates 100000 events")
	}
	evs, plan := defaultWeek(t)
	vs := sanity.Check(evs, sanity.Options{Start: plan.Start, End: plan.End})
	by := sanity.ByRule(vs)
	seen := map[string]int{}
	for _, e := range evs {
		seen[e.Source]++
	}
	for _, k := range []string{"aws.cloudtrail", "gcp.audit", "okta.system_log", "github.audit", "google.workspace"} {
		if seen[k] == 0 {
			t.Fatalf("no %s events generated", k)
		}
	}
	for _, r := range sanity.All() {
		t.Run(r.ID, func(t *testing.T) {
			got := by[r.ID]
			if kf, ok := knownFindings[r.ID]; ok {
				var known, other []sanity.Violation
				for _, v := range got {
					if strings.Contains(v.Message, kf.match) {
						known = append(known, v)
					} else {
						other = append(other, v)
					}
				}
				switch {
				case len(other) > 0:
					got = other // a violation beyond the known finding fails below
				case len(known) == 0:
					t.Errorf("known finding %s no longer reproduces: remove it from knownFindings and docs/decisions.md (Sanity rules)", r.ID)
					return
				default:
					t.Skipf("known generator finding (%d violations), see docs/decisions.md (Sanity rules): %s; first: %s", len(known), kf.why, known[0])
				}
			}
			if len(got) > 0 {
				var b strings.Builder
				for i, v := range got {
					if i == 5 {
						fmt.Fprintf(&b, "\n  ... and %d more", len(got)-5)
						break
					}
					fmt.Fprintf(&b, "\n  %s", v)
				}
				t.Errorf("%d violations:%s", len(got), b.String())
			}
		})
	}
	if d := by["decode"]; len(d) > 0 {
		t.Errorf("records that do not decode: %v", d[0])
	}
}

func worldDefault() *world.World { return world.Default() }
