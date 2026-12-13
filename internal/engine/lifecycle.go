package engine

import (
	"math"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

// lifecycleStream is the RNG stream pinned lifecycle records draw their ids from ("lcrecord" in ASCII), so the
// records do not move the main stream.
const lifecycleStream = 0x6c637265636f7264

// usPerSecond converts the engine's epoch seconds to the plan's epoch microseconds.
const usPerSecond = 1e6

// Policy copies identities.lifecycle into the plan's policy. The plan bakes in no numbers of its own.
func Policy(lc *config.Lifecycle) lifecycle.Policy { return core.LifecyclePolicy(lc) }

// micros is ts in epoch microseconds, rounded as core.FromEpoch rounds.
func micros(ts float64) int64 { return int64(math.Round(ts * usPerSecond)) }

// newLifecyclePlan starts the run's credential plan from the seed and the World alone (never from -n, the mix or
// the main RNG stream): every principal the sources' baselines sign with is planned. Incidents then plan on the
// returned builder before it is frozen. users are the sources whose records follow the plan.
func newLifecyclePlan(c *core.Ctx, srcs []core.Source, start, end float64, lc *config.Lifecycle) (*lifecycle.Builder, []core.LifecycleSource) {
	var users []core.LifecycleSource
	var specs []core.PrincipalSpec
	seen := map[core.LifecycleSource]bool{}
	for _, s := range srcs {
		ls, ok := s.(core.LifecycleSource)
		if !ok || seen[ls] {
			continue
		}
		seen[ls] = true
		users = append(users, ls)
		specs = append(specs, ls.LifecyclePrincipals(c.World)...)
	}
	b := lifecycle.NewBuilder(uint64(c.Seed), micros(start), micros(end), Policy(lc))
	b.Grow(len(specs)) // the principal count is known: size the tables once
	for _, ps := range specs {
		b.AddPrincipal(ps.Key, ps.Scope, ps.Name)
	}
	return b, users
}

// renderLifecycle returns the pinned records of the frozen plan's logged transitions inside [start, end], in time
// order, and the truth rows of the state that held before start. Transitions an incident owns (CauseScenario) are
// rendered by the incident itself, with its labels, so they are not pinned here.
func renderLifecycle(c *core.Ctx, users []core.LifecycleSource, l *core.Lifecycle, start, end float64) ([]*core.Ev, []core.TimelineRow) {
	rc := c.Derive(lifecycleStream)
	rc.Start, rc.End, rc.Lifecycle = c.Start, c.End, l
	var out []*core.Ev
	var pre []core.TimelineRow
	for _, ls := range users {
		pre = append(pre, ls.PreWindow(l, start)...)
	}
	for _, t := range l.View.Transitions() {
		ts := float64(t.At) / usPerSecond
		if !t.Logged || t.Cause == lifecycle.CauseScenario || ts < start || ts > end {
			continue
		}
		for _, ls := range users {
			if e, ok := ls.RenderTransition(rc, l, t); ok {
				e.TS = ts
				out = append(out, &e)
				break
			}
		}
	}
	l.Pinned = int64(len(out))
	return out, pre
}

// PlanLifecycle plans and freezes the credential plan of the window [start, end] with the lifecycle settings lc,
// with no incidents, sets c.Lifecycle, and returns the pinned records and pre-window truth rows (the
// documentation generator plans this way, with faster rotation than the defaults).
func PlanLifecycle(c *core.Ctx, srcs []core.Source, start, end float64, lc *config.Lifecycle) ([]*core.Ev, []core.TimelineRow) {
	b, users := newLifecyclePlan(c, srcs, start, end, lc)
	l := core.NewLifecycle(b.Freeze())
	c.Lifecycle = l
	return renderLifecycle(c, users, l, start, end)
}

// LifecycleStats is what the telemetry records about a run's credential plan: counters read once at the end.
type LifecycleStats struct {
	Principals  int
	Segments    int
	Transitions int
	TableBytes  int
	BuildTime   time.Duration
	Pinned      int64
	DeadUses    int64
	Scenario    lifecycle.ScenarioStats
}

// StatsOf reads the plan counters of c, and false when lifecycles were off.
func StatsOf(c *core.Ctx) (LifecycleStats, bool) {
	l := c.Lifecycle
	if l == nil {
		return LifecycleStats{}, false
	}
	s := l.View.Stats()
	return LifecycleStats{Principals: s.Principals, Segments: s.Segments, Transitions: s.Transitions, TableBytes: s.TableBytes,
		BuildTime: time.Duration(s.BuildNs), Pinned: l.Pinned, DeadUses: l.DeadUses, Scenario: l.View.ScenarioStats()}, true
}
