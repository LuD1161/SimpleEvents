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
func Policy(lc *config.Lifecycle) lifecycle.Policy {
	k := lc.Credentials.LongLivedKey
	r := func(x config.Range) lifecycle.Range { return lifecycle.Range{Min: x.Min, Max: x.Max} }
	return lifecycle.Policy{
		RotatePerMonth: k.RotationsPerMonth(), OverlapHours: r(k.OverlapHours), DisableToDeleteDays: r(k.DisableToDeleteDays),
		LeftActiveShare: k.LeftActiveShare, StaleCallerShare: k.StaleCallerShare, StaleLagHours: r(k.StaleLagHours),
		LeftoverCleanupDays: r(k.LeftoverCleanupDays),
		LookbackDays:        lc.LookbackDays,
	}
}

// micros is ts in epoch microseconds, rounded as core.FromEpoch rounds.
func micros(ts float64) int64 { return int64(math.Round(ts * usPerSecond)) }

// planLifecycle builds the run's frozen credential plan from the seed and the World alone (never from -n, the
// mix or the main RNG stream), sets c.Lifecycle and returns the pinned records of the logged transitions inside
// [Start, End], in time order, and the truth rows of the state that held before Start. It returns nothing when
// lifecycles are off.
func planLifecycle(c *core.Ctx, srcs []core.Source, p Plan) ([]*core.Ev, []core.TimelineRow) {
	return PlanLifecycle(c, srcs, p.Start, p.End, c.World.Identities.Lifecycle)
}

// PlanLifecycle is planLifecycle over the window [start, end] with the lifecycle settings lc, which may differ from
// the World's (the documentation generator plans with the defaults switched on).
func PlanLifecycle(c *core.Ctx, srcs []core.Source, start, end float64, lc *config.Lifecycle) ([]*core.Ev, []core.TimelineRow) {
	if lc == nil || !lc.Enabled {
		return nil, nil
	}
	p := Plan{Start: start, End: end}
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
	b := lifecycle.NewBuilder(uint64(c.Seed), micros(p.Start), micros(p.End), Policy(lc))
	b.Grow(len(specs)) // the principal count is known: size the tables once
	for _, ps := range specs {
		b.AddPrincipal(ps.Key, ps.Scope, ps.Name)
	}
	l := core.NewLifecycle(b.Freeze())
	c.Lifecycle = l
	rc := c.Derive(lifecycleStream)
	rc.Start, rc.End, rc.Lifecycle = c.Start, c.End, l
	var out []*core.Ev
	var pre []core.TimelineRow
	for _, ls := range users {
		pre = append(pre, ls.PreWindow(l, p.Start)...)
	}
	for _, t := range l.View.Transitions() {
		ts := float64(t.At) / usPerSecond
		if !t.Logged || ts < p.Start || ts > p.End {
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

// LifecycleStats is what the telemetry records about a run's credential plan: counters read once at the end.
type LifecycleStats struct {
	Principals  int
	Segments    int
	Transitions int
	TableBytes  int
	BuildTime   time.Duration
	Pinned      int64
	DeadUses    int64
}

// StatsOf reads the plan counters of c, and false when lifecycles were off.
func StatsOf(c *core.Ctx) (LifecycleStats, bool) {
	l := c.Lifecycle
	if l == nil {
		return LifecycleStats{}, false
	}
	s := l.View.Stats()
	return LifecycleStats{Principals: s.Principals, Segments: s.Segments, Transitions: s.Transitions, TableBytes: s.TableBytes,
		BuildTime: time.Duration(s.BuildNs), Pinned: l.Pinned, DeadUses: l.DeadUses}, true
}
