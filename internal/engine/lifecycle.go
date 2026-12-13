package engine

import (
	"math"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
	"github.com/LuD1161/SimpleEvents/internal/world"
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
		Offboarding: lifecycle.Offboarding{
			DeactivationLagHours: r(lc.Offboarding.DeactivationLagHours),
			Cleanup: [lifecycle.NumProviders]lifecycle.Cleanup{
				lifecycle.ProviderAWS: {DelayHours: r(lc.Offboarding.CleanupDelayHours.AWS), MissedShare: lc.Offboarding.MissedShare.AWS},
			},
		},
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
	b, users := lifecycleBuilder(c, srcs, start, end, lc)
	return freezeLifecycle(c, b, users, start, end)
}

// lifecycleBuilder starts the run's plan with the baseline: every World person (in World order, so a PersonID is
// an index into World.People, with key core.PersonKeyPrefix plus the handle), then every principal the sources'
// baselines sign as, each linked to its owner. Incidents may then claim facts on the builder (for example
// Builder.OwnLeave for a scenario's core.person.leave) before freezeLifecycle freezes it.
func lifecycleBuilder(c *core.Ctx, srcs []core.Source, start, end float64, lc *config.Lifecycle) (*lifecycle.Builder, []core.LifecycleSource) {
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
	owners := make(map[string]lifecycle.PersonID, len(c.World.People))
	for _, p := range c.World.People {
		owners[p.Email()] = b.AddPerson(lifecycle.PersonSpec{Key: core.PersonKeyPrefix + p.Handle, Offboarded: p.Offboarded,
			LeftAt: configuredMicros(p.LeftAt), DeactivatedAt: configuredMicros(p.DeactivatedAt)})
	}
	b.Grow(len(specs)) // the principal count is known: size the tables once
	for _, ps := range specs {
		owner, ok := owners[ps.Owner]
		if !ok {
			owner = lifecycle.NoPerson // untagged, or tagged with someone who is not a configured person
		}
		b.AddOwnedPrincipal(ps.Key, ps.Scope, ps.Name, owner)
	}
	return b, users
}

// configuredMicros is a configured time (epoch seconds, 0 when not configured) in the plan's microseconds.
func configuredMicros(ts float64) int64 {
	if ts == 0 {
		return 0
	}
	return micros(ts)
}

// freezeLifecycle freezes the plan b, sets c.Lifecycle, and returns the pinned records of the logged transitions
// inside [start, end] in time order, and the truth rows no record carries: the state before the window, and the
// people's offboarding facts (see factRows).
func freezeLifecycle(c *core.Ctx, b *lifecycle.Builder, users []core.LifecycleSource, start, end float64) ([]*core.Ev, []core.TimelineRow) {
	p := Plan{Start: start, End: end}
	l := core.NewLifecycle(b.Freeze())
	c.Lifecycle = l
	rc := c.Derive(lifecycleStream)
	rc.Start, rc.End, rc.Lifecycle = c.Start, c.End, l
	var out []*core.Ev
	var pre []core.TimelineRow
	for _, ls := range users {
		pre = append(pre, ls.PreWindow(l, p.Start)...)
	}
	rendered := map[lifecycle.PersonID]bool{} // people whose in-window deactivation a source rendered
	for _, t := range l.View.Transitions() {
		ts := float64(t.At) / usPerSecond
		if !t.Logged || ts < p.Start || ts > p.End {
			continue
		}
		for _, ls := range users {
			if e, ok := ls.RenderTransition(rc, l, t); ok {
				e.TS = ts
				out = append(out, &e)
				if t.Op == lifecycle.OpDeactivate {
					rendered[t.Person] = true
				}
				break
			}
		}
	}
	l.Pinned = int64(len(out))
	return out, append(pre, factRows(c.World, l.View, rendered)...)
}

// factRows are the timeline truth of the people's offboarding facts that no record shows: each left_at, and each
// IdP deactivation no source rendered (it fell before the window, the run has no IdP source, or an incident owns
// it). They carry Fact, a fixed source_event_id and pre_window when before the window; tools are not expected to
// write them. People are in World order, so the rows are deterministic.
func factRows(w *world.World, v *lifecycle.View, rendered map[lifecycle.PersonID]bool) []core.TimelineRow {
	start, end := v.Window()
	var out []core.TimelineRow
	for i := 0; i < v.NumPeople() && i < len(w.People); i++ {
		f := v.Person(lifecycle.PersonID(i))
		person := w.People[i]
		cause := lifecycle.CauseOffboarding.String()
		if f.Incident != "" {
			cause = f.Incident
		}
		row := func(at int64, fact, sourceAction string) core.TimelineRow {
			return core.TimelineRow{Source: core.FactSource, SourceEventID: "fact:" + fact + ":" + person.Email(), Subject: person.Email(),
				EntityKey: core.PersonKey(person.Email()), OccurredAt: core.ISO(float64(at)/usPerSecond, true), Action: "disable",
				SourceAction: sourceAction, Incident: f.Incident, Cause: cause, PreWindow: at < start, Fact: fact, TruthFormat: core.TruthFormat}
		}
		if f.LeftAt <= end {
			out = append(out, row(f.LeftAt, core.FactLeft, "left_at"))
		}
		if f.DeactivatedAt <= end && !rendered[lifecycle.PersonID(i)] {
			out = append(out, row(f.DeactivatedAt, core.FactDeactivated, "deactivated_at"))
		}
	}
	return out
}

// LifecycleStats is what the telemetry records about a run's credential plan: counters read once at the end.
type LifecycleStats struct {
	Principals     int
	Segments       int
	Transitions    int
	TableBytes     int
	BuildTime      time.Duration
	Pinned         int64
	DeadUses       int64
	People         int
	Leaves         int
	Deactivations  int
	Cleanups       int
	MissedCleanups int
	OwnedLeaves    int
}

// StatsOf reads the plan counters of c, and false when lifecycles were off.
func StatsOf(c *core.Ctx) (LifecycleStats, bool) {
	l := c.Lifecycle
	if l == nil {
		return LifecycleStats{}, false
	}
	s := l.View.Stats()
	return LifecycleStats{Principals: s.Principals, Segments: s.Segments, Transitions: s.Transitions, TableBytes: s.TableBytes,
		BuildTime: time.Duration(s.BuildNs), Pinned: l.Pinned, DeadUses: l.DeadUses, People: s.People, Leaves: s.Leaves,
		Deactivations: s.Deactivations, Cleanups: s.Cleanups, MissedCleanups: s.MissedCleanups, OwnedLeaves: s.OwnedLeaves}, true
}
