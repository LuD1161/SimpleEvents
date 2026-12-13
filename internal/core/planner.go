package core

import (
	"errors"
	"math"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
)

// ErrNoSubject is what a scenario's Plan returns when it finds no subject it may use (every candidate is claimed
// by another incident, or holds no usable key at the slot). The engine leaves the incident out.
var ErrNoSubject = errors.New("no free subject for this incident")

// Planner is what a scenario's Plan works with: the run's credential plan while it is still being built, and a
// context whose RNG is the incident's own stream (seeded from the seed and the incident id, so planning never
// moves the main stream) and whose Sessions are the run's, so picks that must not repeat across incidents (for
// example the next person to deactivate) stay unrepeated.
type Planner struct {
	C        *Ctx
	Incident string
	b        *lifecycle.Builder
	owner    int
}

// planStream separates incident planning from other uses of the stable seed.
const planStream = "incident-plan"

// NewPlanner returns the planner of one incident. owner identifies the incident on the builder (each placed
// incident has its own, > 0).
func NewPlanner(c *Ctx, b *lifecycle.Builder, owner int, incident string) *Planner {
	pc := c.Derive(c.Stable(planStream, incident))
	pc.Sessions, pc.Start, pc.End = c.Sessions, c.Start, c.End
	return &Planner{C: pc, Incident: incident, b: b, owner: owner}
}

// usPerSec converts the engine's epoch seconds to the plan's epoch microseconds.
const usPerSec = 1e6

func us(ts float64) int64 { return int64(math.Round(ts * usPerSec)) }

// Principal returns the plan id of the principal keyed key (for AWS "aws/<account>/<user>"), planning it now if
// the baseline did not. Its history comes from its own stream, so it is the same whoever plans it first.
func (p *Planner) Principal(key, scope, name string) lifecycle.PrincipalID {
	return p.b.AddPrincipal(key, scope, name)
}

// Bind returns a key of principal pr that stays active from from to until (epoch seconds), holding it there:
// a planned disable inside that span moves to one second after until. false when there is none.
func (p *Planner) Bind(pr lifecycle.PrincipalID, from, until float64) (lifecycle.CredID, bool) {
	return p.b.Bind(pr, us(from), us(until), p.owner)
}

// Claim makes principal pr this incident's from at on (no baseline change of it after at) and returns its one
// key. false when pr is not quiet at at or another incident holds it.
func (p *Planner) Claim(pr lifecycle.PrincipalID, at float64) (lifecycle.CredID, bool) {
	return p.b.Claim(pr, us(at), p.owner)
}

// Revoke disables key c at at (epoch seconds) on behalf of the incident, which must have claimed its principal.
// The incident renders the record; the transition is in the plan so every later read sees the key disabled.
func (p *Planner) Revoke(c lifecycle.CredID, at float64) bool { return p.b.Revoke(c, us(at), p.owner) }

// State returns key c's state at ts as the frozen plan will report it.
func (p *Planner) State(c lifecycle.CredID, ts float64) lifecycle.State {
	return p.b.KeyState(c, us(ts))
}

// LifecyclePolicy copies the lifecycle settings into the plan's policy. The plan bakes in no numbers of its own.
func LifecyclePolicy(lc *config.Lifecycle) lifecycle.Policy {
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

// incidentPad is how far a standalone incident's plan reaches beyond the incident on each side, in seconds.
const incidentPad = 86400

// GenerateIncident builds one incident of sc at ts outside a run, for documentation and tests: a scenario on the
// older contract is generated at ts; one on Gen is planned on a plan of its own (no baseline principals, the
// World's lifecycle settings) over a window around the incident, at full scale, and generated from it. It
// returns nil when the scenario's Plan finds no subject.
func GenerateIncident(c *Ctx, sc Scenario, ts float64, incident string) []Ev {
	if sc.GenAt != nil {
		return sc.GenAt(c, ts, incident)
	}
	span := sc.SpanOf(c.World)
	s := Slot{At: ts, Until: ts + span, Scale: 1, Incident: incident}
	if sc.Plan == nil {
		return sc.Gen(c, s, nil)
	}
	b := lifecycle.NewBuilder(uint64(c.Seed), us(ts-incidentPad), us(ts+span+incidentPad), LifecyclePolicy(c.World.Identities.LifecycleSettings()))
	h, err := sc.Plan(NewPlanner(c, b, 1, incident), s)
	if err != nil {
		b.Freeze()
		return nil
	}
	prev := c.Lifecycle
	c.Lifecycle = NewLifecycle(b.Freeze())
	defer func() { c.Lifecycle = prev }()
	return sc.Gen(c, s, h)
}
