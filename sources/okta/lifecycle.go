package okta

import (
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Credential and identity lifecycles (experimental, identities.lifecycle). Okta holds no planned principal: it is
// the identity provider, so it renders the people's planned IdP deactivations. The deactivation carries the
// offboarding time a log can show (the earlier left_at is in the timeline truth only). An incident that owns a
// leave renders its own deactivation, so the plan marks those unlogged and they never reach this source.

var _ sdk.LifecycleSource = source{}

// usPerSecond converts the plan's epoch microseconds to epoch seconds.
const usPerSecond = float64(time.Second / time.Microsecond)

// LifecyclePrincipals: none. People are planned by the engine from the World.
func (source) LifecyclePrincipals(*sdk.World) []sdk.PrincipalSpec { return nil }

// PreWindow: nothing. The people's facts before the window are written by the engine.
func (source) PreWindow(*sdk.LifecyclePlan, float64) []sdk.TimelineRow { return nil }

// RenderTransition renders a planned deactivation as user.lifecycle.deactivate, with the same builder as the
// planted deactivations, made by an Okta administrator who is at work then. It carries the person's timeline
// truth (an update of its status).
func (source) RenderTransition(c *sdk.Ctx, l *sdk.LifecyclePlan, t sdk.LifecycleTransition) (sdk.Ev, bool) {
	if t.Op != sdk.OpDeactivate || int(t.Person) >= len(c.World.People) || !c.World.HasOkta {
		return sdk.Ev{}, false
	}
	ts := float64(t.At) / usPerSecond
	pool := admins(c.World)
	if len(pool) == 0 {
		pool = c.World.ActivePeople
	}
	var admin sdk.Person
	for i := 0; i < len(pool); i++ {
		admin = sdk.Pick(c, pool)
		if !l.Left(admin.Handle, ts) {
			break
		}
	}
	a := AccountOf(c.World.People[t.Person])
	e := deactivate(c, ts, &admin, a.target(), opts{write: true, provider: "OKTA_AUTHENTICATION_PROVIDER"})
	e.Changes = a.change("update", "user.lifecycle.deactivate", admin.OktaID(), sdk.ChangePath{Path: "status", Known: true})
	e.Changes[0].ActorEntity = sdk.PersonKey(admin.Email())
	e.Changes[0].Cause = t.Cause.String()
	return e, true
}
