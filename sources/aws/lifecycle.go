package aws

import (
	"math"
	"strconv"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Credential lifecycles (experimental, identities.lifecycle). When the run has a credential plan, the baseline
// IAM user signs every call with the key the plan says its caller holds at that moment, and the plan's logged
// transitions become pinned CreateAccessKey, UpdateAccessKey and DeleteAccessKey records at their exact times.
// A call signed with a key that is no longer active is rejected at authentication and CloudTrail records nothing
// (docs/decisions.md, "A rejected key leaves no CloudTrail record"): it renders as a NoEvent label only.

// staleCallerNoise is the Label.Noise of a dead-key use by a caller that moved to the new key late: a benign
// lookalike of a revoked key being used, so an alert on it is neither a true nor a false positive.
const staleCallerNoise = "stale_access_key_caller"

// LifecyclePrincipals: the IAM user baseline scripts call as, in each account the baseline uses. Each account's
// user is its own principal, with its own keys.
func (source) LifecyclePrincipals(w *sdk.World) []sdk.PrincipalSpec {
	u := w.OwnedIamUser()
	if !w.HasAWS || u.Name == "" {
		return nil
	}
	var out []sdk.PrincipalSpec
	for _, account := range []string{w.AWSProd, w.AWSStaging} {
		if account == "" || (len(out) > 0 && out[0].Scope == account) {
			continue
		}
		out = append(out, sdk.PrincipalSpec{Key: "aws/" + account + "/" + u.Name, Scope: account, Name: u.Name})
	}
	return out
}

var _ sdk.LifecycleSource = source{}

// usPerSecond converts epoch seconds to the plan's epoch microseconds.
const usPerSecond = float64(time.Second / time.Microsecond)

// micros is ts in epoch microseconds, the plan's unit.
func micros(ts float64) int64 { return int64(math.Round(ts * usPerSecond)) }

func userARN(account, user string) string { return "arn:aws:iam::" + account + ":user/" + user }

// planUser is the baseline actor of user in account signing with key: its stable user id and its address of
// caller (one of identities.ips_per_iam_user).
func planUser(c *sdk.Ctx, user sdk.IamUser, account, key string, caller int) *Actor {
	return iamUserActor(user, account, key, c.StableIPIn(c.World.Net.Servers, "iam-ip", user.Name, strconv.Itoa(caller)),
		"AIDA"+"EXAMPLE"+c.StableB32(10, "iam-user-id", user.Name))
}

// signedUser is the baseline caller of user when the run has a credential plan: the key comes from the plan, and
// dead reports that the key is no longer active (or not yet issued), so the call is rejected unlogged.
func signedUser(c *sdk.Ctx, l *sdk.LifecyclePlan, user sdk.IamUser, account string, caller int, ts float64) (*Actor, bool) {
	p, ok := l.Principal(account, user.Name)
	if !ok {
		return nil, false
	}
	cred, st := l.View.Signing(p, uint8(caller), micros(ts))
	key := "AKIA" + "EXAMPLE" + "NEVERISSU" // a call before the principal's first key: never issued
	if cred != sdk.NoCred {
		key = l.View.Ext(cred)
	}
	a := planUser(c, user, account, key, caller)
	a.dead = st != sdk.CredActive
	return a, true
}

// deadUse is a call by a signed with a key that is no longer active: no record, a NoEvent label (auth_rejected)
// marked as stale-caller noise.
func deadUse(c *sdk.Ctx, ts float64, a *Actor, account, call string) sdk.Ev {
	if l := c.Lifecycle; l != nil {
		l.DeadUses++
	}
	user, _ := a.Identity["userName"].(string)
	l := sdk.NewNoEventLabel(Kind, ts, sdk.NoEvent{Reason: sdk.ReasonAuthRejected,
		Change:            call + " signed with access key " + a.AccessKey + ", which is no longer active: rejected at authentication",
		Resource:          userARN(account, user),
		Actor:             a.Attribution.Value,
		WouldBeVisibleVia: "nothing in CloudTrail: only the caller sees the error, so client-side logs of the script that used the key"},
		sdk.LabelOpts{Attribution: a.Attribution, Noise: staleCallerNoise})
	return sdk.Ev{TS: ts, Source: Kind, Label: l, NoEvent: true, Account: account, Region: "us-east-1"}
}

// rotationSigner is who makes a planned change to principal p's keys at: the user itself, as a rotation script,
// signing with its newest key that is active at that moment and is not the key being changed.
func rotationSigner(c *sdk.Ctx, l *sdk.LifecyclePlan, t sdk.LifecycleTransition, user sdk.IamUser, account string) *Actor {
	first, n := l.View.Creds(t.Principal)
	for i := n - 1; i >= 0; i-- {
		k := first + sdk.CredID(i)
		if k != t.Cred && l.View.CredState(k, t.At) == sdk.CredActive {
			return planUser(c, user, account, l.View.Ext(k), 0)
		}
	}
	// No other key is active (the user's first key): the owner makes the change in an IAM Identity Center session.
	set := c.World.AWSBaseline.PermissionSet.Console
	for _, p := range c.World.People {
		if p.Handle == user.Owner {
			return baselineSSO(c, float64(t.At)/usPerSecond, p, account, set, true)
		}
	}
	return planUser(c, user, account, l.View.Ext(t.Cred), 0)
}

// RenderTransition renders one logged transition of a planned key as its IAM record, carrying the timeline truth
// (entity: the IAM user; the key is a member of its accessKeys).
func (source) RenderTransition(c *sdk.Ctx, l *sdk.LifecyclePlan, t sdk.LifecycleTransition) (sdk.Ev, bool) {
	pr := l.View.Principal(t.Principal)
	account, ext := pr.Scope, l.View.Ext(t.Cred)
	user := sdk.IamUser{Name: pr.Name}
	for _, u := range c.World.IamUsers {
		if u.Name == pr.Name {
			user = u
		}
	}
	ts := float64(t.At) / usPerSecond
	a := rotationSigner(c, l, t, user, account)
	var k Call
	var action string
	var path sdk.ChangePath
	switch t.Op {
	case sdk.OpCreate:
		resp := createAccessKeyResponse(c, ts, user.Name)
		resp["accessKey"].(map[string]any)["accessKeyId"] = ext
		k = iamCall(account, "CreateAccessKey", map[string]any{"userName": user.Name})
		k.Response = resp
		action, path = "update", sdk.ChangePath{Path: "accessKeys/" + ext, Known: true, Op: "add"}
	case sdk.OpDisable:
		k = UpdateAccessKeyCall(account, user.Name, ext, KeyInactive)
		action, path = "disable", sdk.ChangePath{Path: "accessKeys/" + ext + "/status", Known: true}
	case sdk.OpDelete:
		k = DeleteAccessKeyCall(account, user.Name, ext)
		action, path = "update", sdk.ChangePath{Path: "accessKeys/" + ext, Known: true, Op: "remove"}
	default:
		return sdk.Ev{}, false
	}
	e := Event(c, ts, a, k)
	arn := userARN(account, user.Name)
	e.Changes = []sdk.Change{{Subject: arn, Entity: "aws:" + arn, Action: action, SourceAction: k.Name, ActorRaw: actorRaw(a),
		Lifetime: sdk.LifetimePreWindow, Paths: []sdk.ChangePath{path}, Cause: t.Cause.String()}}
	return e, true
}

// PreWindow is the timeline truth of the keys each planned user held at start: created (and disabled) before the
// window, so no record in the output shows it.
func (source) PreWindow(l *sdk.LifecyclePlan, start float64) []sdk.TimelineRow {
	s := micros(start)
	var out []sdk.TimelineRow
	for p := 0; p < l.View.NumPrincipals(); p++ {
		pr := l.View.Principal(sdk.PrincipalID(p))
		arn := userARN(pr.Scope, pr.Name)
		first, n := l.View.Creds(sdk.PrincipalID(p))
		for i := 0; i < n; i++ {
			k := first + sdk.CredID(i)
			created, disabled, deleted := l.View.Times(k)
			if created >= s || deleted < s {
				continue
			}
			ext := l.View.Ext(k)
			row := func(at int64, action, sourceAction string, ch sdk.TimelineChanged) sdk.TimelineRow {
				return sdk.TimelineRow{Source: Kind, SourceEventID: "pre-window:" + ext + ":" + action, Subject: arn, EntityKey: "aws:" + arn,
					OccurredAt: sdk.ISO(float64(at)/usPerSecond, false), Action: action, SourceAction: sourceAction,
					Changed: []sdk.TimelineChanged{ch}, Actor: sdk.TimelineActor{RawIdentity: arn}, PreWindow: true, TruthFormat: sdk.TruthFormat}
			}
			out = append(out, row(created, "update", "CreateAccessKey", sdk.TimelineChanged{Path: "accessKeys/" + ext, Known: true, Op: "add"}))
			if disabled < s {
				out = append(out, row(disabled, "disable", "UpdateAccessKey", sdk.TimelineChanged{Path: "accessKeys/" + ext + "/status", Known: true, Op: "set"}))
			}
		}
	}
	return out
}
