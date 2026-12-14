package aws

import (
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenarios on the credential plan. A scenario that signs with a long-lived IAM user key binds that key in its
// Plan: the plan picks the user's key that is active for the whole incident (holding a planned disable until the
// last use when needed), so the scenario never signs with a fresh random key, a user never holds more than two
// keys, and no successful call names a key outside its lifetime.

// BoundKey is what an IAM-user scenario's Plan secures: the user, the account it calls in and the planned key.
// Stories in other packages get one from BindUser and pass it back to the AWS half they plant.
type BoundKey struct {
	user    sdk.IamUser
	account string
	cred    sdk.KeyRef
}

// principalKey is the plan key of an IAM user in an account, the same key LifecyclePrincipals uses.
func principalKey(account, user string) string { return "aws/" + account + "/" + user }

// planned returns the plan id of user in account, planning the user now if the baseline did not.
func planned(p *sdk.Planner, user sdk.IamUser, account string) sdk.PrincipalID {
	return p.Principal(principalKey(account, user.Name), account, user.Name, user.Owner)
}

// bindUser binds a key of user in account that stays active from from to until.
func bindUser(p *sdk.Planner, user sdk.IamUser, account string, from, until float64) (BoundKey, bool) {
	if user.Name == "" || account == "" {
		return BoundKey{}, false
	}
	cred, ok := p.Bind(planned(p, user, account), from, until)
	return BoundKey{user: user, account: account, cred: cred}, ok
}

// BindUser binds a key of user in the prod account that stays active from from to until (epoch seconds), for a
// story's AWS half. false when the user has no such key or another incident holds it.
func BindUser(p *sdk.Planner, user sdk.IamUser, from, until float64) (BoundKey, bool) {
	return bindUser(p, user, prod(p.C), from, until)
}

// User is the IAM user k signs as.
func (k BoundKey) User() sdk.IamUser { return k.user }

// bindFirst binds the first of users (tried in the given order) whose key is free for the span, in account.
func bindFirst(p *sdk.Planner, users []sdk.IamUser, account string, from, until float64) (sdk.Handles, error) {
	for _, u := range users {
		if k, ok := bindUser(p, u, account, from, until); ok {
			return k, nil
		}
	}
	return nil, sdk.ErrNoSubject
}

// bindPlan is the Plan of a scenario signing as one IAM user: pick chooses the candidates (in order) and the
// account from the incident's own stream, and the key is held for the whole slot, or only at its start when the
// key itself is used once (it mints a session, which outlives the key).
func bindPlan(pick func(c *sdk.Ctx) ([]sdk.IamUser, string), whole bool) func(*sdk.Planner, sdk.Slot) (sdk.Handles, error) {
	return func(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
		users, account := pick(p.C)
		until := sl.At
		if whole {
			until = sl.Until
		}
		return bindFirst(p, users, account, sl.At, until)
	}
}

// keyedUser is the actor of an incident signing as k's user with its planned key, from a fresh address in
// networks.servers (an address the baseline never used). The user id is the user's own, the same as in baseline
// traffic.
func keyedUser(c *sdk.Ctx, k BoundKey) *Actor {
	return iamUserActor(k.user, k.account, c.Lifecycle.View.Ext(c.Lifecycle.View.Key(k.cred)), c.IPIn(c.World.Net.Servers), userID(c, k.user.Name))
}

// userID is the stable IAM user id of user.
func userID(c *sdk.Ctx, user string) string {
	return "AIDA" + "EXAMPLE" + c.StableB32(10, "iam-user-id", user)
}

// one returns the single user u as a candidate list (none when u is the zero user).
func one(u sdk.IamUser) []sdk.IamUser {
	if u.Name == "" {
		return nil
	}
	return []sdk.IamUser{u}
}

// twins are the untagged IAM users that carry only a display name, and their names (ambiguous_iam_user).
func twins(w *sdk.World) ([]sdk.IamUser, []string) {
	var users []sdk.IamUser
	var names []string
	for _, u := range w.IamUsers {
		if u.DisplayName != "" {
			users = append(users, u)
			names = append(names, u.Name)
		}
	}
	return users, names
}

// shuffled returns users in a random order drawn from c.
func shuffled(c *sdk.Ctx, users []sdk.IamUser) []sdk.IamUser {
	out := slices.Clone(users)
	c.RNG.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// The Plans of the IAM-user scenarios.
var (
	planOwned = bindPlan(func(c *sdk.Ctx) ([]sdk.IamUser, string) { return one(c.World.OwnedIamUser()), prod(c) }, true)
	// The key is used once, to mint a session; the session outlives a disable or delete of the key.
	planOwnedOnce = bindPlan(func(c *sdk.Ctx) ([]sdk.IamUser, string) { return one(c.World.OwnedIamUser()), prod(c) }, false)
	planUntagged  = bindPlan(func(c *sdk.Ctx) ([]sdk.IamUser, string) {
		return one(c.World.UntaggedIamUser()), sdk.Pick(c, []string{prod(c), staging(c)})
	}, true)
	planTwin = bindPlan(func(c *sdk.Ctx) ([]sdk.IamUser, string) {
		users, _ := twins(c.World)
		return shuffled(c, users), prod(c)
	}, true)
)

// offboardedUsers are the IAM users whose owner is offboarded, in configuration order.
func offboardedUsers(w *sdk.World) []sdk.IamUser {
	var out []sdk.IamUser
	for _, p := range w.Offboarded {
		if u, ok := w.IamUserOwnedBy(p.Email()); ok {
			out = append(out, u)
		}
	}
	return out
}

// planOffboarded binds a key, active for the whole incident, of an IAM user whose owner is offboarded: one whose
// cleanup the plan missed, or that is not cleaned up yet. When every such key is gone, the incident takes over
// one owner's offboarding (same left_at and deactivation, but the cleanup is the incident's, and it never comes),
// the last owner first so the offboarding story keeps the others, and binds that user's key.
func planOffboarded(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
	users := offboardedUsers(p.C.World)
	if k, err := bindFirst(p, users, prod(p.C), sl.At, sl.Until); err == nil {
		return k, nil
	}
	for i := len(users) - 1; i >= 0; i-- {
		u := users[i]
		var handle string
		for _, q := range p.C.World.Offboarded {
			if q.Email() == u.Owner {
				handle = q.Handle
			}
		}
		f, ok := p.Person(handle)
		if !ok {
			continue
		}
		var deact float64 // none planned
		if f.DeactivatedAt < sdk.LifecycleNever {
			deact = float64(f.DeactivatedAt) / usPerSecond
		}
		var k BoundKey
		if p.OwnLeaveThen(handle, float64(f.LeftAt)/usPerSecond, deact, func() bool {
			var ok bool
			k, ok = bindUser(p, u, prod(p.C), sl.At, sl.Until)
			return ok
		}) == nil {
			return k, nil
		}
	}
	return nil, sdk.ErrNoSubject
}
