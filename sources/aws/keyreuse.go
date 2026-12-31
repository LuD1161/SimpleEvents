package aws

import (
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// Reused access key id (aws.events.reused_access_key). In real CloudTrail, STS access key ids are not unique
// forever: AWS can hand the same ASIA... id to two unrelated sessions, hours apart. When it does, a tool that
// attributes a key id to a single actor by joining on userIdentity.accessKeyId alone names the wrong actor for the
// second session. This optional, off-by-default event plants that case: the first session and sign-in are logged;
// after it expires, the second session's sign-in is absent, but another logged session has the same session ARN
// and a different key. The second session's calls reuse the first session's key. The answer key attributes those
// calls to their actual second-role session, so a key-only join is wrong while an ARN-aware join can still succeed.

// The gap between the two sessions, longer than a session (sessionCreds lasts an hour), so the first session's
// creation and expiry fall entirely before the second's. The two roles are two distinct IAM roles of the world
// (aws.resources iam_roles), picked by reusedKeyRoles; the case is the mechanic, aws.events.reused_access_key
// only plans how often it appears. A whole number of hours, in seconds, so no float literal looks like a rate.
const reusedKeyGapSeconds = 4 * 60 * 60

// reusedKeyRoles picks the two distinct IAM roles of the world whose sessions will share one access key id.
// false when the world has fewer than two.
func reusedKeyRoles(w *sdk.World) (first, second string, ok bool) {
	for _, r := range w.Resources {
		if r.Kind != "aws_iam_role" || r.Name == "" {
			continue
		}
		if first == "" {
			first = r.Name
		} else if r.Name != first {
			return first, r.Name, true
		}
	}
	return "", "", false
}

// reusedKeyID is the ASIA... access key id both sessions of one case carry. It is derived from the account and a
// per-case nonce, not the time, so the two steps that use it (hours apart) produce the same id and every case gets
// its own. The ASIA prefix and the EXAMPLE marker match every other temporary key the source mints (see key).
func reusedKeyID(c *sdk.Ctx, account string, nonce uint64) string {
	return "ASIA" + "EXAMPLE" + c.StableB32(9, "reused-access-key", account, strconv.FormatUint(nonce, 10))
}

// reusedKeyCaller is the IAM Identity Center session that assumes one of the case's roles: person, with the
// console permission set (any valid set grants an AssumeRole and a read). A fresh session of its own, so its own
// access key never collides with the reused one.
func reusedKeyCaller(c *sdk.Ctx, account string, person sdk.Person) *Actor {
	return SSO(c, person, account, c.World.AWS.Baseline.PermissionSet.Console, false)
}

// reusedKeyPerson picks the active person at offset off in a stable order seeded by nonce, so the two sessions of a
// case belong to two different people whenever the company has more than one.
func reusedKeyPerson(c *sdk.Ctx, nonce uint64, off int) sdk.Person {
	people := c.World.ActivePeople
	if len(people) == 0 {
		return sdk.PersonAt(c, 0)
	}
	return people[(nonce+uint64(off))%uint64(len(people))]
}

// assumeRoleReusing is assumeRole with the new session's access key id supplied rather than minted: the AssumeRole
// response hands out id k, and every later call by the returned session carries it. The two sessions of a reused-key
// case are built with the same k, which is what the case is about.
func assumeRoleReusing(c *sdk.Ctx, ts float64, caller *Actor, account, roleName, session string, attr sdk.Attribution, k string) (sdk.Ev, *Actor) {
	rid := roleID(c)
	roleARN := "arn:aws:iam::" + account + ":role/" + roleName
	sessionARN := "arn:aws:sts::" + account + ":assumed-role/" + roleName + "/" + session
	e := Event(c, ts, caller, Call{Source: "sts.amazonaws.com", Name: "AssumeRole", Region: "us-east-1", Account: account,
		Params:    map[string]any{"roleArn": roleARN, "roleSessionName": session, "durationSeconds": 3600},
		Response:  map[string]any{"credentials": sessionCreds(c, ts, k), "assumedRoleUser": map[string]any{"assumedRoleId": rid + ":" + session, "arn": sessionARN}},
		Resources: []any{roleResource(account, roleARN)}, ReadOnly: true})
	actor := &Actor{Kind: "assumed", IP: caller.IP, UA: caller.UA, ExecEnv: caller.ExecEnv, Attribution: attr, AccessKey: k, Identity: map[string]any{
		"type": "AssumedRole", "principalId": rid + ":" + session, "arn": sessionARN, "accountId": account, "accessKeyId": k,
		"sessionContext": map[string]any{
			"sessionIssuer": issuer("Role", rid, roleARN, account, roleName),
			"attributes":    attrs(sdk.ISO(ts, false), "false")}}}
	if e.Label.EventID != nil {
		actor.session = *e.Label.EventID // this AssumeRole row is the evidence chain for the role session's person
	}
	return e, actor
}

// reusedKeyAttr attributes a session to the person who assumed the role, through that role: the role differs
// between the two sessions, so the two attributions differ even when the person does not.
func reusedKeyAttr(person sdk.Person, role string) sdk.Attribution {
	return sdk.Attribution{Kind: "person", Value: person.Email(), Confidence: "medium", Via: []string{"role/" + role}}
}

// reusedKeyWrite is a successful write by a session, carrying its reused access key id in
// userIdentity.accessKeyId: a real change with a timeline-truth row whose actor is this session's, the event a
// key-id-only join misattributes.
func reusedKeyWrite(c *sdk.Ctx, ts float64, a *Actor, account, value string) sdk.Ev {
	arn := "arn:aws:ssm:us-east-1:" + account + ":parameter/reused-key-case"
	return Event(c, ts, a, Call{Source: "ssm.amazonaws.com", Name: "PutParameter", Region: "us-east-1", Account: account,
		Params:    map[string]any{"name": "/reused-key-case", "type": "String", "value": value},
		Resources: []any{map[string]any{"ARN": arn, "type": "AWS::SSM::Parameter", "accountId": account}}})
}

// reusedKeySeq emits one reused-key case for account: a first role's session assumes and writes, then after the
// first session expires a second role's sign-in is absent while a different logged session has the same ARN. The
// second session writes with the first session's key id. nonce seeds the shared key id and the two people, so each
// case is its own.
func reusedKeySeq(account, firstRole, secondRole string, nonce uint64) cadence.Next {
	var (
		reusedID                string
		firstActor, secondActor *Actor
		step                    int
		gapSec                  = float64(reusedKeyGapSeconds)
	)
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		switch step {
		case 0: // first session: one role assumed, its key minted into id key
			reusedID = reusedKeyID(c, account, nonce)
			p := reusedKeyPerson(c, nonce, 0)
			e, a := assumeRoleReusing(c, ts, reusedKeyCaller(c, account, p), account, firstRole, p.Email(),
				reusedKeyAttr(p, firstRole), reusedID)
			firstActor = a
			step++
			return e, 60, false
		case 1: // first session writes, then expires over the gap
			step++
			return reusedKeyWrite(c, ts, firstActor, account, firstRole), gapSec, false
		case 2: // the second session's sign-in is missing; a different key logs the same role/session ARN
			p := reusedKeyPerson(c, nonce, 1)
			session := p.Email()
			loggedKey := key(c, true)
			for loggedKey == reusedID {
				loggedKey = key(c, true)
			}
			e, _ := assumeRoleReusing(c, ts, reusedKeyCaller(c, account, p), account, secondRole, session,
				reusedKeyAttr(p, secondRole), loggedKey)
			_, secondActor = assumeRoleReusing(c, ts, reusedKeyCaller(c, account, p), account, secondRole, session,
				reusedKeyAttr(p, secondRole), reusedID)
			step++
			return e, 60, false
		default: // second session writes: the change the naive join links to the first actor
			e := reusedKeyWrite(c, ts, secondActor, account, secondRole)
			// The reused key is the trap: a key-only join points this change at the first session's
			// person. Keep the second session's expected actor through its AssumeRole evidence, and
			// record the first person as a known false link for this write.
			if firstActor != nil && firstActor.Attribution.Value != "" && firstActor.Attribution.Value != secondActor.Attribution.Value && len(e.Changes) > 0 {
				e.Changes[0].ActorNot = sdk.PersonKey(firstActor.Attribution.Value)
			}
			return e, 0, true
		}
	}
}
