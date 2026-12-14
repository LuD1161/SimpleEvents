package aws

import (
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// revoked_key_used: an attacker holds a stolen long-lived key. They call with it, mint a backup key for the same
// user with it, and keep working; the security team disables the stolen key; the attacker's next tries with it
// are rejected (at least 60 s after the disable, past the propagation the capture saw), and the attacker pivots
// to the backup key. CloudTrail logs the first call, the CreateAccessKey, the UpdateAccessKey and the backup key's
// calls, and nothing of the rejected tries (the Outcome table): those are NoEvent labels (auth_rejected) carrying
// the incident id. The detection rides the backup key's first call: a key minted by a key that was then revoked,
// used from the same address the revoked key was.
//
// The user is claimed for the rest of the run, so no rotation contradicts the incident: it keeps the disabled
// stolen key and the backup key, two keys, as AWS allows. Timing is aws.scenarios.revoked_key_used.

const revokedName = "revoked_key_used"

// revokedPlan is what revoked_key_used's Plan secured: the user and its stolen key, and every time of the
// incident, drawn from the incident's own stream.
type revokedPlan struct {
	user                         sdk.IamUser
	account                      string
	stolen                       sdk.KeyRef
	first, backup, disable, last float64
	tries                        []float64
	pivot, pivot2                float64
}

func revokedKeyScenario() sdk.Scenario {
	return sdk.Scenario{
		Name:   revokedName,
		Source: Kind,
		Summary: "A stolen IAM user key mints a backup key, is disabled, is tried again and rejected (no record: NoEvent auth_rejected), " +
			"and the backup key takes over from the same address and makes a bucket public.",
		Detections: []string{revokedName},
		Attack:     "T1078.004",
		Class:      sdk.ClassAttack,
		Anchors:    map[string][]string{revokedName: {"AwsApiCall/GetCallerIdentity"}},
		MaxSpan:    func(w *sdk.World) float64 { return w.AWS.ScenarioSettings().RevokedKeyUsed.MaxSpan() },
		MinScale:   1, // the gap after the disable is a real-time floor: never squeezed
		Plan:       planRevoked,
		Gen:        scRevoked,
	}
}

// revokedCandidate is a user, in an account, whose key may be the stolen one.
type revokedCandidate struct {
	user    sdk.IamUser
	account string
}

// revokedCandidates are the users a stolen key may belong to: every IAM user but the one baseline scripts call as
// (its scripts would then fail with the disabled key), in a random order, staging first. The incident claims its
// user for the rest of the run, and the other IAM-user scenarios sign in prod, so staging users are rarely busy.
func revokedCandidates(c *sdk.Ctx) []revokedCandidate {
	owned := c.World.OwnedIamUser().Name
	users := slices.DeleteFunc(slices.Clone(c.World.IamUsers), func(u sdk.IamUser) bool { return u.Name == owned })
	var out []revokedCandidate
	for _, account := range []string{staging(c), prod(c)} {
		for _, u := range shuffled(c, users) {
			out = append(out, revokedCandidate{u, account})
		}
	}
	return out
}

func planRevoked(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
	c := p.C
	r := c.World.AWS.ScenarioSettings().RevokedKeyUsed
	in := func(x cfg.Range) float64 { return c.Uniform(x.Min, x.Max) * sl.Scale }
	h := revokedPlan{first: sl.At}
	h.backup = h.first + in(r.BackupAfterSeconds)
	h.disable = h.backup + in(r.DisableAfterSeconds)
	t := h.disable + in(r.DeadAfterSeconds)
	for i, n := 0, c.Range(r.Attempts.Min, r.Attempts.Max); i < n; i++ {
		if i > 0 {
			t += in(r.RetrySeconds)
		}
		h.tries = append(h.tries, t)
	}
	h.last = t
	h.pivot = h.last + in(r.PivotAfterSeconds)
	h.pivot2 = h.pivot + in(r.PivotGapSeconds)
	for _, cand := range revokedCandidates(c) {
		u := cand.user
		cred, ok := p.Claim(planned(p, u, cand.account), h.first)
		if !ok {
			continue
		}
		if !p.Revoke(cred, h.disable) {
			return nil, sdk.ErrNoSubject // a claimed user's key stays active until revoked: a plan defect
		}
		h.user, h.account, h.stolen = u, cand.account, cred
		return h, nil
	}
	return nil, sdk.ErrNoSubject
}

// keyChange is the timeline truth of a change to one access key of user, made by an incident.
func keyChange(a *Actor, account, user, name, action string, path sdk.ChangePath, inc string) []sdk.Change {
	arn := userARN(account, user)
	return []sdk.Change{{Subject: arn, Entity: "aws:" + arn, Action: action, SourceAction: name, ActorRaw: actorRaw(a),
		Lifetime: sdk.LifetimePreWindow, Paths: []sdk.ChangePath{path}, Cause: inc}}
}

// revokedTries are the calls the attacker retries with the disabled key, one per probed API family, so each
// rejection carries the error code the capture observed for it.
var revokedTries = []struct{ source, name string }{
	{"sts.amazonaws.com", "GetCallerIdentity"}, {"s3.amazonaws.com", "ListBuckets"},
	{"ec2.amazonaws.com", "DescribeRegions"}, {"iam.amazonaws.com", "ListRoles"},
}

func scRevoked(c *sdk.Ctx, sl sdk.Slot, hh sdk.Handles) []sdk.Ev {
	h := hh.(revokedPlan)
	inc, acct, user := sl.Incident, h.account, h.user
	s := scn{revokedName, inc}
	stolenID := c.Lifecycle.View.Ext(c.Lifecycle.View.Key(h.stolen))
	ip := c.IPIn(c.World.Net.Servers)
	stolen := iamUserActor(user, acct, stolenID, ip, userID(c, user.Name))
	read := func(ts float64, a *Actor, source, name string, det ...string) sdk.Ev {
		return Event(c, ts, a, Call{Source: source, Name: name, Region: "us-east-1", Account: acct, ReadOnly: true,
			Params: readParams(c, source, name, acct, "us-east-1"), Scenario: s.scenario, Incident: inc, Detections: det})
	}
	out := []sdk.Ev{read(h.first, stolen, "sts.amazonaws.com", "GetCallerIdentity")}

	// The backup key, minted with the stolen key.
	resp := createAccessKeyResponse(c, h.backup, user.Name)
	backupID, _ := resp["accessKey"].(map[string]any)["accessKeyId"].(string)
	k := iamCall(acct, "CreateAccessKey", map[string]any{"userName": user.Name})
	k.Response, k.Scenario, k.Incident = resp, s.scenario, inc
	e := Event(c, h.backup, stolen, k)
	e.Changes = keyChange(stolen, acct, user.Name, "CreateAccessKey", "update", sdk.ChangePath{Path: "accessKeys/" + backupID, Known: true, Op: "add"}, inc)
	out = append(out, e)

	// The security team disables the stolen key from the console.
	responder := SSO(c, sdk.PickPresent(c, c.World.ActivePeople, sl.Until), acct, "AdministratorAccess", true)
	k = UpdateAccessKeyCall(acct, user.Name, stolenID, KeyInactive)
	k.Scenario, k.Incident = s.scenario, inc
	e = Event(c, h.disable, responder, k)
	e.Changes = keyChange(responder, acct, user.Name, "UpdateAccessKey", "disable", sdk.ChangePath{Path: "accessKeys/" + stolenID + "/status", Known: true}, inc)
	out = append(out, e)

	// The attacker's tries with the disabled key: rejected, no record.
	why := "was disabled at " + sdk.ISO(h.disable, false)
	for i, t := range h.tries {
		call := revokedTries[i%len(revokedTries)]
		out = append(out, rejected(c, t, stolen, acct, call.source, hostPrefix(call.source)+":"+call.name, keyDisabled, why, inc, ""))
	}

	// The pivot to the backup key, from the same address: it checks who it is, then makes a bucket public.
	backup := iamUserActor(user, acct, backupID, ip, userID(c, user.Name))
	out = append(out, read(h.pivot, backup, "sts.amazonaws.com", "GetCallerIdentity"))
	b := sdk.Pick(c, c.World.Res("aws_s3_bucket", sdk.Query{Account: acct}))
	return append(out, Event(c, h.pivot2, backup, Call{Source: "s3.amazonaws.com", Name: "PutBucketAcl", Region: "us-east-1", Account: acct,
		Res: &b, Params: publicReadACL(acct, b.Name), Scenario: s.scenario, Incident: inc, Detections: []string{revokedName}}))
}
