package aws

import "github.com/LuD1161/SimpleEvents/sdk"

// The Outcome table: what AWS does with a call signed by a credential that is no longer valid, keyed by the kind of
// credential, its state and the API family called. Every row is Observed in the sandbox capture of 2026-12-12
// (docs/decisions.md, "A rejected key leaves no CloudTrail record"; the lifecycle design note, ADR-0002 section
// 5): CloudTrail recorded none of the 39 rejected calls, so no row is logged, and a dead use renders as a NoEvent
// label (auth_rejected) carrying the error code the caller saw. Every rejection was HTTP 403.

// Evidence says how a row is known.
type Evidence uint8

// Evidence levels. Only Observed rows exist today; Documented and Assumed are reserved for rows that cite only
// documentation or nothing (the design keeps Assumed rows off unless the configuration opts in).
const (
	Observed Evidence = iota + 1
	Documented
	Assumed
)

// Outcome is one row: whether CloudTrail logs the call, the error the caller gets, and the evidence.
type Outcome struct {
	Logged    bool
	ErrorCode string
	Evidence  Evidence
	Source    string
}

// credKind is the kind of credential a call is signed with.
type credKind uint8

const (
	longLivedKey credKind = iota + 1 // an IAM user's access key (AKIA)
	userSession                      // a GetSessionToken session of an IAM user (ASIA)
)

// deadState is the state of the credential a call is signed with (for a session: of its minting key or user).
type deadState uint8

const (
	credValid      deadState = iota // nothing is wrong with the credential itself
	keyDisabled                     // UpdateAccessKey Inactive
	keyDeleted                      // DeleteAccessKey
	keyUnknown                      // a key id that was never issued
	keyUserDeleted                  // the key of a deleted user, or a session of one
	sessionExpired                  // a session past its expiration
)

// apiFamily groups the services the capture probed. Calls to other services are rejected at authentication the
// same way (the check happens before the service sees the request); their error code was not observed.
type apiFamily uint8

const (
	famSTS apiFamily = iota + 1
	famIAM
	famS3
	famEC2
	famOther
)

func familyOf(eventSource string) apiFamily {
	switch eventSource {
	case "sts.amazonaws.com":
		return famSTS
	case "iam.amazonaws.com":
		return famIAM
	case "s3.amazonaws.com":
		return famS3
	case "ec2.amazonaws.com":
		return famEC2
	}
	return famOther
}

// probedCall is the call a dead caller makes when its own call's outcome is only assumed (see rejected).
const (
	probedCallSource = "sts.amazonaws.com"
	probedCall       = "sts:GetCallerIdentity"
)

const captureSource = "dataset AWS/simpleevents-deadcreds-2026-12-12 (results/summary.md); docs/decisions.md"

// rejectedKeyCode is the error a dead long-lived key, or a session of a deleted user, gets in each family.
var rejectedKeyCode = map[apiFamily]string{famSTS: "InvalidClientTokenId", famIAM: "InvalidClientTokenId", famS3: "InvalidAccessKeyId", famEC2: "AuthFailure"}

// expiredCode is the error an expired session gets in each family.
var expiredCode = map[apiFamily]string{famSTS: "ExpiredToken", famIAM: "ExpiredToken", famS3: "ExpiredToken", famEC2: "RequestExpired"}

// outcomeOf returns what happens to a call to family signed with a credential of kind in state, and whether the
// call is rejected at all. A long-lived key is rejected in every state but credValid. A GetSessionToken session
// (without MFA) outlives its minting key being disabled or deleted, until it expires, and dies with its user; IAM
// rejects it in every state, even while it works elsewhere. A family the capture did not probe is rejected the
// same way, but its error code is unknown: that row is Assumed and carries no code.
func outcomeOf(kind credKind, state deadState, family apiFamily) (Outcome, bool) {
	switch {
	case kind == userSession && family == famIAM && state != sessionExpired:
	case state == credValid:
		return Outcome{Logged: true}, false
	case kind == userSession && (state == keyDisabled || state == keyDeleted):
		return Outcome{Logged: true}, false
	}
	codes := rejectedKeyCode
	if state == sessionExpired {
		codes = expiredCode
	}
	code, ok := codes[family]
	if !ok {
		return Outcome{Evidence: Assumed, Source: "not probed: rejected at authentication like the probed services, error code unknown"}, true
	}
	return Outcome{ErrorCode: code, Evidence: Observed, Source: captureSource}, true
}

// rejected renders a call signed with a dead credential: no record (every Outcome row is unlogged), and a NoEvent
// auth_rejected label naming the call, the key, why it is dead and the error the caller got. inc is the incident
// that owns the call ("" for baseline traffic), noise the Label.Noise of a benign lookalike ("" for none).
//
// A call to a service whose row is only Assumed (not probed) is used only when
// identities.lifecycle.allow_unverified_outcomes is on, and its label says so. Off (the default), the dead caller's
// call is its first call of the day instead, sts:GetCallerIdentity, a probed family: scripts check their identity
// before they work, and the rejection is then exactly what the capture observed.
func rejected(c *sdk.Ctx, ts float64, a *Actor, account, eventSource, call string, state deadState, why, inc, noise string) sdk.Ev {
	o, _ := outcomeOf(longLivedKey, state, familyOf(eventSource))
	if o.Evidence == Assumed && !c.World.Identities.LifecycleSettings().AllowUnverifiedOutcomes {
		eventSource, call = probedCallSource, probedCall
		o, _ = outcomeOf(longLivedKey, state, famSTS)
	}
	if l := c.Lifecycle; l != nil {
		l.DeadUses++
	}
	user, _ := a.Identity["userName"].(string)
	change := call + " signed with access key " + a.AccessKey + ", which " + why + ": rejected at authentication"
	switch {
	case o.ErrorCode != "":
		change += " with " + o.ErrorCode + " (HTTP 403)"
	case o.Evidence == Assumed:
		change += " (outcome assumed: this service was not probed, so the error code is unknown)"
	}
	l := sdk.NewNoEventLabel(Kind, ts, sdk.NoEvent{Reason: sdk.ReasonAuthRejected, Change: change,
		Resource:          userARN(account, user),
		Actor:             a.Attribution.Value,
		WouldBeVisibleVia: "nothing in CloudTrail: only the caller sees the error, so client-side logs of whatever used the key"},
		sdk.LabelOpts{Attribution: a.Attribution, Noise: noise})
	if inc != "" {
		l.Incident = &inc
	}
	return sdk.Ev{TS: ts, Source: Kind, Label: l, NoEvent: true, Account: account, Region: "us-east-1"}
}
