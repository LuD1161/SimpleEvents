package okta

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Factor verification: the records of an Okta Identity Engine sign-in between typing the password and
// user.session.start. Every shape here (display messages, legacy event types, outcome reasons, the
// authenticationContext, targets and their detailEntry, the debugData keys) follows the captured records in
// testdata/real/records.json: one user.authentication.auth_via_mfa per factor checked, a
// system.push.send_factor_verify_push before an Okta Verify push is answered, and the answer itself made from the
// person's phone. The values are synthetic. Two deliberate departures: debugData.url equals requestUri, as on every
// other record of this source (the capture appends "?"), and the records from the sign-in browser carry the
// session's device object, as user.session.start here does (realism_known_test.go lists both device differences).

const (
	factorPassword = "PASSWORD_AS_FACTOR"
	factorPush     = "OKTA_VERIFY_PUSH"
	factorPasskey  = "FIDO_WEBAUTHN"

	mfaMessage      = "Authentication of user via MFA"
	pushMessage     = "A push was sent to a user for verification"
	factorOK        = "core.user.factor.attempt_success"
	factorFailed    = "core.user.factor.attempt_fail"
	factorProvider  = "FACTOR_PROVIDER"
	oktaCredentials = "OKTA_CREDENTIAL_PROVIDER"
	// signInWidget is debugData.oktaUserAgentExtended of a sign-in through the Okta-hosted sign-in page.
	signInWidget = "okta-auth-js/7.14.5 okta-signin-widget-7.54.0 okta-hosted"
)

// authnFlow is one sign-in attempt: who signs in, from which browser session, and the authnRequestId every record
// of the attempt shares (debugData.authnRequestId, as in the capture). o carries the label fields.
type authnFlow struct {
	p     sdk.Person
	sess  session
	authn string
	o     opts
}

func newFlow(c *sdk.Ctx, p sdk.Person, sess session, o opts) *authnFlow {
	return &authnFlow{p: p, sess: sess, authn: c.B32(24), o: o}
}

// behaviorsOf is debugData.behaviors for a session: NEGATIVE from home on the person's managed device, a new place
// on a business trip, and a new place and device for a far-away session.
func behaviorsOf(s session) string {
	switch {
	case s.away:
		return "{New Geo-Location=POSITIVE, New Device=POSITIVE}"
	case s.network == sdk.KindTravel:
		return "{New Geo-Location=POSITIVE, New Device=NEGATIVE}"
	}
	return "{New Geo-Location=NEGATIVE, New Device=NEGATIVE}"
}

// hexOf is n lowercase hex digits hashed from the run seed and parts: stable for one browser, one device.
func hexOf(c *sdk.Ctx, n int, parts ...any) string {
	sum := sha256.Sum256([]byte(fmt.Sprint(append([]any{c.Seed}, parts...)...)))
	return hex.EncodeToString(sum[:])[:n]
}

// stableUUID is a version 4 shaped UUID derived from key, for ids that belong to a person's device and never change.
func stableUUID(key string) string {
	h := sha256.Sum256([]byte(key))
	h[6] = h[6]&0x0f | 0x40
	h[8] = h[8]&0x3f | 0x80
	x := hex.EncodeToString(h[:16])
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

// fingerprint is debugData.deviceFingerprint: 32 hex digits for the browser on the session's device.
func fingerprint(c *sdk.Ctx, p sdk.Person, s session) string {
	return hexOf(c, 32, "|okta-fp|", p.Handle, "|", dtHash(c, p, s))
}

// browserDebug are the debugData keys the captured records made from the sign-in browser carry: the attempt's
// authnRequestId, Okta's behaviour and risk evaluation, the device token hash and the org's origin.
func browserDebug(c *sdk.Ctx, p sdk.Person, s session, authn string) map[string]any {
	return map[string]any{"authnRequestId": authn, "behaviors": behaviorsOf(s), "dtHash": dtHash(c, p, s),
		"origin": "https://" + c.World.OktaOrg, "risk": "{level=LOW}"}
}

// phone is the Okta Verify app on the person's iPhone, as the captured push answers name it (client.device Mobile,
// browser UNKNOWN); the trailing id is the app's device id, stable per person.
func phone(p sdk.Person) ua {
	return ua{raw: "com.okta.mobile/9.0.0 OktaDeviceSDK/0.0.1 iOS/18.2 Apple/iPhone15,2 " + stableUUID("okta-verify|"+p.Handle),
		os: "iOS", browser: "UNKNOWN", device: "Mobile"}
}

// phoneSession is where the person answers a push: their phone, wherever they are at ts (their address of the
// day), inside the sign-in's Okta session. In an attack the sign-in comes from elsewhere, the phone does not.
func phoneSession(c *sdk.Ctx, f *authnFlow, ts float64) session {
	s := home(c, f.p, ts)
	s.browser, s.sessionID, s.managed = phone(f.p), f.sess.sessionID, false
	return s
}

// Authenticator enrollments of a person (target type AuthenticatorEnrollment), ids stable per person.
func passwordEnrollment(p sdk.Person) logTarget {
	return logTarget{ID: sdk.OktaID("lae", "password:"+p.Handle), Type: "AuthenticatorEnrollment", AlternateID: "unknown",
		DisplayName: "Password"}
}

func verifyEnrollment(p sdk.Person) logTarget {
	return logTarget{ID: sdk.OktaID("pfd", "factor:"+p.Handle), Type: "AuthenticatorEnrollment", AlternateID: "unknown",
		DisplayName: "Okta Verify"}
}

func passkeyEnrollment(p sdk.Person) logTarget {
	return logTarget{ID: sdk.OktaID("fwf", "passkey:"+p.Handle), Type: "AuthenticatorEnrollment", AlternateID: "unknown",
		DisplayName: "Passkey"}
}

// withDetail is t with detailEntry d.
func withDetail(t logTarget, d map[string]any) logTarget {
	t.DetailEntry = d
	return t
}

// factorOpts are the options every auth_via_mfa record shares: the factor provider, null credentialType, no
// threatSuspected, outcome and legacy type by success.
func (f *authnFlow) factorOpts(sess *session, result, reason string) opts {
	o := f.o
	o.sess, o.provider, o.credProvider, o.noCredential, o.noThreat = sess, factorProvider, oktaCredentials, true, true
	o.result, o.reason = result, reason
	return o
}

// password is the password check of the attempt: SUCCESS, or FAILURE INVALID_CREDENTIALS for a mistyped one.
// challenged is when the password prompt was shown.
func (f *authnFlow) password(c *sdk.Ctx, ts, challenged float64, ok bool) sdk.Ev {
	o, legacy := f.factorOpts(&f.sess, "", ""), factorOK
	detail := map[string]any{"methodTypeUsed": "Password", "methodUsedVerifiedProperties": "[USER_PRESENCE]"}
	if !ok {
		o.result, o.reason, legacy = "FAILURE", "INVALID_CREDENTIALS", factorFailed
		detail = map[string]any{"methodTypeUsed": "Password"}
	}
	o.uri = "/idp/idx/challenge/answer"
	o.extraDebug = merge(browserDebug(c, f.p, f.sess, f.authn), map[string]any{"traceId": c.UUID(),
		"factor": factorPassword, "factorIntent": "AUTHENTICATION", "authenticatorMethodChallengeTime": sdk.ISOMillis(challenged)})
	return ev(c, ts, &f.p, "user.authentication.auth_via_mfa", mfaMessage, legacy,
		[]logTarget{userTarget(f.p), withDetail(passwordEnrollment(f.p), detail)}, o)
}

// passkey is a FIDO2 WebAuthn check with the platform passkey of the person's laptop; the captured record has a
// null credentialProvider.
func (f *authnFlow) passkey(c *sdk.Ctx, ts, challenged float64) sdk.Ev {
	o := f.factorOpts(&f.sess, "", "")
	o.credProvider = ""
	o.uri = "/idp/idx/challenge/answer"
	o.extraDebug = merge(browserDebug(c, f.p, f.sess, f.authn), map[string]any{"traceId": c.UUID(),
		"deviceFingerprint": fingerprint(c, f.p, f.sess), "factor": factorPasskey, "factorIntent": "AUTHENTICATION",
		"authenticatorMethodChallengeTime": sdk.ISOMillis(challenged)})
	detail := map[string]any{"aaguid": stableUUID("passkey-aaguid|" + f.p.Handle), "passkey": "true",
		"authenticatorTransports": "[internal, hybrid]", "backupEligible": "true", "methodTypeUsed": "WebAuthN",
		"methodUsedVerifiedProperties": "[USER_PRESENCE, DEVICE_BOUND, PHISHING_RESISTANT, USER_VERIFYING]"}
	return ev(c, ts, &f.p, "user.authentication.auth_via_mfa", mfaMessage, factorOK,
		[]logTarget{userTarget(f.p), withDetail(passkeyEnrollment(f.p), detail)}, o)
}

// pushSent is Okta sending an Okta Verify push for the attempt, logged against the sign-in browser's request.
func (f *authnFlow) pushSent(c *sdk.Ctx, ts float64) sdk.Ev {
	o := f.o
	o.sess, o.noCredential, o.noThreat = &f.sess, true, true
	o.uri = "/idp/idx/challenge"
	o.extraDebug = merge(browserDebug(c, f.p, f.sess, f.authn), map[string]any{"deviceCategory": "SmartPhone_IPhone",
		"devicePlatform": "IOS"})
	return ev(c, ts, &f.p, "system.push.send_factor_verify_push", pushMessage, "", []logTarget{userTarget(f.p)}, o)
}

// pushAnswer is the person approving or denying the push sent at sent, from their phone. A denial is FAILURE
// INVALID_CREDENTIALS. The captured answers carry no device object and none of the browser's keys.
func (f *authnFlow) pushAnswer(c *sdk.Ctx, ts, sent float64, approve bool) sdk.Ev {
	ph := phoneSession(c, f, ts)
	o, legacy, response := f.factorOpts(&ph, "", ""), factorOK, "OV_RESPONSE_APPROVE"
	o.deviceless = true
	detail := map[string]any{"methodTypeUsed": "Push",
		"methodUsedVerifiedProperties": "[USER_PRESENCE, DEVICE_BOUND, USER_VERIFYING, HARDWARE_PROTECTED]"}
	if !approve {
		o.result, o.reason, legacy, response = "FAILURE", "INVALID_CREDENTIALS", factorFailed, "OV_RESPONSE_DENY"
		detail = map[string]any{"methodTypeUsed": "Push"}
	}
	o.uri = "/idp/authenticators/" + sdk.OktaID("aut", "authenticator:okta_verify") + "/transactions/" + c.B32(32) + "/verify"
	dbg := map[string]any{"authnRequestId": f.authn, "traceId": c.UUID(), "factor": factorPush, "factorIntent": "AUTHENTICATION",
		"authenticatorMethodChallengeTime": sdk.ISOMillis(sent), "pushOnlyResponseType": response,
		"pushWithNumberChallengeResponseType": "OV_WITH_CHALLENGE_RESPONSE_NOT_APPLICABLE"}
	if approve {
		dbg["keyTypeUsedForAuthentication"] = "USER_VERIFYING_BIO_OR_PIN"
	}
	o.extraDebug = dbg
	return ev(c, ts, &f.p, "user.authentication.auth_via_mfa", mfaMessage, legacy,
		[]logTarget{userTarget(f.p), withDetail(verifyEnrollment(f.p), detail)}, o)
}

// pushUnanswered is Okta giving up on the push sent at sent: the sign-in page's poll reports it UNANSWERED, with a
// null legacyEventType, as captured.
func (f *authnFlow) pushUnanswered(c *sdk.Ctx, ts, sent float64) sdk.Ev {
	o := f.factorOpts(&f.sess, "UNANSWERED", "Authenticator method unanswered")
	o.uri = "/idp/idx/authenticators/poll"
	o.extraDebug = merge(browserDebug(c, f.p, f.sess, f.authn), map[string]any{"traceId": c.UUID(),
		"deviceFingerprint": fingerprint(c, f.p, f.sess), "factor": factorPush, "factorIntent": "AUTHENTICATION",
		"authenticatorMethodChallengeTime": sdk.ISOMillis(sent)})
	return ev(c, ts, &f.p, "user.authentication.auth_via_mfa", mfaMessage, "",
		[]logTarget{userTarget(f.p), withDetail(verifyEnrollment(f.p), map[string]any{"methodTypeUsed": "Get a push notification"})}, o)
}

// start is the attempt's user.session.start: SUCCESS after the last factor, FAILURE INVALID_CREDENTIALS after a
// denied push (the capture's failed sign-in follows a denial and polls the push). uri is the request it rides on.
func (f *authnFlow) start(c *sdk.Ctx, ts float64, ok bool, uri string) sdk.Ev {
	o := f.o
	o.sess, o.uri = &f.sess, uri
	if !ok {
		o.result, o.reason, o.severity = "FAILURE", "INVALID_CREDENTIALS", "WARN"
	}
	o.extraDebug = merge(map[string]any{"authnRequestId": f.authn}, o.extraDebug)
	return sessionStart(c, ts, f.p, o)
}

// ---------------------------------------------------------------- the baseline sign-in

// mfaStep is the next step of a sign-in in progress: due is the earliest time it may take an event slot.
type mfaStep struct {
	due    float64
	handle string // the person signing in: the sign-in ends unfinished once they have left (left_at)
	next   func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool)
}

// mfaPending holds the sign-ins in progress of one run, in c.Sessions.
type mfaPending struct{ steps []mfaStep }

const mfaKey = "okta.mfa"

func pending(c *sdk.Ctx) *mfaPending {
	p, ok := c.Sessions[mfaKey].(*mfaPending)
	if !ok {
		p = &mfaPending{}
		c.Sessions[mfaKey] = p
	}
	return p
}

// nextStep emits the step of a sign-in in progress that has been due longest, if one is due at ts.
func nextStep(c *sdk.Ctx, ts float64) (sdk.Ev, bool) {
	q := pending(c)
	at := -1
	for i, s := range q.steps {
		if s.due <= ts && (at < 0 || s.due < q.steps[at].due) {
			at = i
		}
	}
	if at < 0 {
		return sdk.Ev{}, false
	}
	s := q.steps[at]
	q.steps = append(q.steps[:at], q.steps[at+1:]...)
	if c.Lifecycle.Left(s.handle, ts) {
		// The person left between two steps: nobody answers the rest of the sign-in, so it ends here and the
		// slot goes to the next due step, or to routine traffic.
		return nextStep(c, ts)
	}
	e, gap, done := s.next(c, ts)
	if !done {
		q.steps = append(q.steps, mfaStep{due: ts + gap, handle: s.handle, next: s.next})
	}
	return e, true
}

// signIn starts a routine sign-in of p at ts: its first event now, the rest queued for later slots (nextStep).
func signIn(c *sdk.Ctx, ts float64, p sdk.Person) sdk.Ev {
	next := signInSteps(c, p, home(c, p, ts), c.World.Okta.MFASettings())
	e, gap, done := next(c, ts)
	if !done {
		q := pending(c)
		q.steps = append(q.steps, mfaStep{due: ts + gap, handle: p.Handle, next: next})
	}
	return e
}

// signInSteps is a sign-in as a sequence: the password (typed twice when the first try is mistyped), then the
// second factor, then user.session.start. A push is sent, then approved, denied (a failed session.start follows)
// or left unanswered (the sign-in ends there). Each step returns the least gap to the one after it.
func signInSteps(c *sdk.Ctx, p sdk.Person, sess session, m cfg.OktaMFA) func(*sdk.Ctx, float64) (sdk.Ev, float64, bool) {
	f := newFlow(c, p, sess, opts{})
	gap := func(c *sdk.Ctx, r cfg.Range) float64 { return c.Uniform(r.Min, r.Max) }
	mistyped := c.Float() < m.WrongPassword
	push := cfg.ChooseWeighted(c.Float(), m.SecondFactors.OktaVerifyPush, m.SecondFactors.FIDOWebAuthn) == 0
	u := c.Float()
	answer := "approve"
	switch {
	case !push: // a passkey has no answer to wait for
	case u < m.PushDenied:
		answer = "deny"
	case u < m.PushDenied+m.PushUnanswered:
		answer = "unanswered"
	}
	step := 0
	var last, sent float64 // when the previous step and the push happened
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		step++
		prompt := last
		if prompt == 0 {
			prompt = ts - gap(c, m.StepSeconds)
		}
		last = ts
		switch {
		case step == 1 && mistyped:
			return f.password(c, ts, prompt, false), gap(c, m.StepSeconds), false
		case step == 1 || step == 2 && mistyped:
			step = 2
			return f.password(c, ts, prompt, true), gap(c, m.StepSeconds), false
		case step == 3 && !push:
			return f.passkey(c, ts, prompt), gap(c, m.StepSeconds), false
		case step == 3:
			sent = ts
			if answer == "unanswered" {
				return f.pushSent(c, ts), gap(c, m.ExpirySeconds), false
			}
			return f.pushSent(c, ts), gap(c, m.AnswerSeconds), false
		case step == 4 && answer == "unanswered":
			return f.pushUnanswered(c, ts, sent), 0, true
		case step == 4 && push:
			return f.pushAnswer(c, ts, sent, answer == "approve"), gap(c, m.StepSeconds), false
		case step == 4: // after a passkey
			return f.start(c, ts, true, "/idp/idx/challenge/answer"), 0, true
		}
		return f.start(c, ts, answer == "approve", "/idp/idx/authenticators/poll"), 0, true
	}
}
