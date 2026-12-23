package okta

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// sessionStart is a sign-in to the Okta org, through Okta's own authentication provider. A failed one has
// legacyEventType core.user_auth.login_failed, as captured. Its debugData carries the keys the captured sign-ins
// do: the sign-in attempt's authnRequestId (a fresh one unless the caller's extraDebug names the attempt's),
// Okta's behaviour and risk evaluation, the device token hash and the org's origin, and from the person's own
// browser the browser fingerprint and the sign-in page's user agent (a script has neither).
func sessionStart(c *sdk.Ctx, ts float64, p sdk.Person, o opts) sdk.Ev {
	o.provider = "OKTA_AUTHENTICATION_PROVIDER"
	if o.sess == nil {
		s := home(c, p, ts)
		o.sess = &s
	}
	legacy := "core.user_auth.login_success"
	if o.result == "FAILURE" {
		legacy = "core.user_auth.login_failed"
	}
	dbg := browserDebug(c, p, *o.sess, c.B32(24))
	if !o.sess.foreign {
		dbg["deviceFingerprint"], dbg["oktaUserAgentExtended"] = fingerprint(c, p, *o.sess), signInWidget
	}
	o.extraDebug = merge(dbg, o.extraDebug)
	return ev(c, ts, &p, "user.session.start", "User login to Okta", legacy, nil, o)
}

// sso is a single sign-on into one of the org's applications.
func sso(c *sdk.Ctx, ts float64, p sdk.Person, app [2]string, o opts) sdk.Ev {
	o.provider = "OKTA_AUTHENTICATION_PROVIDER"
	o.uri = "/app/" + sdk.OktaID("0oa", "sso:"+app[1]) + "/sso" // placeholder instance id; debugData is not a data contract
	return ev(c, ts, &p, "user.authentication.sso", "User single sign on to app", "app.auth.sso",
		[]logTarget{userTarget(p), appTarget(app)}, o)
}

// oauthToken is an OAuth 2 token grant against the org's default authorization server. The grant is an API
// call, not an Okta-provider authentication, so authenticationProvider is null and the request hits the
// token endpoint. credentialType is PASSWORD, as on every event a person makes; the spec's LogCredentialType also
// has "OAuth 2.0", and which one a token grant carries is unverified until a real capture.
func oauthToken(c *sdk.Ctx, ts float64, p sdk.Person, app [2]string, kind string, o opts) sdk.Ev {
	o.issuer = &logIssuer{ID: sdk.OktaID("aus", "authz:default"), Type: "AUTHORIZATION_SERVER"}
	o.uri = "/oauth2/default/v1/token"
	t := appTarget(app)
	t.DetailEntry = map[string]any{"issuer": "https://" + c.World.OktaOrg + "/oauth2/default"} // unverified against the spec
	return ev(c, ts, &p, "app.oauth2.token.grant."+kind, "OAuth2 token granted: "+kind,
		"app.oauth2.token.grant."+kind, []logTarget{t, userTarget(p)}, o)
}

// signOnPolicy is the org's session policy evaluating a sign-in; challenge asks for a second factor. The
// behaviors report whether the session's place and device are new: NEGATIVE from home on the person's managed
// device, POSITIVE from a far-away session.
func signOnPolicy(c *sdk.Ctx, ts float64, p sdk.Person, o opts, challenge bool) sdk.Ev {
	policy := logTarget{ID: sdk.OktaID("00p", "policy:global-session"), Type: "PolicyEntity",
		AlternateID: "unknown", DisplayName: "Default Policy"}
	rule := logTarget{ID: sdk.OktaID("0pr", "rule:default"), Type: "PolicyRule",
		AlternateID: "unknown", DisplayName: "Default Rule"}
	o.result = "ALLOW"
	if challenge {
		o.result = "CHALLENGE"
	}
	if o.sess == nil {
		s := home(c, p, ts)
		o.sess = &s
	}
	o.extraDebug = map[string]any{"behaviors": behaviorsOf(*o.sess), "risk": "{level=LOW}", "dtHash": dtHash(c, p, *o.sess)}
	return ev(c, ts, &p, "policy.evaluate_sign_on", "Evaluation of sign-on policy", "app.auth.policy",
		[]logTarget{policy, rule}, o)
}

// dtHash is the debugData dtHash of a sign-on policy evaluation: 64 lowercase hex digits, the form of a real
// policy.evaluate_sign_on capture (Splunk attack_data, okta_cookie.log). It hashes the browser's device token, so
// it is stable for one person's browser on one device: the usual laptop at home, on the VPN or travelling, and a
// different one for a far-away session on an unmanaged device.
func dtHash(c *sdk.Ctx, p sdk.Person, s session) string {
	device := "own"
	if s.away || s.foreign {
		device = "away:" + s.sessionID
	}
	sum := sha256.Sum256([]byte(fmt.Sprint(c.Seed, "|okta-dt|", p.Handle, "|", device, "|", s.browser.raw)))
	return hex.EncodeToString(sum[:])
}

// baseline is exactly one everyday event for an active person, shaped by okta.baseline in the configuration.
func baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	if e, ok := queue(c).Next(c, ts); ok {
		return e
	}
	if e, ok := nextStep(c, ts); ok { // the next step of a sign-in in progress
		return e
	}
	p := sdk.PersonAt(c, ts)
	b := c.World.OktaBaseline
	e := b.Events
	switch sdk.Choose(c, e.SignIns, e.FailedSignIns, e.OutsideFailed, e.AppSSO, e.OAuthTokens, e.PolicyEvaluations, e.SignOuts) {
	case 0:
		return signIn(c, ts, p)
	case 1:
		return sessionStart(c, ts, p, opts{result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN"})
	case 2:
		return outsideFailure(c, ts, sdk.PickPresent(c, c.World.ActivePeople, ts))
	case 3:
		return sso(c, ts, p, sdk.Pick(c, appList), opts{})
	case 4:
		kind := "access_token"
		if c.Float() < b.RefreshTokens {
			kind = "refresh_token"
		}
		return oauthToken(c, ts, p, sdk.Pick(c, appList), kind, opts{})
	case 5:
		return signOnPolicy(c, ts, p, opts{}, c.Float() < b.MFAChallenge)
	default:
		return ev(c, ts, &p, "user.session.end", "User logout from Okta", "core.user_auth.logout_success", nil,
			opts{provider: "OKTA_AUTHENTICATION_PROVIDER", uri: "/api/v1/session"})
	}
}

// outsideFailure is a failed sign-in for an employee's address by someone outside the company: a credential
// stuffing or password spraying script on a hosting or unfamiliar network (okta.baseline.outside_networks). It is
// hostile background, not a planted incident: its label stays scenario baseline with no detections, attributed to
// nobody (the employee did not act), and is marked noise credential_stuffing, so a scorer counts an alert on it as
// neither a true nor a false positive. It carries no device: the request did not come from the employee's laptop.
func outsideFailure(c *sdk.Ctx, ts float64, p sdk.Person) sdk.Ev {
	s := away(c, p, attackNetwork(c, c.World.OktaBaseline.OutsideNetworks))
	s.browser, s.foreign = scriptUA, true
	return sessionStart(c, ts, p, opts{sess: &s, result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN",
		attribution: &sdk.Attribution{Kind: "none", Confidence: "none"}, noise: NoiseCredentialStuffing})
}

// NoiseCredentialStuffing is the Label.Noise of outsideFailure's sign-ins.
const NoiseCredentialStuffing = "credential_stuffing"

// roleAssignedTarget is the marker Okta writes between the grantee and the role on a user.account.privilege.grant,
// and roleUnassignedTarget its counterpart on a privilege.revoke that strips every privilege; both appear in the
// captured records (realism testdata).
var (
	roleAssignedTarget = logTarget{ID: "ROLE_ASSIGNED", Type: "ROLE_ASSIGNED", AlternateID: "unknown",
		DisplayName: "Role Assigned"}
	roleUnassignedTarget = logTarget{ID: "ROLE_UNASSIGNED_ALL_PRIVILEGES_REVOKED", Type: "ROLE_UNASSIGNED_ALL_PRIVILEGES_REVOKED",
		AlternateID: "unknown", DisplayName: "All Privileges revoked from User. User has no admin privileges"}
)

// roleGrantTargets is the target list of a role grant or revoke, as the captured records carry it: the grantee,
// then Okta's assign/unassign marker, then the role.
func roleGrantTargets(user, role logTarget, revoke bool) []logTarget {
	marker := roleAssignedTarget
	if revoke {
		marker = roleUnassignedTarget
	}
	return []logTarget{user, marker, role}
}

// grantAdmin hands a person the Super Administrator role. The ROLE target id "SUPER_ADMIN" could not be
// confirmed from the spec's LogTarget schema (no target id catalog); unverified until real captures.
func grantAdmin(c *sdk.Ctx, ts float64, target, admin sdk.Person, o opts) sdk.Ev {
	role := logTarget{ID: "SUPER_ADMIN", Type: "ROLE", AlternateID: "unknown", DisplayName: "Super Administrator"}
	o.provider = "OKTA_AUTHENTICATION_PROVIDER"
	o.write = true
	o.uri = "/api/v1/users/" + target.OktaID() + "/roles"
	o.extraDebug = map[string]any{"privilegeGranted": "Super administrator"}
	return ev(c, ts, &admin, "user.account.privilege.grant", "Grant user privilege", "core.user.admin_privilege.granted",
		roleGrantTargets(userTarget(target), role, false), o)
}

// ---------------------------------------------------------------- lookalikes

// Benign sequences that resemble planted attacks (okta.lookalikes). They follow the clock, not -n, and carry no
// detections. Rates and gaps are configuration.

func queue(c *sdk.Ctx) *cadence.Queue {
	return cadence.For(c, "okta.cadence", func() *cadence.Queue {
		return cadence.NewQueue("okta", c.World.Okta.Schedule, c.World, plan)
	})
}

func plan(w *sdk.World) []cadence.Spec {
	l := w.Okta.Lookalikes
	return []cadence.Spec{
		{Kind: "lookalikes.helpdesk_mfa_reset", Rate: l.HelpdeskMFAReset.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("helpdesk_mfa_reset", helpdeskReset())}
		}},
		{Kind: "lookalikes.mistyped_password", Rate: l.MistypedPassword.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("mistyped_password", mistypedPassword(cadence.IntIn(r, l.MistypedPassword.Failures)))}
		}},
		{Kind: "lookalikes.temporary_admin_grant", Rate: l.TemporaryAdmin.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("temporary_admin_grant", temporaryAdminGrant())}
		}},
		{Kind: "lookalikes.test_account_cleanup", Rate: l.TestAccounts.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("test_account_cleanup", testAccountCleanup())}
		}},
	}
}

// helpdeskReset is the lookalike of okta_mfa_factor_reset: a security-team admin resets a person's factors for
// a helpdesk ticket (lost phone), and the person re-enrols minutes later from their usual address on their own
// managed laptop, then signs in. The attack re-enrols from an unfamiliar network on an unmanaged device.
func helpdeskReset() cadence.Next {
	var p, admin sdk.Person
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		h := c.World.Okta.Lookalikes.HelpdeskMFAReset
		horizon := h.EnrolAfterSeconds.Max + h.SignInAfterSeconds.Max
		step++
		switch step {
		case 1:
			p, admin = nonAdminFree(c, ts, horizon), sdk.PickFree(c, admins(c.World), ts, horizon)
			return ev(c, ts, &admin, "user.mfa.factor.reset_all", "Reset all factors for user", "core.user.factor.reset_all",
				[]logTarget{userTarget(p)}, opts{write: true, provider: "OKTA_AUTHENTICATION_PROVIDER",
					uri: "/api/v1/users/" + p.OktaID() + "/factors"}), cadence.Gap(c, h.EnrolAfterSeconds), false
		case 2:
			factor := logTarget{ID: sdk.OktaID("pfd", "factor:"+p.Handle), Type: "AuthenticatorEnrollment",
				AlternateID: "unknown", DisplayName: "Okta Verify"}
			return ev(c, ts, &p, "user.mfa.factor.activate", "Activate factor", "core.user.factor.activate",
				[]logTarget{userTarget(p), factor}, opts{write: true, provider: "FACTOR_PROVIDER", credential: "OTP",
					uri: "/api/v1/users/" + p.OktaID() + "/factors"}), cadence.Gap(c, h.SignInAfterSeconds), false
		}
		return sessionStart(c, ts, p, opts{}), 0, true
	}
}

// nonAdminFree is a person outside okta.admin_teams who is not travelling for the next horizon seconds.
func nonAdminFree(c *sdk.Ctx, ts, horizon float64) sdk.Person {
	return sdk.PickFree(c, nonAdmins(c.World), ts, horizon)
}

// mistypedPassword is one to three failed sign-ins and then a success, all from the person's usual address and
// session: a typo, not a guessing attack.
func mistypedPassword(fails int) cadence.Next {
	var p sdk.Person
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		g := c.World.Okta.Lookalikes.MistypedPassword.GapSeconds
		if step == 0 {
			p = sdk.PersonFor(c, ts, float64(fails)*g.Max)
		}
		step++
		if step <= fails {
			return sessionStart(c, ts, p, opts{result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN"}), cadence.Gap(c, g), false
		}
		return sessionStart(c, ts, p, opts{}), 0, true
	}
}
