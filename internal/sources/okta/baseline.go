package okta

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// sessionStart is a sign-in to the Okta org, through Okta's own authentication provider.
func sessionStart(c *core.Ctx, ts float64, p world.Person, o opts) core.Ev {
	o.provider = "OKTA_AUTHENTICATION_PROVIDER"
	return ev(c, ts, &p, "user.session.start", "User login to Okta", "core.user_auth.login_success", nil, o)
}

// sso is a single sign-on into one of the org's applications.
func sso(c *core.Ctx, ts float64, p world.Person, app [2]string, o opts) core.Ev {
	o.provider = "OKTA_AUTHENTICATION_PROVIDER"
	o.uri = "/app/" + world.OktaID("0oa", "sso:"+app[1]) + "/sso" // placeholder instance id; debugData is not a data contract
	return ev(c, ts, &p, "user.authentication.sso", "User single sign on to app", "app.auth.sso",
		[]map[string]any{userTarget(p), appTarget(app)}, o)
}

// oauthToken is an OAuth 2 token grant against the org's default authorization server. The grant is an API
// call, not an Okta-provider authentication, so authenticationProvider is null and the request hits the
// token endpoint.
func oauthToken(c *core.Ctx, ts float64, p world.Person, app [2]string, kind string, o opts) core.Ev {
	o.issuer = map[string]any{"id": world.OktaID("aus", "authz:default"), "type": "AUTHORIZATION_SERVER"}
	o.credential = nil
	o.uri = "/oauth2/default/v1/token"
	t := appTarget(app)
	t["detailEntry"] = map[string]any{"issuer": "https://" + c.World.OktaOrg + "/oauth2/default"} // unverified against the spec
	return ev(c, ts, &p, "app.oauth2.token.grant."+kind, "OAuth2 token granted: "+kind,
		"app.oauth2.token.grant."+kind, []map[string]any{t, userTarget(p)}, o)
}

// signOnPolicy is the org's session policy evaluating a sign-in; challenge asks for a second factor. The
// behaviors report whether the session's place and device are new: NEGATIVE from home on the person's managed
// device, POSITIVE from a far-away session.
func signOnPolicy(c *core.Ctx, ts float64, p world.Person, o opts, challenge bool) core.Ev {
	policy := map[string]any{"id": world.OktaID("00p", "policy:global-session"), "type": "PolicyEntity",
		"alternateId": "unknown", "displayName": "Default Policy", "detailEntry": nil}
	rule := map[string]any{"id": world.OktaID("0pr", "rule:default"), "type": "PolicyRule",
		"alternateId": "unknown", "displayName": "Default Rule", "detailEntry": nil}
	o.result = "ALLOW"
	if challenge {
		o.result = "CHALLENGE"
	}
	behaviors := "{New Geo-Location=NEGATIVE, New Device=NEGATIVE}"
	if o.sess != nil && o.sess.away {
		behaviors = "{New Geo-Location=POSITIVE, New Device=POSITIVE}"
	}
	o.extraDebug = map[string]any{"behaviors": behaviors, "risk": "{level=LOW}"}
	return ev(c, ts, &p, "policy.evaluate_sign_on", "Evaluation of sign-on policy", "app.auth.policy",
		[]map[string]any{policy, rule}, o)
}

// baseline is exactly one everyday event for an active person, shaped by okta.baseline in the configuration.
func baseline(c *core.Ctx, ts float64) core.Ev {
	p := core.PersonAt(c, ts)
	b := c.World.OktaBaseline
	e := b.Events
	switch core.Choose(c, e.SignIns, e.FailedSignIns, e.AppSSO, e.OAuthTokens, e.PolicyEvaluations, e.SignOuts) {
	case 0:
		return sessionStart(c, ts, p, opts{})
	case 1:
		return sessionStart(c, ts, p, opts{result: "FAILURE", reason: "INVALID_CREDENTIALS", severity: "WARN"})
	case 2:
		return sso(c, ts, p, core.Pick(c, appList), opts{})
	case 3:
		return oauthToken(c, ts, p, core.Pick(c, appList), core.Pick(c, []string{"access_token", "refresh_token"}), opts{})
	case 4:
		return signOnPolicy(c, ts, p, opts{}, c.Float() < b.MFAChallenge)
	default:
		return ev(c, ts, &p, "user.session.end", "User logout from Okta", "core.user_auth.logout_success", nil,
			opts{provider: "OKTA_AUTHENTICATION_PROVIDER", uri: "/api/v1/session"})
	}
}

// grantAdmin hands a person the Super Administrator role. The ROLE target id "SUPER_ADMIN" could not be
// confirmed from the spec's LogTarget schema (no target id catalog); unverified until real captures.
func grantAdmin(c *core.Ctx, ts float64, target, admin world.Person, o opts) core.Ev {
	role := map[string]any{"id": "SUPER_ADMIN", "type": "ROLE", "alternateId": "unknown",
		"displayName": "Super Administrator", "detailEntry": nil}
	o.provider = "OKTA_AUTHENTICATION_PROVIDER"
	o.write = true
	o.uri = "/api/v1/users/" + target.OktaID() + "/roles"
	o.extraDebug = map[string]any{"privilegeGranted": "Super administrator"}
	return ev(c, ts, &admin, "user.account.privilege.grant", "Grant user privilege", "core.user.admin_privilege.granted",
		[]map[string]any{userTarget(target), role}, o)
}
