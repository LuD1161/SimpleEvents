package okta

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

func scDeactivated(c *core.Ctx, ts float64, inc string) []core.Ev {
	m := c.World.Offboarded[0]
	admin := core.Pick(c, admins(c.World))
	// No technique: deactivating an offboarded account is hygiene; there is no ATT&CK technique for it.
	kw := opts{scenario: "okta_user_deactivated", incident: inc, write: true,
		provider: "OKTA_AUTHENTICATION_PROVIDER"}
	return []core.Ev{
		ev(c, ts, &admin, "user.lifecycle.deactivate", "Deactivate Okta user", "core.user.config.user_deactivated",
			[]map[string]any{userTarget(m)},
			withDets(withURI(kw, "/api/v1/users/"+m.OktaID()+"/lifecycle/deactivate"), []string{"okta_user_deactivated"})),
		ev(c, ts+c.Uniform(1, 5), &admin, "application.user_membership.remove",
			"Remove user from application membership", "app.user_management.deactivate_user",
			[]map[string]any{appTarget(awsApp), userTarget(m)}, withURI(kw, "/api/v1/apps/"+awsApp[0]+"/users/"+m.OktaID())),
	}
}

func scMFAReset(c *core.Ctx, ts float64, inc string) []core.Ev {
	p := pickNonAdmin(c)
	admin := core.Pick(c, admins(c.World))
	sess := away(c, p, c.World.Net.Unfamiliar)
	factor := map[string]any{"id": world.OktaID("pfd", "factor:"+p.Handle), "type": "AuthenticatorEnrollment",
		"alternateId": "unknown", "displayName": "Okta Verify", "detailEntry": nil}
	return []core.Ev{
		ev(c, ts, &admin, "user.mfa.factor.reset_all", "Reset all factors for user", "core.user.factor.reset_all",
			[]map[string]any{userTarget(p)},
			withDets(opts{scenario: "okta_mfa_factor_reset", incident: inc, write: true,
				provider: "OKTA_AUTHENTICATION_PROVIDER", uri: "/api/v1/users/" + p.OktaID() + "/factors"},
				[]string{"okta_mfa_factor_reset"})),
		ev(c, ts+c.Uniform(60, 600), &p, "user.mfa.factor.activate", "Activate factor", "core.user.factor.activate",
			[]map[string]any{userTarget(p), factor},
			withDets(opts{scenario: "okta_mfa_factor_reset", incident: inc, sess: &sess, write: true,
				provider: "FACTOR_PROVIDER", credential: "OTP",
				uri: "/api/v1/users/" + p.OktaID() + "/factors"}, nil)),
		sessionStart(c, ts+c.Uniform(700, 900), p,
			opts{scenario: "okta_mfa_factor_reset", incident: inc, sess: &sess}),
	}
}

func scAdminGranted(c *core.Ctx, ts float64, inc string) []core.Ev {
	p := pickNonAdmin(c)
	return []core.Ev{grantAdmin(c, ts, p, core.Pick(c, admins(c.World)),
		opts{scenario: "okta_admin_role_granted", incident: inc,
			detections: []string{"okta_admin_role_granted"}})}
}

func scSuspicious(c *core.Ctx, ts float64, inc string) []core.Ev {
	p := core.Pick(c, c.World.ActivePeople)
	kw := opts{scenario: "okta_suspicious_session", incident: inc}
	far := away(c, p, c.World.Net.FarAway)
	out := []core.Ev{sessionStart(c, ts, p, kw)}
	t2 := ts + c.Uniform(900, 2400) // minutes later, another continent
	// The policy evaluates the far sign-in, so it reports the same new-geo/new-device facts the sign-in does,
	// and it allows rather than challenges: there is no MFA-verify event between them to answer a challenge.
	out = append(out, signOnPolicy(c, t2, p, opts{scenario: kw.scenario, incident: inc, sess: &far}, true))
	s := sessionStart(c, t2+5, p, opts{scenario: kw.scenario, incident: inc, sess: &far,
		detections: []string{"okta_impossible_travel", "okta_new_country_login"}})
	r := s.Record.(map[string]any)
	r["securityContext"].(map[string]any)["isProxy"] = true
	r["debugContext"].(map[string]any)["debugData"].(map[string]any)["behaviors"] =
		"{New Geo-Location=POSITIVE, New Device=POSITIVE}"
	out = append(out, s)
	return out
}

func pickNonAdmin(c *core.Ctx) world.Person {
	adm := admins(c.World)
	var rest []world.Person
	for _, p := range c.World.ActivePeople {
		admin := false
		for _, a := range adm {
			if a.Handle == p.Handle {
				admin = true
			}
		}
		if !admin {
			rest = append(rest, p)
		}
	}
	return core.Pick(c, rest)
}

func withDets(o opts, dets []string) opts {
	o.detections = dets
	return o
}

func withURI(o opts, uri string) opts {
	o.uri = uri
	return o
}
