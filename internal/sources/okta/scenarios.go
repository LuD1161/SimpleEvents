package okta

import (
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

func scDeactivated(c *core.Ctx, ts float64, inc string) []core.Ev {
	m := c.World.Offboarded[0]
	admin := core.Pick(c, admins(c.World))
	story := ""
	kw := opts{scenario: "okta_user_deactivated", incident: inc, write: true, story: story}
	dets := []string{"okta_user_deactivated"}
	if story != "" {
		dets = nil
	}
	return []core.Ev{
		ev(c, ts, &admin, "user.lifecycle.deactivate", "Deactivate Okta user", "core.user.config.user_deactivated",
			[]map[string]any{userTarget(m)}, withDets(kw, dets)),
		ev(c, ts+c.Uniform(1, 5), &admin, "application.user_membership.remove",
			"Remove user from application membership", "app.user_management.deactivate_user",
			[]map[string]any{appTarget(awsApp), userTarget(m)}, kw),
	}
}

func scMFAReset(c *core.Ctx, ts float64, inc string) []core.Ev {
	p := pickNonAdmin(c)
	admin := core.Pick(c, admins(c.World))
	kw := opts{scenario: "okta_mfa_factor_reset", incident: inc}
	sess := away(c, p, "192.0.2")
	factor := map[string]any{"id": world.OktaID("uft", "factor:"+p.Handle), "type": "AuthenticatorEnrollment",
		"alternateId": "unknown", "displayName": "Okta Verify", "detailEntry": nil}
	return []core.Ev{
		ev(c, ts, &admin, "user.mfa.factor.reset_all", "Reset all factors for user", "core.user.factor.reset_all",
			[]map[string]any{userTarget(p)}, withDets(opts{scenario: kw.scenario, incident: inc, write: true},
				[]string{"okta_mfa_factor_reset"})),
		ev(c, ts+c.Uniform(60, 600), &p, "user.mfa.factor.activate", "Activate factor", "core.user.factor.activate",
			[]map[string]any{userTarget(p), factor},
			withDets(opts{scenario: kw.scenario, incident: inc, sess: &sess, write: true,
				provider: "FACTOR_PROVIDER", credential: "OTP"}, nil)),
		sessionStart(c, ts+c.Uniform(700, 900), p,
			opts{scenario: kw.scenario, incident: inc, sess: &sess}),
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
	far := away(c, p, "198.51.100")
	out := []core.Ev{sessionStart(c, ts, p, kw)}
	t2 := ts + c.Uniform(900, 2400) // minutes later, another continent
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
