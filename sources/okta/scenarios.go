package okta

import (
	"slices"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Run-memory keys of the planted deactivations: who was deactivated, and by which admin, in this run.
const (
	deactivatedKey   = "okta.deactivated"
	deactivatedByKey = "okta.deactivated_by"
)

// unrepeated picks one of pool that has not been picked under key in this run, so a run does not deactivate one
// person twice (or give every deactivation to one admin) while others are left. When every one of pool was
// picked, it is the one picked longest ago. The pick is remembered in c.Sessions[key]; an empty pool gives the
// zero Person.
func unrepeated(c *sdk.Ctx, key string, pool []sdk.Person) sdk.Person {
	if len(pool) == 0 {
		return sdk.Person{}
	}
	used, _ := c.Sessions[key].([]string)
	var fresh []sdk.Person
	for _, p := range pool {
		if !slices.Contains(used, p.Handle) {
			fresh = append(fresh, p)
		}
	}
	var p sdk.Person
	if len(fresh) > 0 {
		p = sdk.Pick(c, fresh)
	} else {
		at := len(used)
		for _, q := range pool {
			if i := slices.Index(used, q.Handle); i < at {
				at, p = i, q
			}
		}
		used = slices.Delete(slices.Clone(used), at, at+1)
	}
	c.Sessions[key] = append(used, p.Handle)
	return p
}

// NextDeactivated is the offboarded person, out of pool, whom the next planted deactivation targets: one not
// deactivated yet in this run while any of pool is left (see unrepeated). The offboarding story passes the
// offboarded people who still own an IAM user, so its AWS half uses that same person's key.
func NextDeactivated(c *sdk.Ctx, pool []sdk.Person) sdk.Person {
	return unrepeated(c, deactivatedKey, pool)
}

// deactivatingAdmin is the admin who performs a planted deactivation: offboarding tickets spread over the admins
// (admin_teams), so one admin does not take every one of a run's deactivations while another is available.
func deactivatingAdmin(c *sdk.Ctx) sdk.Person {
	return unrepeated(c, deactivatedByKey, admins(c.World))
}

// plainLeavers are the offboarded people the okta_user_deactivated scenario deactivates: those who left no IAM user
// behind, so the people who still own a key stay free for the offboarding story, where that key is the point.
// When every offboarded person owns one, all of them.
func plainLeavers(w *sdk.World) []sdk.Person {
	var out []sdk.Person
	for _, p := range w.Offboarded {
		if _, ok := w.IamUserOwnedBy(p.Email()); !ok {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return w.Offboarded
	}
	return out
}

// OwnDeactivation makes the deactivation of one of pool the incident's: the next person NextDeactivated picks, or
// when another incident already owns or holds that person, the next of pool who is free. The person keeps the
// left_at the plan gave them (before the window: they are offboarded), and the incident deactivates them at at,
// renders that itself and owns their cleanup. accept, when not nil, must also agree to the person (a story needs
// the person's IAM user key too). It returns the person, or sdk.ErrNoSubject.
func OwnDeactivation(p *sdk.Planner, pool []sdk.Person, at float64, accept func(sdk.Person) bool) (sdk.Person, error) {
	if len(pool) == 0 {
		return sdk.Person{}, sdk.ErrNoSubject
	}
	first := NextDeactivated(p.C, pool)
	for _, m := range append([]sdk.Person{first}, pool...) {
		f, ok := p.Person(m.Handle)
		if !ok {
			continue
		}
		left := min(float64(f.LeftAt)/usPerSecond, at)
		if p.OwnLeaveThen(m.Handle, left, at, func() bool { return accept == nil || accept(m) }) == nil {
			return m, nil
		}
	}
	return sdk.Person{}, sdk.ErrNoSubject
}

// deactivationSpan bounds okta_user_deactivated: the app removal up to 5 s after the deactivation.
const deactivationSpan = 5

func planDeactivated(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
	m, err := OwnDeactivation(p, plainLeavers(p.C.World), sl.At, nil)
	if err != nil {
		return nil, err
	}
	return m, nil
}

func scDeactivated(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev {
	ts, inc, m := sl.At, sl.Incident, h.(sdk.Person)
	admin := deactivatingAdmin(c)
	// No technique: deactivating an offboarded account is hygiene; there is no ATT&CK technique for it.
	kw := opts{scenario: "okta_user_deactivated", incident: inc, write: true,
		provider: "OKTA_AUTHENTICATION_PROVIDER"}
	return []sdk.Ev{
		deactivate(c, ts, &admin, userTarget(m), withDets(kw, []string{"okta_user_deactivated"})),
		ev(c, ts+c.Uniform(1, deactivationSpan)*sl.Scale, &admin, "application.user_membership.remove",
			"Remove user from application membership", "app.user_management.deactivate_user",
			[]logTarget{appTarget(awsApp), userTarget(m)}, withURI(kw, "/api/v1/apps/"+awsApp[0]+"/users/"+m.OktaID())),
	}
}

func scMFAReset(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	// The person enrols and signs in up to 900 s after the reset, so they must not have left by then.
	p := sdk.PickPresent(c, nonAdmins(c.World), ts+900)
	admin := sdk.Pick(c, admins(c.World))
	sess := away(c, p, attackNetwork(c, c.World.Attackers.MFAEnrolNetworks))
	factor := logTarget{ID: sdk.OktaID("pfd", "factor:"+p.Handle), Type: "AuthenticatorEnrollment",
		AlternateID: "unknown", DisplayName: "Okta Verify"}
	return []sdk.Ev{
		ev(c, ts, &admin, "user.mfa.factor.reset_all", "Reset all factors for user", "core.user.factor.reset_all",
			[]logTarget{userTarget(p)},
			withDets(opts{scenario: "okta_mfa_factor_reset", incident: inc, write: true,
				provider: "OKTA_AUTHENTICATION_PROVIDER", uri: "/api/v1/users/" + p.OktaID() + "/factors"},
				[]string{"okta_mfa_factor_reset"})),
		ev(c, ts+c.Uniform(60, 600), &p, "user.mfa.factor.activate", "Activate factor", "core.user.factor.activate",
			[]logTarget{userTarget(p), factor},
			withDets(opts{scenario: "okta_mfa_factor_reset", incident: inc, sess: &sess, write: true,
				provider: "FACTOR_PROVIDER", credential: "OTP",
				uri: "/api/v1/users/" + p.OktaID() + "/factors"}, nil)),
		sessionStart(c, ts+c.Uniform(700, 900), p,
			opts{scenario: "okta_mfa_factor_reset", incident: inc, sess: &sess}),
	}
}

func scAdminGranted(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	p := pickNonAdmin(c)
	return []sdk.Ev{grantAdmin(c, ts, p, sdk.Pick(c, admins(c.World)),
		opts{scenario: "okta_admin_role_granted", incident: inc,
			detections: []string{"okta_admin_role_granted"}})}
}

func scSuspicious(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	kw := opts{scenario: "okta_suspicious_session", incident: inc}
	far := away(c, p, attackNetwork(c, c.World.Attackers.SignInNetworks))
	out := []sdk.Ev{sessionStart(c, ts, p, kw)}
	t2 := ts + c.Uniform(900, 2400) // minutes later, another continent
	// The policy evaluates the far sign-in from the same session, so it reports the same new-geo/new-device
	// facts and the same proxy the sign-in does, and it allows rather than challenges: there is no MFA-verify
	// event between them to answer a challenge.
	out = append(out, signOnPolicy(c, t2, p, opts{scenario: kw.scenario, incident: inc, sess: &far}, false))
	return append(out, sessionStart(c, t2+5, p, opts{scenario: kw.scenario, incident: inc, sess: &far,
		detections: []string{"okta_impossible_travel", "okta_new_country_login"},
		extraDebug: map[string]any{"behaviors": "{New Geo-Location=POSITIVE, New Device=POSITIVE}"}}))
}

func pickNonAdmin(c *sdk.Ctx) sdk.Person { return sdk.Pick(c, nonAdmins(c.World)) }

func withDets(o opts, dets []string) opts {
	o.detections = dets
	return o
}

func withURI(o opts, uri string) opts {
	o.uri = uri
	return o
}
