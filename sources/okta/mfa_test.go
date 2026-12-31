package okta

import (
	"slices"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// signInsOnly is a world whose routine Okta traffic is successful sign-ins alone, with the factors m and no
// lookalikes.
func signInsOnly(m cfg.OktaMFA) *sdk.World {
	return worldWith(func(o *cfg.Okta) {
		o.Baseline.Events = cfg.OktaEvents{SignIns: 1}
		o.Baseline.MFA = &m
		o.Lookalikes.HelpdeskMFAReset.Rate = perDay(0)
		o.Lookalikes.MistypedPassword.Rate = perDay(0)
		o.Lookalikes.TemporaryAdmin.Rate = perDay(0)
		o.Lookalikes.TestAccounts.Rate = perDay(0)
	})
}

// step is one record of a sign-in attempt as "eventType/result[/factor]".
func step(r map[string]any) string {
	s := r["eventType"].(string) + "/" + at(r, "outcome.result").(string)
	if f, ok := at(r, "debugContext.debugData.factor").(string); ok {
		s += "/" + f
	}
	return s
}

// attempts groups the baseline records of w by sign-in attempt (debugData.authnRequestId), in emitted order. Only
// attempts that start in the run are kept: their first record is the first password check.
func attempts(t *testing.T, w *sdk.World, n int) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	for _, e := range runBaseline(sdk.NewCtx(5, w), n, 30) {
		r := rec(e)
		id, ok := at(r, "debugContext.debugData.authnRequestId").(string)
		if !ok {
			t.Fatalf("%s carries no authnRequestId", r["eventType"])
		}
		out[id] = append(out[id], r)
	}
	if len(out) < 20 {
		t.Fatalf("only %d sign-in attempts", len(out))
	}
	return out
}

func base() cfg.OktaMFA {
	return cfg.OktaMFA{SecondFactors: cfg.OktaFactors{OktaVerifyPush: 1}, StepSeconds: cfg.Range{Min: 1, Max: 5},
		AnswerSeconds: cfg.Range{Min: 3, Max: 10}, ExpirySeconds: cfg.Range{Min: 60, Max: 90}}
}

// Each knob of okta.baseline.mfa gives the sequence of records the captured sign-ins show, in that order, and all
// records of one attempt share its authnRequestId and Okta session.
func TestSignInFactorSequences(t *testing.T) {
	t.Parallel()
	pass, push := "user.authentication.auth_via_mfa/SUCCESS/PASSWORD_AS_FACTOR", "system.push.send_factor_verify_push/SUCCESS"
	cases := []struct {
		name string
		set  func(m *cfg.OktaMFA)
		want []string
	}{
		{"approved push", func(*cfg.OktaMFA) {}, []string{pass, push, "user.authentication.auth_via_mfa/SUCCESS/OKTA_VERIFY_PUSH",
			"user.session.start/SUCCESS"}},
		{"denied push", func(m *cfg.OktaMFA) { m.PushDenied = 1 }, []string{pass, push,
			"user.authentication.auth_via_mfa/FAILURE/OKTA_VERIFY_PUSH", "user.session.start/FAILURE"}},
		{"unanswered push", func(m *cfg.OktaMFA) { m.PushUnanswered = 1 }, []string{pass, push,
			"user.authentication.auth_via_mfa/UNANSWERED/OKTA_VERIFY_PUSH"}},
		{"passkey", func(m *cfg.OktaMFA) { m.SecondFactors = cfg.OktaFactors{FIDOWebAuthn: 1} }, []string{pass,
			"user.authentication.auth_via_mfa/SUCCESS/FIDO_WEBAUTHN", "user.session.start/SUCCESS"}},
		{"mistyped password", func(m *cfg.OktaMFA) { m.WrongPassword = 1; m.SecondFactors = cfg.OktaFactors{FIDOWebAuthn: 1} },
			[]string{"user.authentication.auth_via_mfa/FAILURE/PASSWORD_AS_FACTOR", pass,
				"user.authentication.auth_via_mfa/SUCCESS/FIDO_WEBAUTHN", "user.session.start/SUCCESS"}},
	}
	for _, tc := range cases {
		m := base()
		tc.set(&m)
		complete := 0
		for id, recs := range attempts(t, signInsOnly(m), 600) {
			var got []string
			for _, r := range recs {
				got = append(got, step(r))
			}
			if got[0] != tc.want[0] {
				continue // began before the run's first slot: none do, but stay robust
			}
			if len(got) < len(tc.want) { // still in progress when the run ended
				if !slices.Equal(got, tc.want[:len(got)]) {
					t.Fatalf("%s: attempt %s is %v, want a prefix of %v", tc.name, id, got, tc.want)
				}
				continue
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("%s: attempt %s is %v, want %v", tc.name, id, got, tc.want)
			}
			complete++
			sess := at(recs[0], "authenticationContext.externalSessionId")
			for _, r := range recs {
				if at(r, "authenticationContext.externalSessionId") != sess || at(r, "actor.id") != at(recs[0], "actor.id") {
					t.Fatalf("%s: one attempt spans sessions or people", tc.name)
				}
			}
		}
		if complete < 20 {
			t.Fatalf("%s: only %d complete attempts", tc.name, complete)
		}
	}
}

// The shapes of the factor records follow the capture: who answers a push (the phone), the legacy event types,
// the credential provider, and the failed sign-in after a denial.
func TestFactorRecordShapes(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(4)
	p := c.World.ActivePeople[0]
	f := newFlow(c, p, home(c, p, t0), opts{})
	str := at
	pw := rec(f.password(c, t0, t0-3, true))
	bad := rec(f.password(c, t0, t0-3, false))
	sent := rec(f.pushSent(c, t0+5))
	ok := rec(f.pushAnswer(c, t0+9, t0+5, true))
	no := rec(f.pushAnswer(c, t0+9, t0+5, false))
	gone := rec(f.pushUnanswered(c, t0+90, t0+5))
	key := rec(f.passkey(c, t0+5, t0+4))
	fail := rec(f.start(c, t0+10, false, "/idp/idx/authenticators/poll"))
	for _, tc := range []struct {
		r                     map[string]any
		legacy, provider, dev any
	}{
		{pw, factorOK, oktaCredentials, "Computer"}, {bad, factorFailed, oktaCredentials, "Computer"},
		{ok, factorOK, oktaCredentials, "Mobile"}, {no, factorFailed, oktaCredentials, "Mobile"},
		{gone, nil, oktaCredentials, "Computer"}, {key, factorOK, nil, "Computer"},
	} {
		r := tc.r
		if r["eventType"] != "user.authentication.auth_via_mfa" || r["displayMessage"] != mfaMessage || r["legacyEventType"] != tc.legacy ||
			str(r, "authenticationContext.credentialProvider") != tc.provider || str(r, "authenticationContext.credentialType") != nil ||
			str(r, "authenticationContext.authenticationProvider") != factorProvider || str(r, "client.device") != tc.dev ||
			r["severity"] != "INFO" || str(r, "debugContext.debugData.threatSuspected") != nil {
			t.Fatalf("factor record %v: %v %v %v %v", step(r), r["legacyEventType"], str(r, "authenticationContext"), str(r, "client.device"), r["severity"])
		}
		if tc.dev == "Mobile" && (r["device"] != nil || str(r, "client.userAgent.browser") != "UNKNOWN") {
			t.Fatalf("a push answered on the phone: device %v browser %v", r["device"], str(r, "client.userAgent.browser"))
		}
		if tg := r["target"].([]any); len(tg) != 2 || tg[1].(map[string]any)["type"] != "AuthenticatorEnrollment" {
			t.Fatalf("factor targets %v", tg)
		}
	}
	if str(no, "outcome.reason") != "INVALID_CREDENTIALS" || str(bad, "outcome.reason") != "INVALID_CREDENTIALS" ||
		str(gone, "outcome.reason") != "Authenticator method unanswered" || str(no, "debugContext.debugData.pushOnlyResponseType") != "OV_RESPONSE_DENY" ||
		str(ok, "debugContext.debugData.pushOnlyResponseType") != "OV_RESPONSE_APPROVE" {
		t.Fatal("failure reasons or push responses")
	}
	if str(ok, "debugContext.debugData.authenticatorMethodChallengeTime") != sdk.ISOMillis(t0+5) {
		t.Fatal("a push answer names the time the push was sent")
	}
	if sent["eventType"] != "system.push.send_factor_verify_push" || sent["legacyEventType"] != nil ||
		str(sent, "authenticationContext.authenticationProvider") != nil || len(sent["target"].([]any)) != 1 {
		t.Fatalf("push record %v", sent)
	}
	if str(fail, "legacyEventType") != "core.user_auth.login_failed" || str(fail, "outcome.reason") != "INVALID_CREDENTIALS" ||
		fail["severity"] != "WARN" || str(fail, "debugContext.debugData.authnRequestId") != f.authn {
		t.Fatalf("failed sign-in after a denial: %v %v", fail["legacyEventType"], fail["outcome"])
	}
	// Retime keeps the challenge time with the record.
	e := f.pushAnswer(c, t0+9, t0+5, true)
	source{}.Retime(&e, t0+69, 60)
	if at(rec(e), "debugContext.debugData.authenticatorMethodChallengeTime") != sdk.ISOMillis(t0+65) {
		t.Fatalf("retimed challenge time %v", at(rec(e), "debugContext.debugData.authenticatorMethodChallengeTime"))
	}
}

// okta_mfa_fatigue: the configured number of pushes, mostly denied or unanswered, then one approval from the
// person's own phone at home while the sign-in comes from the attacker's network, a session and the attacker's
// factor enrolment. Only the approval carries the detection; every event carries the scenario and incident.
func TestMFAFatigueScenario(t *testing.T) {
	t.Parallel()
	var sc sdk.Scenario
	for _, s := range (source{}).Scenarios() {
		if s.Name == mfaFatigueName {
			sc = s
		}
	}
	if sc.Gen == nil || sc.Attack != "T1621" || sc.Class != sdk.ClassAttack {
		t.Fatalf("scenario %+v", sc)
	}
	for _, denied := range []float64{0, 1} {
		w := worldWith(func(o *cfg.Okta) {
			s := o.ScenarioSettings()
			s.MFAFatigue.Pushes, s.MFAFatigue.Denied = cfg.IntRange{Min: 4, Max: 4}, denied
			o.Scenarios = &s
		})
		c := sdk.NewCtx(11, w)
		evs := sdk.GenerateIncident(c, sc, t0, "okta_mfa_fatigue-1")
		count := map[string]int{}
		var approval map[string]any
		var signIn string
		for i, e := range evs {
			r := rec(e)
			count[step(r)]++
			if e.Label.Scenario != mfaFatigueName || e.Label.Incident == nil || *e.Label.Incident != "okta_mfa_fatigue-1" {
				t.Fatalf("label %+v", e.Label)
			}
			if i > 0 && e.TS < evs[i-1].TS {
				t.Fatal("events out of order")
			}
			if e.TS > t0+sc.SpanOf(w) {
				t.Fatalf("event at +%.0f s, past the span %.0f s", e.TS-t0, sc.SpanOf(w))
			}
			if r["eventType"] == "system.push.send_factor_verify_push" {
				signIn = at(r, "client.ipAddress").(string)
			}
			if len(e.Label.Detections) > 0 {
				if approval != nil || step(r) != "user.authentication.auth_via_mfa/SUCCESS/OKTA_VERIFY_PUSH" {
					t.Fatalf("detection on %s", step(r))
				}
				approval = r
			}
		}
		pushes, fails, gone := count["system.push.send_factor_verify_push/SUCCESS"],
			count["user.authentication.auth_via_mfa/FAILURE/OKTA_VERIFY_PUSH"], count["user.authentication.auth_via_mfa/UNANSWERED/OKTA_VERIFY_PUSH"]
		if pushes != 5 || fails+gone != 4 || (denied == 1 && fails != 4) || (denied == 0 && gone != 4) ||
			count["user.session.start/FAILURE"] != fails || count["user.session.start/SUCCESS"] != 1 ||
			count["user.mfa.factor.activate/SUCCESS"] != 1 || approval == nil {
			t.Fatalf("denied %v: %v", denied, count)
		}
		if at(approval, "client.ipAddress") == signIn || at(approval, "client.device") != "Mobile" {
			t.Fatal("the approval comes from the person's phone, not from where the sign-in is")
		}
		if last := rec(evs[len(evs)-1]); last["eventType"] != "user.mfa.factor.activate" || at(last, "client.ipAddress") != signIn ||
			evs[len(evs)-1].Label.Write == nil || !*evs[len(evs)-1].Label.Write {
			t.Fatalf("the attacker's enrolment closes the incident: %v", last["eventType"])
		}
	}
}

// Left out of the configuration, okta.baseline.mfa and okta.scenarios take the built-in values.
func TestMFASettingsFallBack(t *testing.T) {
	t.Parallel()
	w := worldWith(func(o *cfg.Okta) { o.Baseline.MFA, o.Scenarios = nil, nil })
	def := sdktest.World().Okta
	if w.Okta.MFASettings() != def.MFASettings() || w.Okta.ScenarioSettings() != def.ScenarioSettings() {
		t.Fatal("left out, the settings must be the defaults")
	}
	if def.MFASettings().SecondFactors.OktaVerifyPush == 0 || def.ScenarioSettings().MFAFatigue.Pushes.Max == 0 {
		t.Fatal("the default configuration sets both")
	}
	evs := runBaseline(sdk.NewCtx(2, w), 400, 60)
	if !slices.ContainsFunc(evs, func(e sdk.Ev) bool { return rec(e)["eventType"] == "user.authentication.auth_via_mfa" }) {
		t.Fatal("no factor verification in the baseline")
	}
}

// A sign-in in progress when its person leaves (left_at) ends there: no step of it is written after the person
// left. Half the people leave at the same instant, in the middle of a working day of a sign-in-only run, so many
// sign-ins are between two steps at that moment.
func TestSignInEndsWhenThePersonLeaves(t *testing.T) {
	t.Parallel()
	const leftAt = "2026-10-29T15:00:00Z"
	left := 1_793_286_000.0 // leftAt as epoch seconds
	gone := map[string]bool{}
	w, err := sdktest.NewWorld(func(c *cfg.Config) {
		for i := range c.People {
			if i%2 == 0 && !c.People[i].Offboarded {
				c.People[i].LeftAt = leftAt
				gone[c.People[i].Handle+"@"+c.Company.Domain] = true
			}
		}
		c.Okta.Baseline.Events = cfg.OktaEvents{SignIns: 1}
	})
	if err != nil {
		t.Fatal(err)
	}
	end := left + 9*3600
	plan := sdktest.Plan{Count: 20000, Start: end - 86400, End: end, Mix: []sdktest.Weighted{{Name: "okta", Weight: 1}}}
	it, err := sdktest.Generate(sdk.NewCtx(2, w), plan)
	if err != nil {
		t.Fatal(err)
	}
	before := 0
	for _, e := range it {
		if e.NoEvent || e.Label.Attribution == nil || !gone[e.Label.Attribution.Value] {
			continue
		}
		if e.TS >= left {
			t.Fatalf("%s acts at %s, after leaving at %s: %v", e.Label.Attribution.Value, sdk.ISO(e.TS, false), leftAt, at(rec(*e), "eventType"))
		}
		before++
	}
	if before == 0 {
		t.Fatal("no leaver signed in before leaving, so the test shows nothing")
	}
}
