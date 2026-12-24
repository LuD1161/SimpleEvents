package okta

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// rec is the record of e as a map.
func rec(e sdk.Ev) map[string]any { return e.Record.(map[string]any) }

// at walks a dotted path of nested maps.
func at(m map[string]any, path string) any {
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// worldWith builds a fresh world from the default configuration with fn applied to its okta section, so the
// shared default world is never changed.
func worldWith(fn func(o *cfg.Okta)) *sdk.World {
	w, err := sdktest.NewWorld(func(c *cfg.Config) { fn(c.Okta) })
	if err != nil {
		panic(err)
	}
	return w
}

func perDay(v float64) cfg.Rate { return cfg.Rate{PerDay: &v} }

// runBaseline returns n baseline events step seconds apart.
func runBaseline(c *sdk.Ctx, n int, step float64) []sdk.Ev {
	out := make([]sdk.Ev, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+step*float64(i)))
	}
	return out
}

// emitted is a broad sample of what the source emits: two weeks of baseline (so the weekly lookalikes appear),
// every scenario, both story halves, and the lookalike sequences driven directly.
func emitted(t *testing.T) []sdk.Ev {
	t.Helper()
	c := sdktest.Ctx(21)
	evs := runBaseline(c, 2016, 600)
	for i, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, t0+float64(i)*3600, sc.Name+"-1")...)
	}
	evs = append(evs, OffboardedStoryHalf(c, t0+20000, 1, c.World.Offboarded[0], "story-1", "story_offboarded", []string{"d1"})...)
	evs = append(evs, AdminGrantStoryHalf(c, t0+30000, pickNonAdmin(c), "story-2", "story_admin", []string{"d2"})...)
	evs = append(evs, drive(c, helpdeskReset(), t0+40000)...)
	evs = append(evs, drive(c, mistypedPassword(2), t0+50000)...)
	// The change stories' halves: a leaver's account, then a new hire under the recycled address.
	step := func() float64 { return 60 }
	evs = append(evs, LeaveHalf(c, t0+60000, AccountOf(c.World.Offboarded[0]), "change-1", "change.recycled_email", step)...)
	evs = append(evs, JoinHalf(c, t0+70000, RehireAccount(c.World.Offboarded[0], 0), "aws-developers", "change-1", "change.recycled_email", step)...)
	return evs
}

// drive runs a lookalike sequence to its end, starting at ts and following the gaps it asks for.
func drive(c *sdk.Ctx, next func(*sdk.Ctx, float64) (sdk.Ev, float64, bool), ts float64) []sdk.Ev {
	var out []sdk.Ev
	for i := 0; i < 50; i++ {
		e, gap, done := next(c, ts)
		out = append(out, e)
		if done {
			return out
		}
		ts += gap
	}
	panic("lookalike sequence never ended")
}

func TestAvailable(t *testing.T) {
	t.Parallel()
	if !(source{}).Available(sdktest.World()) {
		t.Fatal("the default configuration has an okta section; the source must be available")
	}
	w := worldWith(func(*cfg.Okta) {})
	w.HasOkta = false
	if (source{}).Available(w) {
		t.Fatal("without an okta section the source must not be available")
	}
}

// Same seed, same bytes; another seed, other bytes.
func TestDeterministic(t *testing.T) {
	t.Parallel()
	run := func(seed int64) string {
		c := sdktest.Ctx(seed)
		var recs []any
		for _, e := range runBaseline(c, 300, 300) {
			recs = append(recs, e.Record, e.Label)
		}
		for _, sc := range (source{}).Scenarios() {
			for _, e := range sdk.GenerateIncident(c, sc, t0, sc.Name+"-1") {
				recs = append(recs, e.Record, e.Label)
			}
		}
		b, err := json.Marshal(recs)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if first, second := run(4), run(4); first != second {
		t.Fatal("same seed, different output")
	}
	if run(4) == run(5) {
		t.Fatal("different seeds, same output")
	}
}

// Every emitted record has the LogEvent shape: the documented keys, a known severity and outcome, ids of the right
// form, and an event placed in the org's account.
func TestRecordShape(t *testing.T) {
	t.Parallel()
	for _, e := range emitted(t) {
		r := rec(e)
		for _, k := range []string{"actor", "client", "device", "authenticationContext", "displayMessage", "eventType",
			"outcome", "published", "securityContext", "severity", "debugContext", "legacyEventType", "transaction",
			"uuid", "version", "request", "target"} {
			if _, ok := r[k]; !ok {
				t.Fatalf("%s: missing %s", r["eventType"], k)
			}
		}
		if e.Source != Kind || e.Label.Source != Kind || e.Account != sdktest.World().OktaOrg || e.Region != "global" {
			t.Fatalf("envelope: %s %s %s %s", e.Source, e.Label.Source, e.Account, e.Region)
		}
		if *e.Label.EventID != r["uuid"] {
			t.Fatal("event id must be the record uuid")
		}
		if !slices.Contains([]string{"INFO", "WARN"}, r["severity"].(string)) {
			t.Fatalf("severity %v", r["severity"])
		}
		if rid := at(r, "debugContext.debugData.requestId"); rid == nil {
			// An API-token event carries no browser request: transaction.id is "unknown", as captured.
			if r["transaction"].(map[string]any)["id"] != "unknown" {
				t.Fatalf("%s has no request id but transaction.id is not \"unknown\"", r["eventType"])
			}
		} else if r["transaction"].(map[string]any)["id"] != rid {
			t.Fatal("transaction id and debug request id must be the same request")
		}
		if at(r, "debugContext.debugData.requestUri") != at(r, "debugContext.debugData.url") {
			t.Fatal("requestUri and url must agree")
		}
		sc := r["securityContext"].(map[string]any)
		// Okta itself (a group rule run) and API-token actions (a role grant through the API) carry no client and
		// no IP intelligence.
		if at(r, "actor.type") == "SystemPrincipal" || at(r, "client.userAgent") == nil {
			if sc["asNumber"] != nil || at(r, "client.ipAddress") != nil || r["device"] != nil {
				t.Fatalf("%s with no client carries client data: %v", r["eventType"], sc)
			}
			continue
		}
		if asn := sc["asNumber"].(int64); asn < 64496 || asn > 64511 {
			t.Fatalf("asNumber %d outside the documentation range", asn)
		}
		if _, ok := r["target"].([]any); !ok {
			t.Fatalf("target must be a list, got %T", r["target"])
		}
		// A FAILURE sign-in carries the reason and the WARN severity; a failed factor check carries the same reason
		// at INFO, as captured; everything else is INFO.
		if at(r, "outcome.result") == "FAILURE" {
			want := map[bool]string{true: "INFO", false: "WARN"}[r["eventType"] == "user.authentication.auth_via_mfa"]
			if at(r, "outcome.reason") != "INVALID_CREDENTIALS" || r["severity"] != want {
				t.Fatalf("failed %s: %v %v", r["eventType"], r["outcome"], r["severity"])
			}
		} else if r["severity"] != "INFO" {
			t.Fatalf("%s: severity %v", r["eventType"], r["severity"])
		}
		dev, ok := r["device"].(map[string]any)
		// Only a sign-in attempt from outside the company, a deactivation (planted or the test suite's) or a push
		// answered on the phone (client.device Mobile) carries no device.
		if !ok {
			phone := r["eventType"] == "user.authentication.auth_via_mfa" && at(r, "client.device") == "Mobile"
			if r["device"] != nil || (e.Label.Attribution.Kind != "none" && !adminCall[r["eventType"].(string)] && !phone) {
				t.Fatalf("%s: device %v, attribution %+v", r["eventType"], r["device"], e.Label.Attribution)
			}
			continue
		}
		if r["eventType"] == "user.lifecycle.deactivate" {
			t.Fatalf("a deactivation carries a device object: %v", dev)
		}
		managed := dev["managed"].(bool)
		if wantEnc := map[bool]string{true: "ALL_INTERNAL_VOLUMES", false: "NONE"}[managed]; dev["disk_encryption_type"] != wantEnc {
			t.Fatalf("device managed %v with encryption %v", managed, dev["disk_encryption_type"])
		}
	}
}

// Every event the source emits has a catalog row, and every row is emitted by something.
func TestCatalogCoversEmittedEvents(t *testing.T) {
	t.Parallel()
	var cat sdk.EventCatalog
	for _, c := range sdk.EventCatalogs() {
		if c.Kind == Kind {
			cat = c
		}
	}
	if cat.Namer() == nil {
		t.Fatal("no event catalog registered for " + Kind)
	}
	seen := map[string]bool{}
	for _, e := range emitted(t) {
		id, ok := cat.Namer()(rec(e))
		if !ok {
			t.Fatalf("no event id in %v", rec(e))
		}
		seen[id] = true
	}
	for _, row := range cat.Rows {
		if !seen[row.ID] {
			t.Errorf("catalog row %s: nothing emits it", row.ID)
		}
		delete(seen, row.ID)
	}
	for id := range seen {
		t.Errorf("event %s has no catalog row", id)
	}
	if _, ok := cat.Namer()(map[string]any{"eventType": ""}); ok {
		t.Error("an empty eventType is no event id")
	}
	if _, ok := cat.Namer()(map[string]any{}); ok {
		t.Error("a record without eventType has no event id")
	}
}

// Generated records pass every registered rule, and each rule rejects a crafted bad record.
func TestSanityRules(t *testing.T) {
	t.Parallel()
	x := sanity.NewEnv(nil, t0-3600, t0+30*86400, false)
	rules := map[string]sanity.Rule{}
	for _, r := range sanity.Registered() {
		if r.Source == Kind {
			rules[r.ID] = r
		}
	}
	for _, r := range OktaRules() {
		if _, ok := rules[r.ID]; !ok {
			t.Fatalf("rule %s is not registered", r.ID)
		}
	}
	evs := emitted(t)
	var recs []*sanity.Rec
	for i := range evs {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		for _, rule := range rules {
			if rule.Event == nil {
				continue
			}
			if msgs := rule.Event(x, r); len(msgs) > 0 {
				t.Errorf("%s on generated %s: %v", rule.ID, r.M["eventType"], msgs)
			}
		}
	}
	if v := rules["okta.uuid"].Run(x, recs); len(v) > 0 {
		t.Errorf("okta.uuid on generated records: %v", v)
	}

	// bad returns a fresh decoded copy of a baseline sign-in with mutate applied.
	base := sessionStart(sdktest.Ctx(2), t0, sdktest.World().ActivePeople[0], opts{})
	bad := func(mutate func(m map[string]any)) *sanity.Rec {
		e := base
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		mutate(r.M)
		return r
	}
	sub := func(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
	cases := []struct {
		rule   string
		mutate func(m map[string]any)
	}{
		{"okta.id_prefix", func(m map[string]any) { sub(m, "actor")["id"] = "0oa" + strings.Repeat("a", 17) }},
		{"okta.id_prefix", func(m map[string]any) {
			m["target"] = []any{map[string]any{"type": "AppInstance", "id": "short"}}
		}},
		{"okta.uuid", func(m map[string]any) { m["uuid"] = "NOT-A-UUID" }},
		{"okta.outcome", func(m map[string]any) { sub(m, "outcome")["result"] = "MAYBE" }},
		{"okta.outcome", func(m map[string]any) { sub(m, "outcome")["result"] = "DENY"; sub(m, "outcome")["reason"] = nil }},
		{"okta.security_context_network", func(m map[string]any) { sub(m, "securityContext")["asOrg"] = "someone-else" }},
		{"okta.security_context_network", func(m map[string]any) {
			sub(m, "securityContext")["asNumber"] = json.Number("64000")
		}},
		{"okta.security_context_network", func(m map[string]any) { sub(m, "securityContext")["isProxy"] = true }},
		{"okta.security_context_network", func(m map[string]any) { sub(m, "securityContext")["domain"] = "elsewhere.test" }},
		{"okta.security_context_network", func(m map[string]any) { sub(m, "client")["ipAddress"] = "10.9.8.7" }},
		{"okta.security_context_network", func(m map[string]any) { sub(m, "client")["ipAddress"] = "not-an-ip" }},
		{"okta.client_ip_chain", func(m map[string]any) {
			sub(m, "request")["ipChain"] = []any{map[string]any{"ip": "203.0.113.250"}}
		}},
		{"okta.published", func(m map[string]any) { m["published"] = "2026-11-01 00:00:00" }},
		{"okta.published", func(m map[string]any) { m["published"] = sdk.ISOMillis(t0 + 60) }},
		{"okta.actor_person", func(m map[string]any) { sub(m, "actor")["alternateId"] = "nobody@example.com" }},
		{"okta.actor_person", func(m map[string]any) { sub(m, "actor")["id"] = sdk.OktaID("00u", "user:someone-else") }},
		{"okta.deactivate_no_device", func(m map[string]any) { m["eventType"] = "user.lifecycle.deactivate" }},
		{"okta.dt_hash", func(m map[string]any) {
			m["eventType"] = "policy.evaluate_sign_on"
			delete(sub(sub(m, "debugContext"), "debugData"), "dtHash")
		}},
		{"okta.dt_hash", func(m map[string]any) {
			m["eventType"] = "policy.evaluate_sign_on"
			sub(sub(m, "debugContext"), "debugData")["dtHash"] = "ABC"
		}},
	}
	for _, tc := range cases {
		if msgs := rules[tc.rule].Event(x, bad(tc.mutate)); len(msgs) == 0 {
			t.Errorf("%s accepted a bad record", tc.rule)
		}
	}
	// A record with no securityContext or no client address is outside the address rules.
	if msgs := rules["okta.security_context_network"].Event(x, bad(func(m map[string]any) { delete(m, "securityContext") })); msgs != nil {
		t.Errorf("no securityContext: %v", msgs)
	}
	if msgs := rules["okta.client_ip_chain"].Event(x, bad(func(m map[string]any) { sub(m, "client")["ipAddress"] = nil })); msgs != nil {
		t.Errorf("no client address: %v", msgs)
	}
	if len(rules["okta.uuid"].Run(x, []*sanity.Rec{recs[0], recs[0]})) == 0 {
		t.Error("okta.uuid accepted a repeated uuid")
	}
}

// The helpdesk reset lookalike: an admin resets a non-admin's factors, the person re-enrols from their usual
// place on their managed laptop, then signs in. Nothing is labelled as an attack.
func TestHelpdeskResetLookalike(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(13)
	h := c.World.Okta.Lookalikes.HelpdeskMFAReset
	ts := t0 + 10*3600
	evs := drive(c, helpdeskReset(), ts)
	if len(evs) != 3 {
		t.Fatalf("reset, activate, sign-in: got %d events", len(evs))
	}
	types := []string{rec(evs[0])["eventType"].(string), rec(evs[1])["eventType"].(string), rec(evs[2])["eventType"].(string)}
	if !slices.Equal(types, []string{"user.mfa.factor.reset_all", "user.mfa.factor.activate", "user.session.start"}) {
		t.Fatalf("sequence %v", types)
	}
	adminEmail := at(rec(evs[0]), "actor.alternateId").(string)
	target := rec(evs[0])["target"].([]any)[0].(map[string]any)["alternateId"].(string)
	isAdmin := func(email string) bool {
		for _, p := range admins(c.World) {
			if p.Email() == email {
				return true
			}
		}
		return false
	}
	if !isAdmin(adminEmail) || isAdmin(target) || adminEmail == target {
		t.Fatalf("an admin (%s) resets a non-admin (%s)", adminEmail, target)
	}
	for i, e := range evs[1:] {
		if at(rec(e), "actor.alternateId") != target {
			t.Fatalf("event %d: the person who was reset must re-enrol and sign in", i+1)
		}
		if at(rec(e), "device.managed") != true {
			t.Fatalf("event %d: the re-enrolment comes from the person's managed laptop", i+1)
		}
	}
	gap1, gap2 := evs[1].TS-evs[0].TS, evs[2].TS-evs[1].TS
	if gap1 < h.EnrolAfterSeconds.Min || gap1 > h.EnrolAfterSeconds.Max || gap2 < h.SignInAfterSeconds.Min || gap2 > h.SignInAfterSeconds.Max {
		t.Fatalf("gaps %v and %v outside the configured ranges", gap1, gap2)
	}
	if at(rec(evs[1]), "authenticationContext.credentialType") != "OTP" ||
		at(rec(evs[1]), "authenticationContext.authenticationProvider") != "FACTOR_PROVIDER" {
		t.Fatal("the enrolment is a factor-provider OTP")
	}
	for i, e := range evs {
		l := e.Label
		if l.Scenario != "baseline" || l.Incident != nil || len(l.Detections) != 0 {
			t.Fatalf("event %d: a lookalike must never be labelled: %+v", i, l)
		}
		if wantWrite := i < 2; *l.Write != wantWrite {
			t.Fatalf("event %d: write %v, want %v", i, *l.Write, wantWrite)
		}
	}
}

// The mistyped password lookalike: n failures then a success, all from the same person, address and session.
func TestMistypedPasswordLookalike(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(14)
	g := c.World.Okta.Lookalikes.MistypedPassword.GapSeconds
	for _, fails := range []int{1, 3} {
		evs := drive(c, mistypedPassword(fails), t0+11*3600)
		if len(evs) != fails+1 {
			t.Fatalf("%d failures: got %d events", fails, len(evs))
		}
		first := rec(evs[0])
		for i, e := range evs {
			r := rec(e)
			want := "FAILURE"
			if i == fails {
				want = "SUCCESS"
			}
			if r["eventType"] != "user.session.start" || at(r, "outcome.result") != want {
				t.Fatalf("event %d: %v %v, want %s", i, r["eventType"], at(r, "outcome.result"), want)
			}
			for _, k := range []string{"actor.alternateId", "client.ipAddress", "authenticationContext.externalSessionId"} {
				if at(r, k) != at(first, k) {
					t.Fatalf("event %d: %s changed within one typo sequence", i, k)
				}
			}
			if e.Label.Scenario != "baseline" || len(e.Label.Detections) != 0 || e.Label.Incident != nil {
				t.Fatalf("a lookalike must never be labelled: %+v", e.Label)
			}
			if i > 0 {
				if gap := e.TS - evs[i-1].TS; gap < g.Min || gap > g.Max {
					t.Fatalf("gap %v outside %v", gap, g)
				}
			}
		}
	}
}

// The lookalike rates are configuration: at zero they never appear in the baseline, at a high rate they do.
func TestLookalikeRates(t *testing.T) {
	t.Parallel()
	count := func(w *sdk.World) (resets, failures int) {
		c := sdk.NewCtx(3, w)
		for _, e := range runBaseline(c, 1440, 600) { // ten days
			r := rec(e)
			if r["eventType"] == "user.mfa.factor.reset_all" {
				resets++
				if e.Label.Scenario != "baseline" || len(e.Label.Detections) != 0 {
					t.Fatalf("a baseline reset is labelled: %+v", e.Label)
				}
			}
			if at(r, "outcome.result") == "FAILURE" {
				failures++
			}
		}
		return
	}
	noFailedSignIns := func(o *cfg.OktaBaseline) {
		o.Events.SignIns += o.Events.FailedSignIns + o.Events.OutsideFailed
		o.Events.FailedSignIns, o.Events.OutsideFailed = 0, 0
	}
	off := worldWith(func(o *cfg.Okta) {
		noFailedSignIns(&o.Baseline)
		o.Baseline.MFA = &cfg.OktaMFA{SecondFactors: cfg.OktaFactors{OktaVerifyPush: 1}} // no mistyped password, no denied push
		o.Lookalikes.HelpdeskMFAReset.Rate = perDay(0)
		o.Lookalikes.MistypedPassword.Rate = perDay(0)
	})
	on := worldWith(func(o *cfg.Okta) {
		noFailedSignIns(&o.Baseline)
		o.Lookalikes.HelpdeskMFAReset.Rate = perDay(3)
		o.Lookalikes.MistypedPassword.Rate = perDay(3)
	})
	if r, f := count(off); r != 0 || f != 0 {
		t.Fatalf("rates zero: %d resets, %d failed sign-ins", r, f)
	}
	if r, f := count(on); r < 10 || f < 10 {
		t.Fatalf("rates 3 a day for ten days: %d resets, %d failed sign-ins", r, f)
	}
}

// The baseline knobs: the event shares pick what a routine event is, refresh_tokens picks the grant kind and
// mfa_challenge the policy outcome.
func TestBaselineKnobs(t *testing.T) {
	t.Parallel()
	only := func(set func(e *cfg.OktaEvents), refresh, challenge float64) map[string]int {
		w := worldWith(func(o *cfg.Okta) {
			o.Baseline.Events = cfg.OktaEvents{}
			set(&o.Baseline.Events)
			o.Baseline.RefreshTokens, o.Baseline.MFAChallenge = refresh, challenge
			o.Lookalikes.HelpdeskMFAReset.Rate = perDay(0)
			o.Lookalikes.MistypedPassword.Rate = perDay(0)
		})
		got := map[string]int{}
		for _, e := range runBaseline(sdk.NewCtx(8, w), 200, 60) {
			r := rec(e)
			got[r["eventType"].(string)+"/"+at(r, "outcome.result").(string)]++
		}
		return got
	}
	check := func(name string, got map[string]int, want string) {
		t.Helper()
		if len(got) != 1 || got[want] != 200 {
			t.Errorf("%s: %v, want only %s", name, got, want)
		}
	}
	check("tokens, all refresh", only(func(e *cfg.OktaEvents) { e.OAuthTokens = 1 }, 1, 0), "app.oauth2.token.grant.refresh_token/SUCCESS")
	check("tokens, none refresh", only(func(e *cfg.OktaEvents) { e.OAuthTokens = 1 }, 0, 0), "app.oauth2.token.grant.access_token/SUCCESS")
	check("policy, always challenge", only(func(e *cfg.OktaEvents) { e.PolicyEvaluations = 1 }, 0, 1), "policy.evaluate_sign_on/CHALLENGE")
	check("policy, never challenge", only(func(e *cfg.OktaEvents) { e.PolicyEvaluations = 1 }, 0, 0), "policy.evaluate_sign_on/ALLOW")
	check("failed sign-ins", only(func(e *cfg.OktaEvents) { e.FailedSignIns = 1 }, 0, 0), "user.session.start/FAILURE")
	check("outside failed sign-ins", only(func(e *cfg.OktaEvents) { e.OutsideFailed = 1 }, 0, 0), "user.session.start/FAILURE")
	check("sign-outs", only(func(e *cfg.OktaEvents) { e.SignOuts = 1 }, 0, 0), "user.session.end/SUCCESS")
	check("sso", only(func(e *cfg.OktaEvents) { e.AppSSO = 1 }, 0, 0), "user.authentication.sso/SUCCESS")
}

// Each scenario's labels: which event carries which detection, the write flags, the technique-free deactivation,
// and attribution to the acting person.
func TestScenarioLabelDetail(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(17)
	byName := map[string]sdk.Scenario{}
	for _, sc := range (source{}).Scenarios() {
		byName[sc.Name] = sc
		if sc.Summary == "" {
			t.Errorf("%s: no summary", sc.Name)
		}
	}
	type want struct {
		types  []string
		dets   [][]string
		writes []bool
	}
	wants := map[string]want{
		"okta_user_deactivated": {[]string{"user.lifecycle.deactivate", "application.user_membership.remove"},
			[][]string{{"okta_user_deactivated"}, {}}, []bool{true, true}},
		"okta_mfa_factor_reset": {[]string{"user.mfa.factor.reset_all", "user.mfa.factor.activate", "user.session.start"},
			[][]string{{"okta_mfa_factor_reset"}, {}, {}}, []bool{true, true, false}},
		"okta_admin_role_granted": {[]string{"user.account.privilege.grant"},
			[][]string{{"okta_admin_role_granted"}}, []bool{true}},
		"okta_suspicious_session": {[]string{"user.session.start", "policy.evaluate_sign_on", "user.session.start"},
			[][]string{{}, {}, {"okta_impossible_travel", "okta_new_country_login"}}, []bool{false, false, false}},
	}
	for name, sc := range byName {
		if sc.OptIn || name == mfaFatigueName { // the change stories are checked in change_test.go, MFA fatigue in mfa_test.go
			delete(byName, name)
		}
	}
	if len(wants) != len(byName) {
		t.Fatalf("scenarios %v", byName)
	}
	for name, w := range wants {
		sc := byName[name]
		evs := sdk.GenerateIncident(c, sc, t0, name+"-7")
		if len(evs) != len(w.types) {
			t.Fatalf("%s: %d events", name, len(evs))
		}
		for i, e := range evs {
			r := rec(e)
			if r["eventType"] != w.types[i] || !slices.Equal(e.Label.Detections, w.dets[i]) || *e.Label.Write != w.writes[i] {
				t.Errorf("%s[%d]: %v dets %v write %v", name, i, r["eventType"], e.Label.Detections, *e.Label.Write)
			}
			if i > 0 && e.TS < evs[i-1].TS {
				t.Errorf("%s: events out of order", name)
			}
			a := e.Label.Attribution
			if a.Kind != "person" || a.Value != at(r, "actor.alternateId") {
				t.Errorf("%s[%d]: attribution %+v for actor %v", name, i, a, at(r, "actor.alternateId"))
			}
		}
	}
	// The MFA reset's re-enrolment comes from an unfamiliar network on an unmanaged device, unlike the lookalike.
	evs := byName["okta_mfa_factor_reset"].GenAt(c, t0, "m-1")
	if at(rec(evs[1]), "device.managed") != false || at(rec(evs[2]), "client.ipAddress") != at(rec(evs[1]), "client.ipAddress") {
		t.Fatal("the attacker's enrolment and sign-in share one unmanaged far session")
	}
	// Deactivation targets an offboarded person and is done by an admin.
	evs = sdk.GenerateIncident(c, byName["okta_user_deactivated"], t0, "d-1")
	gone := rec(evs[0])["target"].([]any)[0].(map[string]any)["alternateId"]
	if !slices.ContainsFunc(c.World.Offboarded, func(p sdk.Person) bool { return p.Email() == gone }) {
		t.Fatalf("the deactivated user %v must be an offboarded person", gone)
	}
	if !strings.HasSuffix(at(rec(evs[0]), "debugContext.debugData.requestUri").(string), "/lifecycle/deactivate") {
		t.Fatal("deactivation hits the lifecycle endpoint")
	}
}

// The story halves carry the story id, the person link and the detections the caller passes, on the right event.
func TestStoryHalves(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(19)
	m := c.World.Offboarded[0]
	off := OffboardedStoryHalf(c, t0, 1, m, "inc-1", "story_x", []string{"det_a", "det_b"})
	if len(off) != 2 || rec(off[0])["eventType"] != "user.lifecycle.deactivate" ||
		rec(off[1])["eventType"] != "application.user_membership.remove" {
		t.Fatalf("offboarded half: %d events", len(off))
	}
	for i, e := range off {
		l := e.Label
		if l.Story == nil || *l.Story != "story_x" || l.Scenario != "story_x" || *l.Incident != "inc-1" || l.Person != m.Email() || !*l.Write {
			t.Fatalf("offboarded half[%d] label %+v", i, l)
		}
	}
	if !slices.Equal(off[0].Label.Detections, []string{"det_a", "det_b"}) || len(off[1].Label.Detections) != 0 {
		t.Fatal("detections ride the deactivation only")
	}
	if off[1].TS-off[0].TS < 1 || off[1].TS-off[0].TS > 5 {
		t.Fatal("the membership removal follows within seconds")
	}

	target := pickNonAdmin(c)
	grant := AdminGrantStoryHalf(c, t0, target, "inc-2", "story_y", []string{"det_c"})
	if len(grant) != 1 {
		t.Fatalf("admin grant half: %d events", len(grant))
	}
	g := grant[0]
	r := rec(g)
	if r["eventType"] != "user.account.privilege.grant" || *g.Label.Story != "story_y" || g.Label.Person != target.Email() ||
		!slices.Equal(g.Label.Detections, []string{"det_c"}) || !*g.Label.Write {
		t.Fatalf("admin grant half: %v %+v", r["eventType"], g.Label)
	}
	tg := r["target"].([]any)
	if tg[0].(map[string]any)["alternateId"] != target.Email() || tg[1].(map[string]any)["type"] != "ROLE_ASSIGNED" ||
		tg[2].(map[string]any)["id"] != "SUPER_ADMIN" {
		t.Fatalf("grant targets %v", tg)
	}
	if at(r, "debugContext.debugData.privilegeGranted") != "Super administrator" {
		t.Fatal("privilegeGranted debug data")
	}
}

// Retime moves published, and a factor verification's challenge time by the same amount, and nothing else on
// scenario events too.
func TestRetimeScenario(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(23)
	const challenge = "debugContext.debugData.authenticatorMethodChallengeTime"
	for _, sc := range (source{}).Scenarios() {
		for _, e := range sdk.GenerateIncident(c, sc, t0, sc.Name+"-1") {
			before, _ := json.Marshal(e.Record)
			was, _ := at(rec(e), challenge).(string)
			source{}.Retime(&e, t0+7200.5, 7200)
			r := rec(e)
			if r["published"] != "2026-11-01T02:00:00.500Z" {
				t.Fatalf("%s: published %v", sc.Name, r["published"])
			}
			r["published"] = sdk.ISOMillis(e.TS)
			if was != "" {
				moved, _ := time.Parse(time.RFC3339Nano, at(r, challenge).(string))
				orig, _ := time.Parse(time.RFC3339Nano, was)
				if moved.Sub(orig) != 7200*time.Second {
					t.Fatalf("%s: challenge time %v moved to %v", sc.Name, was, at(r, challenge))
				}
				r["debugContext"].(map[string]any)["debugData"].(map[string]any)["authenticatorMethodChallengeTime"] = was
			}
			after, _ := json.Marshal(r)
			if string(before) != string(after) {
				t.Fatalf("%s: retime changed more than published", sc.Name)
			}
		}
	}
}

// The small helpers.
func TestHelpers(t *testing.T) {
	t.Parallel()
	if sevOr("") != "INFO" || sevOr("WARN") != "WARN" || resultOr("") != "SUCCESS" || resultOr("DENY") != "DENY" {
		t.Fatal("defaults")
	}
	if countBytes("10.1.11.1", '1') != 5 || countBytes("", '1') != 0 {
		t.Fatal("countBytes")
	}
	m := merge(map[string]any{"a": 1, "b": 2}, map[string]any{"b": 3, "c": 4})
	if len(m) != 3 || m["a"] != 1 || m["b"] != 3 || m["c"] != 4 {
		t.Fatalf("merge %v", m)
	}
	if len(new(logEvent).record()["target"].([]any)) != 0 {
		t.Fatal("no targets must be an empty target list")
	}
	c := sdktest.Ctx(1)
	for i := 0; i < 20; i++ {
		s := lowerB32(c, 17)
		if len(s) != 17 || strings.ToLower(s) != s || strings.ContainsAny(s, "01890") {
			t.Fatalf("lowerB32 %q", s)
		}
	}
	// securityContext with no session falls back to the people network's owner.
	sc := securityContext(c.World, nil)
	_, o := c.World.ByName("people")
	if *sc.AsOrg != o.Org || *sc.AsNumber != int64(o.ASN) {
		t.Fatalf("no-session securityContext %v", sc)
	}
}

// A run's planted deactivations (the okta_user_deactivated scenario and the offboarding story, three of each in a
// default week) each target their own offboarded person and spread over the admins: a company does not deactivate
// one person six times in a week. The scenario keeps to people who own no IAM user, leaving those who do to the
// story. Once everyone in a pool was deactivated, the next one repeats the person deactivated longest ago.
func TestPlantedDeactivationsTargetDistinctPeople(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(4)
	w := c.World
	var keyed []sdk.Person
	for _, p := range w.Offboarded {
		if _, ok := w.IamUserOwnedBy(p.Email()); ok {
			keyed = append(keyed, p)
		}
	}
	if len(w.Offboarded) < 6 || len(keyed) < 3 || len(admins(w)) < 2 {
		t.Fatalf("the default world needs six offboarded people, three with an IAM user, and two admins: %d %d %d",
			len(w.Offboarded), len(keyed), len(admins(w)))
	}
	sc := map[string]sdk.Scenario{}
	for _, s := range (source{}).Scenarios() {
		sc[s.Name] = s
	}
	targets, actors := map[string]bool{}, map[string]bool{}
	note := func(e sdk.Ev) string {
		r := rec(e)
		target := at(r["target"].([]any)[0].(map[string]any), "alternateId").(string)
		if targets[target] {
			t.Fatalf("%s deactivated twice while others were left (%v)", target, targets)
		}
		targets[target] = true
		actors[at(r, "actor.alternateId").(string)] = true
		return target
	}
	for i := 0; i < 3; i++ {
		target := note(sdk.GenerateIncident(c, sc["okta_user_deactivated"], t0+float64(i)*3600, "d")[0])
		if _, ok := w.IamUserOwnedBy(target); ok {
			t.Fatalf("okta_user_deactivated took %s, who owns an IAM user the story needs", target)
		}
		m := NextDeactivated(c, keyed)
		if note(OffboardedStoryHalf(c, t0+float64(i)*3600+600, 1, m, "s", "story", nil)[0]) != m.Email() {
			t.Fatal("the story half deactivates someone other than its subject")
		}
	}
	if len(actors) != len(admins(w)) {
		t.Fatalf("six deactivations by %v, want every one of %d admins", actors, len(admins(w)))
	}
	first := sdk.GenerateIncident(sdktest.Ctx(4), sc["okta_user_deactivated"], t0, "d")[0]
	again := sdk.GenerateIncident(c, sc["okta_user_deactivated"], t0, "d")[0]
	if at(rec(again)["target"].([]any)[0].(map[string]any), "alternateId") != at(rec(first)["target"].([]any)[0].(map[string]any), "alternateId") {
		t.Fatal("with every plain leaver deactivated, the next deactivation is the one deactivated longest ago")
	}
	if p := NextDeactivated(c, nil); p.Handle != "" {
		t.Fatalf("an empty pool gives %+v", p)
	}
	solo := sdktest.Ctx(1)
	solo.World = func() *sdk.World {
		x, err := sdktest.NewWorld(nil)
		if err != nil {
			t.Fatal(err)
		}
		x.IamUsers = []sdk.IamUser{}
		for _, p := range x.Offboarded {
			x.IamUsers = append(x.IamUsers, sdk.IamUser{Name: p.Handle, Owner: p.Email()})
		}
		return x
	}()
	if got := len(plainLeavers(solo.World)); got != len(solo.World.Offboarded) {
		t.Fatalf("every leaver owns a key: plain leavers %d, want all %d", got, len(solo.World.Offboarded))
	}
}

// adminCall are the administrative API calls and the OAuth token grants: they carry no enrolled-device object (see
// deactivate and oauthToken; the token grant still has a browser client).
var adminCall = map[string]bool{"user.lifecycle.deactivate": true, "user.lifecycle.create": true, "user.lifecycle.activate": true,
	"user.lifecycle.delete.initiated": true, "group.user_membership.add": true,
	"app.oauth2.token.grant.access_token": true, "app.oauth2.token.grant.refresh_token": true}
