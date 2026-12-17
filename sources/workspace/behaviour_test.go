package workspace

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

func rec(e sdk.Ev) map[string]any { return e.Record.(map[string]any) }

// first is the first entry of the record's events list.
func first(e sdk.Ev) map[string]any { return rec(e)["events"].([]any)[0].(map[string]any) }

// params maps each parameter name of the first event to the parameter.
func params(e sdk.Ev) map[string]map[string]any {
	out := map[string]map[string]any{}
	ps, _ := first(e)["parameters"].([]any)
	for _, p := range ps {
		m := p.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

// worldWith builds a fresh world from the default configuration with fn applied to its workspace section, so the
// shared default world is never changed.
func worldWith(fn func(ws *cfg.Workspace)) *sdk.World {
	w, err := sdktest.NewWorld(func(c *cfg.Config) { fn(c.Workspace) })
	if err != nil {
		panic(err)
	}
	return w
}

func perDay(v float64) cfg.Rate { return cfg.Rate{PerDay: &v} }

func run(c *sdk.Ctx, n int, step float64) []sdk.Ev {
	out := make([]sdk.Ev, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, t0+step*float64(i)))
	}
	return out
}

// drive runs a planned sequence to its end, starting at ts and following the gaps it asks for.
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
	panic("sequence never ended")
}

// emitted is a broad sample: six weeks of hourly baseline (so the monthly admin changes appear), every admin change
// and the lookalike driven directly, and every scenario.
func emitted() []sdk.Ev {
	c := sdktest.Ctx(31)
	evs := run(c, 1000, 3600)
	for i, name := range []string{"CHANGE_APPLICATION_SETTING", "RENAME_USER", "CREATE_GROUP"} {
		evs = append(evs, drive(c, adminChange(name), t0+float64(i)*100)...)
	}
	evs = append(evs, drive(c, mistypedPassword(2), t0+5000)...)
	for i, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, t0+float64(i)*7200, sc.Name+"-1")...)
	}
	// The change stories' user changes.
	p := c.World.Offboarded[0]
	for i, action := range []string{"SUSPEND_USER", "DELETE_USER", "CREATE_USER"} {
		evs = append(evs, UserChange(c, t0+30000+float64(i)*600, p.Email(), sdk.PersonKey(p.Email()), action, "change-1", "change.recycled_email"))
	}
	return evs
}

func TestAvailable(t *testing.T) {
	t.Parallel()
	if !(source{}).Available(sdktest.World()) {
		t.Fatal("the default configuration has a workspace section; the source must be available")
	}
	w := worldWith(func(*cfg.Workspace) {})
	w.HasWorkspace = false
	if (source{}).Available(w) {
		t.Fatal("without a workspace section the source must not be available")
	}
}

func TestDeterministic(t *testing.T) {
	t.Parallel()
	out := func(seed int64) string {
		c := sdktest.Ctx(seed)
		var all []any
		for _, e := range run(c, 300, 1800) {
			all = append(all, e.Record, e.Label)
		}
		for _, sc := range (source{}).Scenarios() {
			for _, e := range sdk.GenerateIncident(c, sc, t0, sc.Name+"-1") {
				all = append(all, e.Record, e.Label)
			}
		}
		b, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if first, second := out(3), out(3); first != second {
		t.Fatal("same seed, different output")
	}
	if out(3) == out(4) {
		t.Fatal("different seeds, same output")
	}
}

// The profile id is a stable large number per e-mail, the same for a person in every record.
func TestProfileID(t *testing.T) {
	t.Parallel()
	a := actor{email: "someone@example.com"}
	if first, second := a.profileID(), a.profileID(); first != second || first == (actor{email: "other@example.com"}).profileID() {
		t.Fatal("profile ids must be stable per e-mail and differ between people")
	}
	if len(a.profileID()) != 20 || !strings.HasPrefix(a.profileID(), "1") {
		t.Fatalf("profileId %s is not a 20-digit number", a.profileID())
	}
	ids := map[string]string{}
	for _, e := range emitted() {
		act := rec(e)["actor"].(map[string]any)
		email, id := act["email"].(string), act["profileId"].(string)
		if prev, ok := ids[email]; ok && prev != id {
			t.Fatalf("%s has profile ids %s and %s", email, prev, id)
		}
		ids[email] = id
	}
}

// Every emitted event has a catalog row and every row is emitted.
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
	for _, e := range emitted() {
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
	for _, r := range []map[string]any{{}, {"id": map[string]any{"applicationName": "login"}, "events": []any{}},
		{"events": []any{"not-an-object"}}} {
		if _, ok := cat.Namer()(r); ok {
			t.Errorf("a record without an event name has no event id: %v", r)
		}
	}
}

// Generated records pass every registered rule, and each rule rejects a crafted bad record.
// TestTwoStepFollowsConfig: enrolled people list password and their one second step on every password sign-in,
// the enrolled share follows workspace.baseline.two_step.enrolled, and planted sign-ins carry password only.
func TestTwoStepFollowsConfig(t *testing.T) {
	t.Parallel()
	for _, enrolled := range []float64{0, 1} {
		c := sdktest.Ctx(3)
		c.World = worldWith(func(ws *cfg.Workspace) { ws.Baseline.TwoStep.Enrolled = enrolled })
		steps := map[string]string{}
		for _, p := range c.World.ActivePeople {
			e := loginEvent(c, t0, person(c, p), "login_success", opts{})
			ps := rec(e)["events"].([]any)[0].(map[string]any)["parameters"].([]any)
			if ps[0].(map[string]any)["value"] != "google_password" {
				continue
			}
			ms := ps[1].(map[string]any)["multiValue"].([]any)
			if (len(ms) == 2) != (enrolled == 1) || ms[0] != "password" {
				t.Fatalf("enrolled %v: login_challenge_method %v", enrolled, ms)
			}
			if len(ms) == 2 {
				if prev, ok := steps[p.Email()]; ok && prev != ms[1] {
					t.Fatalf("%s changed second step", p.Email())
				}
				steps[p.Email()] = ms[1].(string)
			}
			a := loginEvent(c, t0, person(c, p), "login_success", opts{attack: true})
			if ams := rec(a)["events"].([]any)[0].(map[string]any)["parameters"].([]any)[1].(map[string]any)["multiValue"].([]any); len(ams) != 1 {
				t.Fatalf("planted sign-in with a second step: %v", ams)
			}
		}
	}
}

func TestSanityRules(t *testing.T) {
	t.Parallel()
	x := sanity.NewEnv(nil, t0-3600, t0+60*86400, false)
	rules := map[string]sanity.Rule{}
	for _, r := range sanity.Registered() {
		if r.Source == Kind {
			rules[r.ID] = r
		}
	}
	for _, r := range WorkspaceRules() {
		if _, ok := rules[r.ID]; !ok {
			t.Fatalf("rule %s is not registered", r.ID)
		}
	}
	evs := emitted()
	var recs []*sanity.Rec
	for i := range evs {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		for _, rule := range rules {
			if msgs := rule.Event(x, r); len(msgs) > 0 {
				t.Errorf("%s on generated %v: %v", rule.ID, r.M["events"], msgs)
			}
		}
	}
	for _, id := range []string{"workspace.customer_id", "workspace.unique_qualifier"} {
		if v := rules[id].Run(x, recs); len(v) > 0 {
			t.Errorf("%s on generated records: %v", id, v)
		}
	}

	c := sdktest.Ctx(2)
	login := loginEvent(c, t0, person(c, c.World.ActivePeople[0]), "login_success", opts{})
	admin := drive(c, adminChange("CREATE_GROUP"), t0)[0]
	bad := func(e sdk.Ev, mutate func(m map[string]any)) *sanity.Rec {
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		mutate(r.M)
		return r
	}
	ev0 := func(m map[string]any) map[string]any { return m["events"].([]any)[0].(map[string]any) }
	id := func(m map[string]any) map[string]any { return m["id"].(map[string]any) }
	addParam := func(m map[string]any, p map[string]any) {
		e := ev0(m)
		e["parameters"] = append(e["parameters"].([]any), p)
	}
	cases := []struct {
		rule   string
		e      sdk.Ev
		mutate func(m map[string]any)
	}{
		{"workspace.login_parameters", login, func(m map[string]any) { ev0(m)["name"] = "login_teleport" }},
		{"workspace.login_parameters", login, func(m map[string]any) { ev0(m)["type"] = "account_warning" }},
		{"workspace.login_parameters", login, func(m map[string]any) {
			addParam(m, map[string]any{"name": "login_failure_type", "value": "login_failure_invalid_password"})
		}},
		{"workspace.admin_parameters", admin, func(m map[string]any) { ev0(m)["name"] = "DELETE_EVERYTHING" }},
		{"workspace.admin_parameters", admin, func(m map[string]any) { ev0(m)["type"] = "USER_SETTINGS" }},
		{"workspace.admin_parameters", admin, func(m map[string]any) { addParam(m, map[string]any{"name": "USER_EMAIL", "value": "x"}) }},
		{"workspace.parameter_value", admin, func(m map[string]any) {
			addParam(m, map[string]any{"name": "GROUP_EMAIL", "value": "a", "intValue": "1"})
		}},
		{"workspace.parameter_value", admin, func(m map[string]any) { addParam(m, map[string]any{"name": "GROUP_EMAIL"}) }},
		{"workspace.customer_id", login, func(m map[string]any) { id(m)["customerId"] = "C0other" }},
		{"workspace.unique_qualifier", login, func(m map[string]any) { id(m)["uniqueQualifier"] = "12ab" }},
		{"workspace.time", login, func(m map[string]any) { id(m)["time"] = "yesterday" }},
		{"workspace.time", login, func(m map[string]any) { id(m)["time"] = sdk.ISO(t0+60, true) }},
		{"workspace.time", login, func(m map[string]any) { id(m)["time"] = sdk.ISO(t0, true) }}, // microseconds
		{"workspace.login_success_parameters", login, func(m map[string]any) {
			for _, p := range ev0(m)["parameters"].([]any) {
				delete(p.(map[string]any), "boolValue")
			}
		}},
		{"workspace.login_success_parameters", login, func(m map[string]any) {
			ev0(m)["parameters"].([]any)[1].(map[string]any)["multiValue"] = []any{"security_key"}
		}},
		{"workspace.login_success_parameters", login, func(m map[string]any) {
			ev0(m)["parameters"].([]any)[1].(map[string]any)["multiValue"] = []any{"password", "carrier_pigeon"}
		}},
	}
	for _, tc := range cases {
		if msgs := rules[tc.rule].Event(x, bad(tc.e, tc.mutate)); len(msgs) == 0 {
			t.Errorf("%s accepted a bad record", tc.rule)
		}
	}
	// The parameter rules look only at their own application; is_suspicious may stand alone.
	if msgs := rules["workspace.admin_parameters"].Event(x, bad(login, func(map[string]any) {})); msgs != nil {
		t.Errorf("admin rule on a login record: %v", msgs)
	}
	if msgs := rules["workspace.parameter_value"].Event(x, bad(login, func(m map[string]any) {
		addParam(m, map[string]any{"name": "is_suspicious"})
	})); msgs != nil {
		t.Errorf("a false boolean parameter may carry no value: %v", msgs)
	}
	// A numeric uniqueQualifier (not the wire string) is still an int64.
	if msgs := rules["workspace.unique_qualifier"].Event(x, bad(login, func(m map[string]any) {
		id(m)["uniqueQualifier"] = json.Number("42")
	})); msgs != nil {
		t.Errorf("numeric uniqueQualifier: %v", msgs)
	}
	other := bad(login, func(m map[string]any) { id(m)["customerId"] = "C0other" })
	if v := rules["workspace.customer_id"].Run(x, []*sanity.Rec{recs[0], other}); len(v) != 1 {
		t.Errorf("two customer ids in one run: %v", v)
	}
	if len(rules["workspace.unique_qualifier"].Run(x, []*sanity.Rec{recs[0], recs[0]})) == 0 {
		t.Error("workspace.unique_qualifier accepted a repeated qualifier")
	}
}

// Each admin change carries its documented type and parameters, made by an admin, labelled a write without
// detections.
func TestAdminChanges(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(41)
	adminEmails := map[string]bool{}
	for _, p := range c.World.TeamMembers(c.World.Workspace.AdminTeams) {
		adminEmails[p.Email()] = true
	}
	want := map[string]struct {
		typ    string
		params []string
	}{
		"CHANGE_APPLICATION_SETTING": {"APPLICATION_SETTINGS", []string{"APPLICATION_NAME", "SETTING_NAME", "OLD_VALUE", "NEW_VALUE", "ORG_UNIT_NAME"}},
		"RENAME_USER":                {"USER_SETTINGS", []string{"USER_EMAIL", "NEW_VALUE"}},
		"CREATE_GROUP":               {"GROUP_SETTINGS", []string{"GROUP_EMAIL"}},
	}
	for name, w := range want {
		for i := 0; i < 10; i++ {
			evs := drive(c, adminChange(name), t0+float64(i)*3600)
			if len(evs) != 1 {
				t.Fatalf("%s: one event per change, got %d", name, len(evs))
			}
			e := evs[0]
			r := rec(e)
			if r["id"].(map[string]any)["applicationName"] != "admin" || first(e)["name"] != name || first(e)["type"] != w.typ {
				t.Fatalf("%s: %v", name, first(e))
			}
			ps := params(e)
			var names []string
			for n := range ps {
				names = append(names, n)
			}
			slices.Sort(names)
			wp := slices.Clone(w.params)
			slices.Sort(wp)
			if !slices.Equal(names, wp) {
				t.Fatalf("%s: parameters %v, want %v", name, names, wp)
			}
			email := r["actor"].(map[string]any)["email"].(string)
			if !adminEmails[email] {
				t.Fatalf("%s by %s, who is not an admin", name, email)
			}
			l := e.Label
			if !*l.Write || len(l.Detections) != 0 || l.Scenario != "baseline" || l.Attribution.Value != email {
				t.Fatalf("%s label %+v", name, l)
			}
			switch name {
			case "CHANGE_APPLICATION_SETTING":
				if ps["OLD_VALUE"]["value"] == ps["NEW_VALUE"]["value"] || ps["ORG_UNIT_NAME"]["value"] != c.World.Domain {
					t.Fatalf("setting change %v", ps)
				}
			case "RENAME_USER":
				old, nv := ps["USER_EMAIL"]["value"].(string), ps["NEW_VALUE"]["value"].(string)
				if old == nv || !strings.HasSuffix(nv, "@"+strings.SplitN(old, "@", 2)[1]) {
					t.Fatalf("rename %s to %s", old, nv)
				}
			case "CREATE_GROUP":
				if g := ps["GROUP_EMAIL"]["value"].(string); !strings.HasPrefix(g, "team-") || !strings.HasSuffix(g, "@"+c.World.Domain) {
					t.Fatalf("group %s", g)
				}
			}
		}
	}
}

func TestRenamedHandle(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"mateo.rossi": "m.rossi", // first.last becomes f.last
		"cwei":        "cwei2",   // no dot
		"a.b":         "a.b2",    // one-letter first part
		"mateo.":      "mateo.2", // nothing after the dot
	} {
		if got := renamedHandle(in); got != want {
			t.Errorf("renamedHandle(%q) = %q, want %q", in, got, want)
		}
	}
}

// The mistyped password lookalike: failures, then a success, from one person at one address, never labelled.
func TestMistypedPasswordLookalike(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(43)
	g := c.World.Workspace.Lookalikes.MistypedPassword.GapSeconds
	for _, fails := range []int{1, 3} {
		evs := drive(c, mistypedPassword(fails), t0+12*3600)
		if len(evs) != fails+1 {
			t.Fatalf("%d failures: %d events", fails, len(evs))
		}
		for i, e := range evs {
			want := "login_failure"
			if i == fails {
				want = "login_success"
			}
			if first(e)["name"] != want {
				t.Fatalf("event %d: %v, want %s", i, first(e)["name"], want)
			}
			if rec(e)["ipAddress"] != rec(evs[0])["ipAddress"] || rec(e)["actor"].(map[string]any)["email"] != rec(evs[0])["actor"].(map[string]any)["email"] {
				t.Fatal("a typo sequence keeps one person and one address")
			}
			if e.Label.Scenario != "baseline" || len(e.Label.Detections) != 0 || *e.Label.Write {
				t.Fatalf("a lookalike must never be labelled: %+v", e.Label)
			}
			if _, ok := params(e)["is_suspicious"]; ok != (want == "login_success") {
				t.Fatalf("is_suspicious belongs on login_success only")
			}
			if i > 0 {
				if gap := e.TS - evs[i-1].TS; gap < g.Min || gap > g.Max {
					t.Fatalf("gap %v outside %v", gap, g)
				}
			}
		}
	}
}

// Planned rates are configuration: at zero no admin change or typo appears, at a high rate they do.
func TestPlannedRates(t *testing.T) {
	t.Parallel()
	count := func(w *sdk.World) (admin, failures int) {
		for _, e := range run(sdk.NewCtx(5, w), 24*14, 3600) {
			switch first(e)["name"] {
			case "login_failure":
				failures++
			case "login_success":
			default:
				admin++
			}
		}
		return
	}
	set := func(r cfg.Rate) func(ws *cfg.Workspace) {
		return func(ws *cfg.Workspace) {
			ws.Events.Admin.ChangeApplicationSetting.Rate = r
			ws.Events.Admin.RenameUser.Rate = r
			ws.Events.Admin.CreateGroup.Rate = r
			ws.Lookalikes.MistypedPassword.Rate = r
		}
	}
	if a, f := count(worldWith(set(perDay(0)))); a != 0 || f != 0 {
		t.Fatalf("rates zero: %d admin changes, %d failures", a, f)
	}
	if a, f := count(worldWith(set(perDay(1)))); a < 20 || f < 5 {
		t.Fatalf("one a day each for two weeks: %d admin changes, %d failures", a, f)
	}
}

// The baseline knobs: login_types picks the login_type, flagged_reauth how many reauths Google flags.
func TestBaselineKnobs(t *testing.T) {
	t.Parallel()
	tally := func(pw, reauth, flagged float64) map[string]int {
		w := worldWith(func(ws *cfg.Workspace) {
			ws.Baseline.LoginTypes = cfg.LoginTypes{GooglePassword: pw, Reauth: reauth}
			ws.Baseline.FlaggedReauth = flagged
			set := perDay(0)
			ws.Events.Admin.ChangeApplicationSetting.Rate = set
			ws.Events.Admin.RenameUser.Rate = set
			ws.Events.Admin.CreateGroup.Rate = set
			ws.Lookalikes.MistypedPassword.Rate = set
		})
		got := map[string]int{}
		for _, e := range run(sdk.NewCtx(6, w), 200, 600) {
			ps := params(e)
			key := ps["login_type"]["value"].(string)
			if ps["is_suspicious"]["boolValue"] == true {
				key += "+suspicious"
			}
			got[key]++
		}
		return got
	}
	check := func(name string, got map[string]int, want string) {
		t.Helper()
		if len(got) != 1 || got[want] != 200 {
			t.Errorf("%s: %v, want only %s", name, got, want)
		}
	}
	check("password only", tally(1, 0, 1), "google_password")
	check("reauth, never flagged", tally(0, 1, 0), "reauth")
	check("reauth, always flagged", tally(0, 1, 1), "reauth+suspicious")
}

// Scenario detail: who signs in, from where, and which event is the attack's labelled one.
func TestScenarioDetail(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(47)
	by := map[string]sdk.Scenario{}
	for _, sc := range (source{}).Scenarios() {
		by[sc.Name] = sc
		if sc.Summary == "" || sc.Source != Kind {
			t.Errorf("%s: summary and source", sc.Name)
		}
	}
	for i := 0; i < 5; i++ {
		off := sdk.GenerateIncident(c, by["workspace_offboarded_login"], t0, "o-1")
		if len(off) != 1 {
			t.Fatalf("offboarded login: %d events", len(off))
		}
		e := off[0]
		if rec(e)["actor"].(map[string]any)["email"] != c.World.Offboarded[0].Email() || first(e)["name"] != "login_success" ||
			params(e)["login_type"]["value"] != "google_password" {
			t.Fatalf("offboarded login %v", rec(e))
		}
		if !*e.Label.Write || *e.Label.Incident != "o-1" || !slices.Equal(e.Label.Detections, []string{"offboarded_still_active"}) {
			t.Fatalf("offboarded label %+v", e.Label)
		}

		sus := sdk.GenerateIncident(c, by["workspace_suspicious_login"], t0, "s-1")
		if gap := sus[1].TS - sus[0].TS; gap < 20 || gap > 90 {
			t.Fatalf("success %v s after the failure", gap)
		}
		if params(sus[1])["is_suspicious"]["boolValue"] != true {
			t.Fatal("Google flags the attacker's success as suspicious")
		}
		for _, e := range sus {
			if params(e)["login_type"]["value"] != "google_password" || *e.Label.Incident != "s-1" ||
				e.Label.Scenario != "workspace_suspicious_login" {
				t.Fatalf("suspicious login %v %+v", params(e), e.Label)
			}
		}
		if rec(sus[0])["actor"].(map[string]any)["email"] != rec(sus[1])["actor"].(map[string]any)["email"] {
			t.Fatal("one person fails and then succeeds")
		}
	}
}

// Retime moves id.time and nothing else.
func TestRetimeOnlyMovesTime(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(49)
	evs := append(run(c, 50, 3600), sdk.GenerateIncident(c, (source{}).Scenarios()[1], t0, "r-1")...)
	for _, e := range evs {
		before, _ := json.Marshal(e.Record)
		source{}.Retime(&e, t0+0.25, 0)
		idm := rec(e)["id"].(map[string]any)
		if idm["time"] != "2026-11-01T00:00:00.250Z" {
			t.Fatalf("time %v", idm["time"])
		}
		idm["time"] = sdk.ISOMillis(e.TS)
		after, _ := json.Marshal(e.Record)
		if string(before) != string(after) {
			t.Fatal("retime changed more than id.time")
		}
	}
}
