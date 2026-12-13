package all

// Guardrails for "the generator encodes mechanics; the configuration encodes realism" (docs/decisions.md): a
// configured volume comes out as configured, with nothing in code capping it, and the planned volumes of the
// default configuration either fit the run or are reported.

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/cadence"
	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// edited parses the built-in default with the replacements old -> new applied, in order.
func edited(t *testing.T, pairs ...string) *world.World {
	t.Helper()
	src := string(config.DefaultYAML())
	for i := 0; i+1 < len(pairs); i += 2 {
		if !strings.Contains(src, pairs[i]) {
			t.Fatalf("default.yaml lacks %q", pairs[i])
		}
		src = strings.Replace(src, pairs[i], pairs[i+1], 1)
	}
	c, err := config.Parse("test.yaml", []byte(src), config.Options{})
	if err != nil {
		t.Fatal(err)
	}
	w, err := world.New(c)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// generate runs plan over w and returns the events (re-deliveries left out) and the planner's counters.
func generate(t *testing.T, w *world.World, seed int64, p engine.Plan) ([]core.Ev, []cadence.Stats) {
	t.Helper()
	c := core.NewCtxWorld(seed, w)
	it, err := engine.Generate(core.Default, c, p)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Ev
	for _, e := range it {
		if !e.Label.Duplicate {
			out = append(out, *e)
		}
	}
	return out, cadence.Collect(c)
}

func kindStats(stats []cadence.Stats, source, kind string) cadence.KindStats {
	for _, s := range stats {
		for _, k := range s.Kinds {
			if s.Source == source && k.Kind == kind {
				return k
			}
		}
	}
	return cadence.KindStats{}
}

// 100,000 GitHub invitations a day is a configuration, not a code change: one day of github traffic with
// github.events.org_invite_member at per_day 100000 plans exactly 100,000 org.invite_member events and emits every
// one that falls before the run's last slot, as long as -n leaves room for them (schedule.max_share 1 lets planned events take every slot).
func TestConfiguredVolumeIsExact(t *testing.T) {
	w := edited(t,
		"org_invite_member: {per_month: 3,", "org_invite_member: {per_day: 100000,",
		"  schedule: {max_share: 0.2, max_wait_minutes: 120, counts: exact}  # as for aws\n  # Organization",
		"  schedule: {max_share: 1, max_wait_minutes: 120, counts: exact}  # as for aws\n  # Organization")
	start := 1793577600.0 // 2026-11-02T00:00:00Z
	evs, stats := generate(t, w, 1, engine.Plan{Count: 400000, Start: start, End: start + 86400,
		Mix: []core.Weighted{{Name: "github", Weight: 1}}})
	n := 0
	for _, e := range evs {
		if rec(e)["action"] == "org.invite_member" {
			n++
		}
	}
	k := kindStats(stats, "github", "events.org_invite_member")
	// Planned times and slots are both drawn by activity, so the last few invitations can fall after the run's
	// last slot: those are unreached (the run ended first), never dropped, and every other one is emitted.
	if k.Planned != 100000 || int64(n) != k.Started || k.Started+k.Unreached != 100000 || k.Dropped != 0 || k.Unreached > 5 {
		t.Fatalf("org.invite_member: %d events, counters %+v; want 100000 planned, all emitted but at most 5 after the last slot", n, k)
	}
}

// The schedule's count model: exact gives each window the rate (rounded), poisson varies around it.
func TestCountModels(t *testing.T) {
	for _, model := range []string{"exact", "poisson"} {
		w := edited(t,
			"      per_week: 4  # occurrences per week", "      per_week: 70  # occurrences per week",
			"  schedule: {max_share: 0.2, max_wait_minutes: 120, counts: exact}  # how planned sequences fit into -n, as for aws",
			"  schedule: {max_share: 1, max_wait_minutes: 120, counts: "+model+"}")
		_, stats := generate(t, w, 2, engine.Plan{Count: 40000, Start: realismEnd - 2*week, End: realismEnd,
			Mix: []core.Weighted{{Name: "okta", Weight: 1}}})
		k := kindStats(stats, "okta", "lookalikes.mistyped_password")
		switch {
		case model == "exact" && (k.Planned < 139 || k.Planned > 141):
			t.Errorf("exact: %d planned in two weeks, want 140 (+-1)", k.Planned)
		case model == "poisson" && (k.Planned < 100 || k.Planned > 180):
			t.Errorf("poisson: %d planned in two weeks, want about 140", k.Planned)
		}
		if k.Dropped != 0 {
			t.Errorf("%s: %d dropped with max_share 1", model, k.Dropped)
		}
	}
}

// The lookalikes an independent evaluation found missing: helpdesk MFA resets (3 a week since the name-only
// measurement gap was closed; 1 when the evaluation ran), Workspace mistyped
// passwords (3 a week) and business trips (2 a week). Over eight weeks at the default -n they are all present at
// their rates. At the README's old -n 2000 the run is too small to carry them: then the planner must say so
// (cadence.Warnings) instead of dropping them silently.
func TestLookalikesOverEightWeeks(t *testing.T) {
	const weeks = 8
	for _, n := range []int{100000, 2000} {
		w := world.Default()
		evs, stats := generate(t, w, 1, engine.Plan{Count: n, Start: realismEnd - weeks*week, End: realismEnd, Mix: allMix})
		resets, failures := 0, 0
		cities := map[string]bool{} // person|city outside home
		home := map[string]string{}
		for _, p := range w.People {
			home[p.Email()] = p.Home.Name
		}
		for _, e := range evs {
			if e.Label.Scenario != "baseline" {
				continue
			}
			r := rec(e)
			switch e.Source {
			case "okta.system_log":
				if r["eventType"] == "user.mfa.factor.reset_all" {
					resets++
				}
				act, _ := r["actor"].(map[string]any)
				cl, _ := r["client"].(map[string]any)
				if geo, _ := cl["geographicalContext"].(map[string]any); geo != nil && act["type"] == "User" {
					if email := act["alternateId"].(string); geo["city"] != home[email] {
						cities[email+"|"+geo["city"].(string)] = true
					}
				}
			case "google.workspace":
				if r["events"].([]any)[0].(map[string]any)["name"] == "login_failure" {
					failures++
				}
			}
		}
		reset := kindStats(stats, "okta", "lookalikes.helpdesk_mfa_reset")
		typo := kindStats(stats, "workspace", "lookalikes.mistyped_password")
		t.Logf("-n %d: %d resets (%+v), %d Workspace failures (%+v), %d person-cities away", n, resets, reset, failures, typo, len(cities))
		if reset.Planned < 23 || reset.Planned > 25 || typo.Planned < 23 || typo.Planned > 25 {
			t.Fatalf("-n %d: planned %d resets and %d typos in 8 weeks, want 24 and 24 (+-1)", n, reset.Planned, typo.Planned)
		}
		if int64(resets) != reset.Started || int64(failures) != typo.Started {
			t.Fatalf("-n %d: emitted %d resets and %d failures, but %d and %d sequences started", n, resets, failures, reset.Started, typo.Started)
		}
		dropped := reset.Dropped + typo.Dropped
		warned := strings.Join(cadence.Warnings(stats, n), "\n")
		switch {
		// At the default -n neither lookalike source may warn. Other sources' planned objects are not this test's
		// subject: a gcp deploy at the edge of gcp.schedule.max_share moves with every change to the baseline draws.
		case n == 100000 && (dropped != 0 || strings.Contains(warned, "okta:") || strings.Contains(warned, "workspace:")):
			t.Fatalf("default -n dropped %d lookalikes: %s", dropped, warned)
		case dropped > 0 && (!strings.Contains(warned, "okta:") && reset.Dropped > 0 || !strings.Contains(warned, "workspace:") && typo.Dropped > 0):
			t.Fatalf("-n %d dropped %d lookalikes without a warning: %q", n, dropped, warned)
		}
		if n == 100000 && len(cities) < 8 {
			t.Fatalf("only %d person-cities away from home in 8 weeks of 2 trips a week", len(cities))
		}
	}
}

// Home broadband, the carrier, the corporate VPN and hotels each have their own range, and Okta reports the owner
// of the range an address is in: an address and its asOrg never disagree.
func TestAddressAndOwnerAgree(t *testing.T) {
	w := world.Default()
	owner := map[string]netip.Prefix{}
	for _, name := range config.NetworkNames {
		p, o := w.ByName(name)
		if q, ok := owner[o.Org]; ok && q != p && o.Org != "example-isp" { // people and unfamiliar share an ISP
			t.Fatalf("%s owns two ranges", o.Org)
		}
		owner[o.Org] = p
	}
	evs := run(t, 4, 40000, 4, []core.Weighted{{Name: "okta", Weight: 1}}, nil)
	seen := map[string]int{}
	for _, e := range evs {
		r := rec(e)
		cl, _ := r["client"].(map[string]any)
		ip, _ := cl["ipAddress"].(string)
		if ip == "" {
			continue
		}
		org := r["securityContext"].(map[string]any)["asOrg"].(string)
		seen[org]++
		a := netip.MustParseAddr(ip)
		if org == "example-isp" { // networks.people and networks.unfamiliar share this ISP
			if unfamiliar, _ := w.ByName("unfamiliar"); !w.Net.People.Contains(a) && !unfamiliar.Contains(a) {
				t.Fatalf("%s reported as %s but outside networks.people and networks.unfamiliar", ip, org)
			}
			continue
		}
		if !owner[org].Contains(a) {
			t.Fatalf("%s reported as %s, whose range is %s", ip, org, owner[org])
		}
	}
	for _, org := range []string{"example-isp", "example-corp-vpn", "example-mobile", "example-hotel-net"} {
		if seen[org] == 0 {
			t.Errorf("no baseline sign-in reported %s: %v", org, seen)
		}
	}
}
