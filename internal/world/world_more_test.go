package world

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

func TestByNameReturnsNetworkAndOwner(t *testing.T) {
	t.Parallel()
	w := Default()
	for _, c := range []struct {
		name  string
		want  string
		owner config.NetworkOwner
	}{
		{"vpn", w.Net.VPN.String(), w.Owners.VPN},
		{"carrier", w.Net.Carrier.String(), w.Owners.Carrier},
		{"hotels", w.Net.Hotels.String(), w.Owners.Hotels},
		{"far_away", w.Net.FarAway.String(), w.Owners.FarAway},
		{"unfamiliar", w.Net.Unfamiliar.String(), w.Owners.Unfamiliar},
		{"people", w.Net.People.String(), w.Owners.People},
		{"anything else", w.Net.People.String(), w.Owners.People}, // unknown names fall back to people
	} {
		p, o := w.ByName(c.name)
		if p.String() != c.want || o != c.owner {
			t.Errorf("ByName(%q) = %s %+v, want %s %+v", c.name, p, o, c.want, c.owner)
		}
		if !p.IsValid() || o.Org == "" {
			t.Errorf("ByName(%q): invalid prefix or empty owner", c.name)
		}
	}
	if w.Net.VPN == w.Net.People {
		t.Fatal("vpn and people ranges should differ in the default")
	}
}

func TestIamUserHelpers(t *testing.T) {
	t.Parallel()
	w := Default()
	// From default.yaml: deploy-legacy owned by priya.sharma (active), mateo-cli by mateo.rossi (offboarded),
	// svc-reporting with no tags at all.
	if u := w.OwnedIamUser(); u.Name != "deploy-legacy" || u.Owner != "priya.sharma@example.com" {
		t.Errorf("OwnedIamUser = %+v", u)
	}
	if u := w.OffboardedIamUser(); u.Name != "mateo-cli" || u.Owner != "mateo.rossi@example.com" {
		t.Errorf("OffboardedIamUser = %+v", u)
	}
	if u := w.UntaggedIamUser(); u.Name != "svc-reporting" || u.Owner != "" || u.DisplayName != "" {
		t.Errorf("UntaggedIamUser = %+v", u)
	}
	if u, ok := w.IamUserOwnedBy("mateo.rossi@example.com"); !ok || u.Name != "mateo-cli" {
		t.Errorf("IamUserOwnedBy(mateo) = %+v %v", u, ok)
	}
	if u, ok := w.IamUserOwnedBy("nobody@example.com"); ok || u != (IamUser{}) {
		t.Errorf("IamUserOwnedBy(nobody) = %+v %v, want zero and false", u, ok)
	}

	// A world without IAM users returns zero values instead of panicking.
	empty := &World{}
	if empty.OwnedIamUser() != (IamUser{}) || empty.OffboardedIamUser() != (IamUser{}) || empty.UntaggedIamUser() != (IamUser{}) {
		t.Fatal("helpers on a world without IAM users should return zero values")
	}
}

func TestTeamMembers(t *testing.T) {
	t.Parallel()
	w := Default()
	teams := map[string]bool{}
	for _, p := range w.ActivePeople {
		teams[p.Team] = true
	}
	if len(teams) < 2 {
		t.Fatalf("default should have several teams, got %v", teams)
	}
	total := 0
	for team := range teams {
		ms := w.TeamMembers([]string{team})
		if len(ms) == 0 {
			t.Errorf("team %s has no members", team)
		}
		for _, p := range ms {
			if p.Team != team || p.Offboarded {
				t.Errorf("TeamMembers(%s) returned %+v", team, p)
			}
		}
		total += len(ms)
	}
	if total != len(w.ActivePeople) {
		t.Errorf("members over all teams = %d, want %d active people", total, len(w.ActivePeople))
	}
	var all []string
	for team := range teams {
		all = append(all, team)
	}
	if got := len(w.TeamMembers(all)); got != len(w.ActivePeople) {
		t.Errorf("TeamMembers(all teams) = %d people, want %d (each person once)", got, len(w.ActivePeople))
	}
	if got := w.TeamMembers([]string{"no-such-team"}); got != nil {
		t.Errorf("unknown team returned %v", got)
	}
}

func TestDistanceKmMatchesConfig(t *testing.T) {
	t.Parallel()
	london := Location{Name: "London", Lat: 51.5155, Lon: -0.0905}
	ny := Location{Name: "New York", Lat: 40.7013, Lon: -74.0129}
	if d := DistanceKm(london, ny); d < 5500 || d > 5650 {
		t.Fatalf("London-New York %.0f km", d)
	}
	if d := DistanceKm(london, london); d != 0 {
		t.Fatalf("distance to self = %v", d)
	}
	if DistanceKm(london, ny) != DistanceKm(ny, london) {
		t.Fatal("distance should be symmetric")
	}
}

func TestWorkdaysPerWeek(t *testing.T) {
	t.Parallel()
	if n := Default().WorkdaysPerWeek(); n != 5 {
		t.Fatalf("default has mon-fri, got %d", n)
	}
	c := config.Default()
	c.Company.WorkingHours.Weekdays = []string{"mon", "wed", "sat"}
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if n := w.WorkdaysPerWeek(); n != 3 {
		t.Fatalf("WorkdaysPerWeek = %d, want 3", n)
	}
}

func TestPersonAtEdgeCases(t *testing.T) {
	t.Parallel()
	ts := at("2026-11-04T12:00:00Z")
	// No active people: the zero person.
	if p := (&World{}).PersonAt(ts, 0.5); p != (Person{}) {
		t.Fatalf("empty world picked %+v", p)
	}
	// Everyone at weight 0 (outside hours weigh nothing, and no working day): the pick is uniform by u.
	c := config.Default()
	c.Company.WorkingHours.OutsideWeight = 0
	c.Company.WorkingHours.WeekendWeight = 0
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	sat := at("2026-11-07T03:00:00Z") // Saturday everywhere in the default's time zones, before most offices open
	if a := w.Activity(sat); a != 0 {
		t.Fatalf("activity with zero weights = %v", a)
	}
	n := len(w.ActivePeople)
	for i := 0; i < n; i++ {
		u := (float64(i) + 0.5) / float64(n)
		if got := w.PersonAt(sat, u); got.Handle != w.ActivePeople[i].Handle {
			t.Fatalf("PersonAt(u=%v) = %s, want %s", u, got.Handle, w.ActivePeople[i].Handle)
		}
	}
	// u at the top of the range still returns a valid person.
	if p := Default().PersonAt(ts, 0.999999999); p.Handle == "" || p.Offboarded {
		t.Fatalf("PersonAt(u near 1) = %+v", p)
	}
	// The same slot is cached: repeated calls agree.
	if Default().PersonAt(ts, 0.3) != Default().PersonAt(ts+60, 0.3) {
		t.Fatal("two times in the same 15-minute slot should pick the same person for the same u")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		edit func(c *config.Config)
		want string
	}{
		{"time zone", func(c *config.Config) { c.Locations[0].TZ = "Mars/Olympus_Mons" }, "world: location "},
		{"start", func(c *config.Config) { c.Company.WorkingHours.Start = "nine" }, "working_hours.start"},
		{"end", func(c *config.Config) { c.Company.WorkingHours.End = "25:99" }, "working_hours.end"},
		{"network", func(c *config.Config) { c.Networks.Carrier = "not-a-prefix" }, `world: network "not-a-prefix"`},
	} {
		cfg := config.Default()
		c.edit(cfg)
		w, err := New(cfg)
		if err == nil || w != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: New = %v, %v; want error containing %q", c.name, w, err, c.want)
		}
	}
}

func TestNewWithoutOptionalSections(t *testing.T) {
	t.Parallel()
	c := config.Default()
	c.AWS, c.GCP, c.Okta, c.GitHub, c.Workspace = nil, nil, nil, nil, nil
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if w.HasAWS || w.HasGCP || w.HasOkta || w.HasGitHub || w.HasWorkspace {
		t.Fatalf("sections left out should be unavailable: %+v", w)
	}
	if len(w.Resources) != 0 || len(w.IamUsers) != 0 || w.FarFrom(w.ActivePeople[0]) != nil {
		t.Fatal("no resources, IAM users or far locations without their sections")
	}
	if len(w.People) != len(Default().People) {
		t.Fatal("people do not depend on the optional sections")
	}
}

func TestDefaultSourcesFilled(t *testing.T) {
	t.Parallel()
	w := Default()
	if !w.HasAWS || w.AWSProd != "111111111111" || w.AWSStaging != "222222222222" || len(w.AWSRegions) == 0 {
		t.Errorf("aws: %v %s %s %v", w.HasAWS, w.AWSProd, w.AWSStaging, w.AWSRegions)
	}
	for _, name := range w.PermissionSetNames {
		if w.PermissionSets[name] == "" {
			t.Errorf("permission set %s has no id", name)
		}
	}
	if !w.HasGCP || w.GCPProd == "" || w.GCPProjects[w.GCPProd] == "" || w.GCPWifPool == "" {
		t.Errorf("gcp: %v %s %v %s", w.HasGCP, w.GCPProd, w.GCPProjects, w.GCPWifPool)
	}
	if !w.HasGitHub || len(w.GithubRepos) == 0 {
		t.Errorf("github: %v %v", w.HasGitHub, w.GithubRepos)
	}
	for _, r := range w.GithubRepos {
		if !strings.HasPrefix(r, w.GithubOrg+"/") {
			t.Errorf("repo %s is not under org %s", r, w.GithubOrg)
		}
	}
	if !w.HasWorkspace || w.WorkspaceCustomerID == "" || !w.HasOkta || w.OktaOrg == "" {
		t.Errorf("workspace/okta: %v %q %v %q", w.HasWorkspace, w.WorkspaceCustomerID, w.HasOkta, w.OktaOrg)
	}
	kinds := map[string]bool{}
	for _, r := range w.Resources {
		kinds[r.Kind] = true
		if r.Managed != (r.TFName != "") {
			t.Errorf("%s %s: managed=%v but terraform name %q", r.Kind, r.Name, r.Managed, r.TFName)
		}
		if r.Kind == "google_compute_instance" && r.Extra["instance_id"] == "" {
			t.Errorf("gcp instance %s has no instance_id", r.Name)
		}
	}
	for _, k := range []string{"aws_s3_bucket", "aws_security_group", "aws_iam_role", "google_storage_bucket", "google_compute_firewall"} {
		if !kinds[k] {
			t.Errorf("default world has no %s", k)
		}
	}
}
