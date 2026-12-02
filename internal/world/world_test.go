package world

import (
	"encoding/json"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"strings"
	"testing"
)

func TestOktaIDStableAndShaped(t *testing.T) {
	a := (Person{Handle: "priya.sharma", Name: "Priya Sharma", Domain: "example.com"}).OktaID()
	if a != (Person{Handle: "priya.sharma"}).OktaID() || len(a) != 20 || !strings.HasPrefix(a, "00u") {
		t.Fatalf("bad okta id %q", a)
	}
	if a == (Person{Handle: "arjun.mehta"}).OktaID() {
		t.Fatal("ids must differ per person")
	}
	if got := (Person{Handle: "priya.sharma", Name: "Priya Sharma"}).DisplayName(); got != "Priya Sharma" {
		t.Fatal(got)
	}
}

func TestWorldContents(t *testing.T) {
	w := Default()
	if len(w.People) != 22 || len(w.Offboarded) != 6 || w.Offboarded[0].Handle != "mateo.rossi" || len(w.ActivePeople) != 16 {
		t.Fatalf("people: %d active %d offboarded %d", len(w.People), len(w.ActivePeople), len(w.Offboarded))
	}
	if n := len(w.Res("aws_s3_bucket", Query{})); n != 8 {
		t.Fatalf("buckets: %d", n)
	}
	if n := len(w.Res("aws_s3_bucket", Query{Account: "111111111111", Managed: Managed(false)})); n != 1 {
		t.Fatalf("unmanaged prod buckets: %d", n)
	}
	if n := len(w.Res("aws_security_group", Query{Region: "eu-west-1"})); n != 2 {
		t.Fatalf("eu sg: %d", n)
	}
	for _, r := range w.Resources {
		if strings.Contains(r.ARN, "arn:aws") && !strings.Contains(r.ARN, "111111111111") && !strings.Contains(r.ARN, "222222222222") && !strings.HasPrefix(r.ARN, "arn:aws:s3:::") {
			t.Errorf("non-synthetic ARN %s", r.ARN)
		}
	}
}

func TestDescribeAndTerraform(t *testing.T) {
	w := Default()
	b, err := json.Marshal(w.Describe())
	if err != nil || !strings.Contains(string(b), `"owner_tag":null`) || !strings.Contains(string(b), "mateo.rossi@example.com") {
		t.Fatalf("describe: %v %s", err, b[:200])
	}
	states := w.TerraformStates()
	if len(states) != 4 {
		t.Fatalf("want 2 AWS accounts + 2 GCP projects, got %d", len(states))
	}
	managed := 0
	for _, r := range w.Resources {
		if r.Managed {
			managed++
		}
	}
	got := 0
	for _, s := range states {
		got += len(s.State.Resources)
		if s.State.Version != 4 || len(s.State.Lineage) != 36 {
			t.Errorf("state header: %+v", s.State)
		}
	}
	if got != managed {
		t.Fatalf("state resources %d != managed %d", got, managed)
	}
	if states[0].Key != "111111111111" || states[2].Key != "example-prod-111111" {
		t.Fatalf("state order: %s %s", states[0].Key, states[2].Key)
	}
	if !strings.HasSuffix(states[2].State.Lineage, "-example-prod") {
		t.Fatalf("lineage %s", states[2].State.Lineage)
	}
}

func at(s string) float64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return float64(t.Unix())
}

// Who acts follows local working hours: at 12:00 in Bengaluru on a weekday (06:30 UTC, the middle of the night in
// the Americas) Priya Sharma is picked far more often than Noah Johnson in San Francisco, and the other way round
// at 12:00 in San Francisco.
func TestPersonAtFollowsLocalWorkingHours(t *testing.T) {
	w := Default()
	count := func(ts float64) map[string]int {
		n := map[string]int{}
		for i := 0; i < 10000; i++ {
			n[w.PersonAt(ts, float64(i)/10000).Handle]++
		}
		return n
	}
	india := count(at("2026-11-04T06:30:00Z")) // Wednesday 12:00 IST, Tuesday 22:30 PST
	if india["priya.sharma"] < 3*india["noah.johnson"] || india["mateo.rossi"] != 0 {
		t.Fatalf("12:00 IST: %v", india)
	}
	sf := count(at("2026-11-04T20:00:00Z")) // Wednesday 12:00 PST, Thursday 01:30 IST
	if sf["noah.johnson"] < 3*sf["priya.sharma"] {
		t.Fatalf("12:00 PST: %v", sf)
	}
	// Activity is the mean weight: a weekend night everywhere is quieter than a weekday afternoon in Europe.
	if a, b := w.Activity(at("2026-11-04T13:00:00Z")), w.Activity(at("2026-11-08T02:00:00Z")); a <= b {
		t.Fatalf("activity weekday %v weekend %v", a, b)
	}
}

// Impossible travel goes at least min_travel_km away from home, never to the person's own city.
func TestFarFromHome(t *testing.T) {
	w := Default()
	cfg := config.Default()
	for _, p := range w.ActivePeople {
		far := w.FarFrom(p)
		if len(far) == 0 {
			t.Fatalf("%s has no far location", p.Handle)
		}
		for _, l := range far {
			d := config.DistanceKm(config.Location{Lat: p.Home.Lat, Lon: p.Home.Lon}, config.Location{Lat: l.Lat, Lon: l.Lon})
			if d < cfg.Okta.MinTravelKm || l.Name == p.Home.Name {
				t.Fatalf("%s: %s is %.0f km from %s", p.Handle, l.Name, d, p.Home.Name)
			}
		}
	}
	// London to New York is about 5570 km.
	if d := config.DistanceKm(config.Location{Lat: 51.5155, Lon: -0.0905}, config.Location{Lat: 40.7013, Lon: -74.0129}); d < 5500 || d > 5650 {
		t.Fatalf("London-New York %.0f km", d)
	}
}
