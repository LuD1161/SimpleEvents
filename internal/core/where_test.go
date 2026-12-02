package core

import (
	"math"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/world"
)

const day0 = 1793491200.0 // 2026-11-01T00:00:00Z

// Stable values depend only on the seed and the parts, never move the RNG, and stay inside the requested range.
func TestStableDerivations(t *testing.T) {
	a, b := NewCtx(11), NewCtx(11)
	b.UUID() // move b's RNG: stable values must not care
	if a.Stable("x", "y") != b.Stable("x", "y") || a.StableB32(12, "k") != b.StableB32(12, "k") {
		t.Fatal("stable value depends on RNG position")
	}
	if a.Stable("x", "y") == a.Stable("xy") || a.Stable("x") == NewCtx(12).Stable("x") {
		t.Fatal("parts are not separated, or the seed is ignored")
	}
	before := a.RNG.Uint64()
	a2 := NewCtx(11)
	a2.Stable("z")
	a2.StableIPIn(netip.MustParsePrefix("203.0.113.0/24"), "z")
	if a2.RNG.Uint64() != before {
		t.Fatal("Stable moved the RNG")
	}
	if s := a.StableB32(7, "q"); !regexp.MustCompile(`^[A-Z2-7]{7}$`).MatchString(s) {
		t.Fatalf("StableB32 = %q", s)
	}
	for _, pfx := range []string{"203.0.113.0/24", "198.51.100.0/28", "192.0.2.0/30"} {
		p := netip.MustParsePrefix(pfx)
		last := netip.MustParseAddr(hostAt(p, uint32(1)<<(32-p.Bits())-1))
		for i := 0; i < 300; i++ {
			for _, s := range []string{a.IPIn(p), a.StableIPIn(p, "h", string(rune('a'+i%26)), strings.Repeat("x", i))} {
				ip := netip.MustParseAddr(s)
				if !p.Contains(ip) || ip == p.Addr() || ip == last {
					t.Fatalf("%s: %s is the network or broadcast address, or outside", pfx, s)
				}
			}
		}
	}
	// For a /24, IPIn draws exactly as IP does for the same block.
	x, y := NewCtx(3), NewCtx(3)
	if x.IPIn(netip.MustParsePrefix("198.51.100.0/24")) != y.IP("198.51.100") {
		t.Fatal("IPIn and IP disagree on a /24")
	}
}

// Whereabouts is a pure function of seed, person and time; its kinds follow the configured day shares, its
// addresses lie in the network the kind maps to, and travel shows up as transit, then the stay, then transit.
func TestWhereabouts(t *testing.T) {
	c := NewCtx(5)
	w := c.World
	other := NewCtx(5)
	other.UUID()
	counts := map[string]int{}
	total := 0
	for d := 0; d < 120; d++ {
		for _, p := range w.ActivePeople {
			ts := day0 + float64(d)*86400 + 13*3600
			wh := Whereabouts(c, p, ts)
			if wh != Whereabouts(other, p, ts) {
				t.Fatal("Whereabouts depends on RNG position")
			}
			if HomeIP(c, p, ts) != wh.IP {
				t.Fatal("HomeIP differs")
			}
			pfx, _ := w.ByName(Network(wh.Kind))
			if !pfx.Contains(netip.MustParseAddr(wh.IP)) {
				t.Fatalf("%s address %s not in %s", wh.Kind, wh.IP, pfx)
			}
			if wh.Kind == KindHome && wh.City.Name != p.Home.Name {
				t.Fatal("home day away from home")
			}
			counts[wh.Kind]++
			total++
		}
	}
	id := w.Identities
	vpn, proxy := float64(counts[KindVPN])/float64(total), float64(counts[KindProxyISP])/float64(total)
	if math.Abs(vpn-id.VPNDays) > 0.02 || math.Abs(proxy-id.ProxyISPDays) > 0.015 {
		t.Errorf("VPN share %.3f (want %.2f), proxy share %.3f (want %.2f)", vpn, id.VPNDays, proxy, id.ProxyISPDays)
	}
	if counts[KindTravel]+counts[KindTransit] == 0 {
		t.Fatalf("no trips in 120 days: %v", counts)
	}

	// Follow one trip hour by hour: transit, travel, transit, then home again, all with the hotel address.
	var tp trip
	var who world.Person
	for wk := int64(math.Floor(day0 / tripWeek)); tp.handle == ""; wk++ {
		if ts := c.tripsOf(wk); len(ts) > 0 {
			tp = ts[0]
		}
	}
	for _, p := range w.ActivePeople {
		if p.Handle == tp.handle {
			who = p
		}
	}
	if tp.dest.Name == who.Home.Name || math.Abs((tp.arrive-tp.depart)-(tp.back-tp.leave)) > 1e-3 {
		t.Fatalf("trip %+v", tp)
	}
	want := TransitHours(w.Identities.Travel, world.DistanceKm(who.Home, tp.dest)) * 3600
	if math.Abs((tp.arrive-tp.depart)-want) > 1e-3 {
		t.Fatalf("transit %.0fs, want %.0fs", tp.arrive-tp.depart, want)
	}
	for _, c2 := range []struct {
		ts   float64
		kind string
	}{{tp.depart + 1, KindTransit}, {tp.arrive + 1, KindTravel}, {tp.leave + 1, KindTransit}} {
		wh := Whereabouts(c, who, c2.ts)
		if wh.Kind != c2.kind || wh.IP != tp.ip || wh.City.Name != tp.dest.Name {
			t.Fatalf("at %v: %+v, want %s", c2.ts, wh, c2.kind)
		}
		if InTransit(c, who, c2.ts) != (c2.kind == KindTransit) {
			t.Fatal("InTransit disagrees")
		}
	}
	if Whereabouts(c, who, tp.back+1).Kind == KindTravel || InTransit(c, who, tp.back+1) {
		t.Fatal("trip did not end")
	}
	if Free(c, who, tp.depart+1, 0) || Free(c, who, tp.depart-60, 120) || !Free(c, who, tp.arrive+1, 0) {
		t.Fatal("Free must look at the horizon and exclude transit")
	}
	away := AwayAddresses(c, who, tp.depart, tp.back)
	if !away[tp.ip] {
		t.Fatal("the hotel address is not listed as away")
	}
	for ip := range away {
		if w.Net.People.Contains(netip.MustParseAddr(ip)) {
			t.Fatalf("home address %s listed as away", ip)
		}
	}
	// PickFree avoids the traveller while someone else is free, and falls back to the traveller when alone.
	pool := []world.Person{who, w.ActivePeople[0]}
	if who.Handle == w.ActivePeople[0].Handle {
		pool[1] = w.ActivePeople[1]
	}
	for i := 0; i < 20; i++ {
		if PickFree(c, pool, tp.depart+1, 0).Handle == who.Handle && Free(c, pool[1], tp.depart+1, 0) {
			t.Fatal("PickFree chose someone in transit")
		}
	}
	if PickFree(c, []world.Person{who}, tp.depart+1, 0).Handle != who.Handle {
		t.Fatal("PickFree fallback")
	}
}

// PersonAt and PersonFor never pick someone in transit, and a world without trips has nobody travelling.
func TestPersonPicking(t *testing.T) {
	c := NewCtx(8)
	for h := 0; h < 24*21; h++ {
		ts := day0 + float64(h)*3600
		if p := PersonAt(c, ts); InTransit(c, p, ts) {
			t.Fatal("PersonAt picked a traveller")
		}
		if p := PersonFor(c, ts, 3600); InTransit(c, p, ts) {
			t.Fatal("PersonFor picked a traveller")
		}
	}
	w := *world.Default()
	w.Identities.Travel.TripsPerWeek = 0
	nc := NewCtxWorld(8, &w)
	for d := 0; d < 30; d++ {
		for _, p := range w.ActivePeople {
			if k := Whereabouts(nc, p, day0+float64(d)*86400).Kind; k == KindTravel || k == KindTransit {
				t.Fatal("travel with trips_per_week 0")
			}
		}
	}
	// Without trips PersonAt still returns an active person.
	if p := PersonAt(nc, day0); p.Handle == "" {
		t.Fatal("no person")
	}
}

func TestNetworkAndPoisson(t *testing.T) {
	for k, want := range map[string]string{KindHome: "people", KindVPN: "vpn", KindProxyISP: "carrier", KindTravel: "hotels", KindTransit: "hotels", "": "people"} {
		if Network(k) != want {
			t.Errorf("Network(%q) = %s", k, Network(k))
		}
	}
	r := rand.New(rand.NewPCG(1, 1))
	for _, lambda := range []float64{0.5, 3, 900} {
		sum := 0
		for i := 0; i < 4000; i++ {
			sum += Poisson(r, lambda)
		}
		if m := float64(sum) / 4000; math.Abs(m-lambda)/lambda > 0.05 {
			t.Errorf("Poisson(%v) mean %.2f", lambda, m)
		}
	}
	if Poisson(r, 0) != 0 || Poisson(r, math.NaN()) != 0 {
		t.Error("Poisson of a non-positive or NaN mean")
	}
	c := NewCtx(1)
	var got [3]int
	for i := 0; i < 9000; i++ {
		got[Choose(c, 0.5, 0.25, 0.25)]++
	}
	if math.Abs(float64(got[0])/9000-0.5) > 0.03 {
		t.Errorf("Choose counts %v", got)
	}
}

type needsGCP struct{ fakeSource }

func (needsGCP) Available(w *world.World) bool { return w.HasGCP }

// For keeps the sources the world can run and the stories whose every source is kept.
func TestRegistryFor(t *testing.T) {
	r := &Registry{}
	r.Register(fakeSource{"a", "a.log"})
	r.Register(needsGCP{fakeSource{"g", "g.log"}})
	r.RegisterStories(Scenario{Name: "s_both", Source: "a.log+g.log"}, Scenario{Name: "s_a", Source: "a.log+a.log"})
	if len(r.Sources()) != 2 {
		t.Fatal("Sources")
	}
	w := *world.Default()
	w.HasGCP = false
	f := r.For(&w)
	if _, ok := f.ByName("g"); ok || len(f.Sources()) != 1 {
		t.Fatalf("unavailable source kept: %v", f.Names())
	}
	if _, ok := f.Scenario("s_both"); ok {
		t.Fatal("story over an unavailable source kept")
	}
	if _, ok := f.Scenario("s_a"); !ok {
		t.Fatal("story over available sources dropped")
	}
	w.HasGCP = true
	if !Available(needsGCP{}, &w) || !Available(fakeSource{}, &w) || len(r.For(&w).Sources()) != 2 {
		t.Fatal("Available")
	}
	if _, ok := r.ByKind("none"); ok {
		t.Fatal("ByKind miss")
	}
	if _, ok := r.ByName("none"); ok {
		t.Fatal("ByName miss")
	}
	if _, ok := r.Scenario("none"); ok {
		t.Fatal("Scenario miss")
	}
}

// The schema generator refuses a Go type it has no JSON Schema mapping for, and an object whose value cannot be
// encoded reports the error instead of writing half a document.
func TestSchemaEdges(t *testing.T) {
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic for a map type")
			}
		}()
		typeSchema(reflect.TypeOf(map[string]int{}), "")
	}()
	if _, err := (obj{{"k", make(chan int)}}).MarshalJSON(); err == nil {
		t.Error("unencodable value accepted")
	}
}
