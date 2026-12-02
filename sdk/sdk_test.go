package sdk_test

import (
	"math"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

const ts0 = 1793491200.0 // 2026-11-01T00:00:00Z

// The registry wrappers return what the sources registered: every built-in source, sorted by name, each found
// again by its name and by its kind, and nothing for an unknown key.
func TestRegistryWrappers(t *testing.T) {
	srcs := sdk.Sources()
	var names []string
	for _, s := range srcs {
		names = append(names, s.Name())
	}
	for _, want := range []string{"aws", "gcp", "github", "okta", "workspace"} {
		if _, ok := sdk.SourceByName(want); !ok {
			t.Errorf("source %s not registered (have %v)", want, names)
		}
	}
	if !sort.StringsAreSorted(names) {
		t.Errorf("Sources not sorted by name: %v", names)
	}
	for _, s := range srcs {
		if got, ok := sdk.SourceByName(s.Name()); !ok || got.Kind() != s.Kind() {
			t.Errorf("SourceByName(%s) = %v, %v", s.Name(), got, ok)
		}
		if got, ok := sdk.SourceByKind(s.Kind()); !ok || got.Name() != s.Name() {
			t.Errorf("SourceByKind(%s) = %v, %v", s.Kind(), got, ok)
		}
	}
	if _, ok := sdk.SourceByName("no-such-source"); ok {
		t.Error("unknown name found")
	}
	if _, ok := sdk.SourceByKind("no.such_kind"); ok {
		t.Error("unknown kind found")
	}

	scs := sdk.Scenarios()
	seen, stories := map[string]bool{}, 0
	for _, sc := range scs {
		if seen[sc.Name] {
			t.Errorf("scenario %s listed twice", sc.Name)
		}
		seen[sc.Name] = true
		if sc.Story() {
			stories++
		}
		got, ok := sdk.ScenarioByName(sc.Name)
		if !ok || got.Source != sc.Source || got.Summary != sc.Summary {
			t.Errorf("ScenarioByName(%s) = %+v, %v", sc.Name, got, ok)
		}
		for _, k := range strings.Split(sc.Source, "+") {
			if _, ok := sdk.SourceByKind(k); !ok {
				t.Errorf("scenario %s names unregistered kind %s", sc.Name, k)
			}
		}
	}
	if len(scs) < 20 || stories == 0 {
		t.Errorf("want many scenarios including stories, got %d (%d stories)", len(scs), stories)
	}
	if _, ok := sdk.ScenarioByName("no_such_scenario"); ok {
		t.Error("unknown scenario found")
	}
}

type toy struct{ name string }

func (s toy) Name() string                    { return s.name }
func (s toy) Kind() string                    { return s.name + ".log" }
func (toy) Baseline(*sdk.Ctx, float64) sdk.Ev { return sdk.Ev{} }
func (toy) Scenarios() []sdk.Scenario         { return nil }
func (toy) Retime(e *sdk.Ev, ts, _ float64)   { e.TS = ts }
func (s toy) story(name string) sdk.Scenario {
	return sdk.Scenario{Name: name, Source: s.Kind() + "+aws.cloudtrail"}
}
func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() { _ = recover() }()
	f()
	t.Errorf("%s did not panic", what)
}

// Register and RegisterStories reach the shared registry; registering a name twice is a programming error.
func TestRegisterAndStories(t *testing.T) {
	s := toy{"sdk-test-toy"}
	sdk.Register(s)
	if got, ok := sdk.SourceByName(s.Name()); !ok || got.Kind() != s.Kind() {
		t.Fatal("registered source not found")
	}
	mustPanic(t, "duplicate Register", func() { sdk.Register(s) })
	sdk.RegisterStories(s.story("zz_sdk_test_story"))
	sc, ok := sdk.ScenarioByName("zz_sdk_test_story")
	if !ok || !sc.Story() {
		t.Fatalf("story not registered: %+v %v", sc, ok)
	}

	c := sdk.EventCatalog{Kind: "sdk-test.catalog", Title: "t"}
	sdk.RegisterEventCatalog(c)
	mustPanic(t, "duplicate RegisterEventCatalog", func() { sdk.RegisterEventCatalog(c) })
	cats := sdk.EventCatalogs()
	var kinds []string
	for _, c := range cats {
		kinds = append(kinds, c.Kind)
	}
	if !sort.StringsAreSorted(kinds) || !strings.Contains(strings.Join(kinds, " "), "sdk-test.catalog") ||
		!strings.Contains(strings.Join(kinds, " "), "aws.cloudtrail") {
		t.Errorf("EventCatalogs = %v", kinds)
	}
}

// NewCtx is a pure function of the seed: the same seed draws the same sequence, another seed does not, and the
// context uses the world it was given.
func TestNewCtxDeterminism(t *testing.T) {
	w := sdktest.World()
	a, b, other := sdk.NewCtx(42, w), sdk.NewCtx(42, w), sdk.NewCtx(43, w)
	if a.World != w || a.Seed != 42 {
		t.Fatal("context does not carry its world and seed")
	}
	same, differs := true, false
	for i := 0; i < 100; i++ {
		x, y, z := a.UUID(), b.UUID(), other.UUID()
		same = same && x == y
		differs = differs || x != z
	}
	if !same || !differs {
		t.Fatalf("same seed equal: %v, other seed differs: %v", same, differs)
	}
	// The context is the engine's: a source's baseline drawn from equal seeds is identical.
	src, _ := sdk.SourceByName("okta")
	e1 := src.Baseline(sdk.NewCtx(7, w), ts0)
	e2 := src.Baseline(sdk.NewCtx(7, w), ts0)
	if *e1.Label.EventID != *e2.Label.EventID {
		t.Fatal("baseline differs for the same seed")
	}
}

func TestLabels(t *testing.T) {
	l := sdk.NewLabel("e1", "x.log", sdk.LabelOpts{Write: true, Managed: true, Console: true, Scenario: "s", Incident: "s-1"})
	if *l.EventID != "e1" || l.Source != "x.log" || !l.Clickops || *l.PlannedInCode || *l.Incident != "s-1" {
		t.Fatalf("label %+v", l)
	}
	ne := sdk.NewNoEventLabel("x.log", ts0, sdk.NoEvent{Reason: sdk.ReasonInGuest}, sdk.LabelOpts{Scenario: "ignored", Write: true})
	if ne.EventID != nil || ne.Scenario != sdk.NoEventScenario || ne.TS != "2026-11-01T00:00:00.000000Z" || ne.NoEvent.Reason != sdk.ReasonInGuest {
		t.Fatalf("no-event label %+v", ne)
	}
}

// Choose follows the shares (laid end to end) and ChooseWeighted the relative weights, never picking a zero.
func TestChooseDistributions(t *testing.T) {
	c := sdk.NewCtx(1, sdktest.World())
	const n = 20000
	var got [3]int
	for i := 0; i < n; i++ {
		got[sdk.Choose(c, 0.2, 0.3, 0.5)]++
	}
	for i, want := range []float64{0.2, 0.3, 0.5} {
		if f := float64(got[i]) / n; math.Abs(f-want) > 0.02 {
			t.Errorf("Choose share %d = %.3f, want %.2f", i, f, want)
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	var w [3]int
	for i := 0; i < n; i++ {
		w[sdk.ChooseWeighted(r.Float64(), 1, 0, 3)]++
	}
	if w[1] != 0 || math.Abs(float64(w[2])/n-0.75) > 0.02 {
		t.Errorf("ChooseWeighted counts %v", w)
	}
	if p := sdk.Pick(c, []string{"only"}); p != "only" {
		t.Fatal(p)
	}
}

func TestTimeWrappers(t *testing.T) {
	if sdk.ISO(ts0+0.25, true) != "2026-11-01T00:00:00.250000Z" || sdk.ISO(ts0, false) != "2026-11-01T00:00:00Z" ||
		sdk.ISOMillis(ts0+0.25) != "2026-11-01T00:00:00.250Z" || sdk.FromEpoch(ts0).Year() != 2026 {
		t.Fatal("formatting")
	}
	back, err := sdk.ParseISO(sdk.ISO(ts0+1.5, true))
	if err != nil || back != ts0+1.5 {
		t.Fatalf("round trip: %v %v", back, err)
	}
	if _, err := sdk.ParseISO("yesterday"); err == nil {
		t.Fatal("bad time accepted")
	}
}

// The whereabouts helpers agree with each other: HomeIP is Whereabouts' address, a person in transit is not
// Free, PersonAt never returns someone in transit, AwayAddresses holds only addresses away from home, and every
// address lies in the network its kind maps to.
func TestWhereabouts(t *testing.T) {
	w := sdktest.World()
	c := sdk.NewCtx(5, w)
	kinds := map[string]int{}
	transitSeen := false
	for h := 0; h < 24*7*4; h++ {
		ts := ts0 + float64(h)*3600
		for _, p := range w.ActivePeople {
			wh := sdk.Whereabouts(c, p, ts)
			kinds[wh.Kind]++
			if sdk.HomeIP(c, p, ts) != wh.IP {
				t.Fatal("HomeIP differs from Whereabouts")
			}
			pfx, _ := w.ByName(sdk.Network(wh.Kind))
			if !pfx.Contains(netip.MustParseAddr(wh.IP)) {
				t.Fatalf("%s address %s outside %s", wh.Kind, wh.IP, pfx)
			}
			in := sdk.InTransit(c, p, ts)
			if in != (wh.Kind == sdk.KindTransit) {
				t.Fatalf("InTransit %v but kind %s", in, wh.Kind)
			}
			if in {
				transitSeen = true
				if sdk.Free(c, p, ts, 0) {
					t.Fatal("a person in transit is Free")
				}
			}
		}
		if p := sdk.PersonAt(c, ts); sdk.InTransit(c, p, ts) {
			t.Fatal("PersonAt picked someone in transit")
		}
		if p := sdk.PersonFor(c, ts, 1800); sdk.InTransit(c, p, ts) {
			t.Fatal("PersonFor picked someone in transit")
		}
	}
	if !transitSeen || kinds[sdk.KindHome] == 0 || kinds[sdk.KindVPN] == 0 || kinds[sdk.KindTravel] == 0 {
		t.Fatalf("default world should show home, VPN, travel and transit days: %v", kinds)
	}
	p := w.ActivePeople[0]
	for ip := range sdk.AwayAddresses(c, p, ts0, ts0+28*86400) {
		if a := netip.MustParseAddr(ip); w.Net.People.Contains(a) {
			t.Errorf("home address %s listed as away", ip)
		}
	}
	if got := sdk.PickFree(c, w.ActivePeople[:1], ts0, 0); got.Handle != p.Handle {
		t.Fatal("PickFree over one person")
	}
	if sdk.Network("nonsense") != "people" || sdk.Network(sdk.KindProxyISP) != "carrier" {
		t.Fatal("Network mapping")
	}
}

func TestSmallHelpers(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	sum := 0
	for i := 0; i < 5000; i++ {
		sum += sdk.Poisson(r, 4)
	}
	if mean := float64(sum) / 5000; math.Abs(mean-4) > 0.15 {
		t.Errorf("Poisson mean %.3f, want 4", mean)
	}
	if sdk.Poisson(r, 0) != 0 || sdk.Poisson(r, -1) != 0 {
		t.Error("Poisson of a non-positive mean must be 0")
	}
	if !*sdk.Managed(true) || *sdk.Managed(false) {
		t.Error("Managed")
	}
	a, b := sdk.OktaID("00u", "x"), sdk.OktaID("00u", "x")
	if a != b || len(a) != 20 || !strings.HasPrefix(a, "00u") || a == sdk.OktaID("00u", "y") {
		t.Errorf("OktaID %q %q", a, b)
	}
	locs := sdktest.World().Locations
	if sdk.DistanceKm(locs[0], locs[0]) != 0 || sdk.DistanceKm(locs[0], locs[1]) <= 0 {
		t.Error("DistanceKm")
	}
	// London to New York is about 5570 km.
	if d := sdk.DistanceKm(sdk.Location{Lat: 51.5074, Lon: -0.1278}, sdk.Location{Lat: 40.7128, Lon: -74.0060}); math.Abs(d-5570) > 30 {
		t.Errorf("DistanceKm London-New York = %.0f", d)
	}
}
