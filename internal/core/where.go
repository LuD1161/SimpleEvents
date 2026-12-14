package core

import (
	"math"
	"math/rand/v2"
	"strconv"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Kinds of Where.
const (
	KindHome     = "home"      // one of the person's usual addresses
	KindVPN      = "vpn"       // a corporate VPN egress address
	KindProxyISP = "proxy_isp" // a mobile carrier address that IP reputation lists as a proxy
	KindTravel   = "travel"    // working from another city on a business trip
	KindTransit  = "transit"   // on the way there or back: no activity
)

// Network is the configured network (config.NetworkNames) a Where kind's address lies in.
func Network(kind string) string {
	switch kind {
	case KindVPN:
		return "vpn"
	case KindProxyISP:
		return "carrier"
	case KindTravel, KindTransit:
		return "hotels"
	}
	return "people"
}

// Where is where a person works from at a moment of baseline traffic.
type Where struct {
	Kind string
	IP   string
	City world.Location // the person's home, or the trip's destination
}

// trip is one business trip: transit [Depart, Arrive), work from Dest [Arrive, Leave), transit [Leave, Back).
type trip struct {
	handle                      string
	dest                        world.Location
	depart, arrive, leave, back float64
	ip                          string
}

// tripWeek is the planning period of trips in seconds.
const tripWeek = 7 * 86400

// TransitHours is how long a business trip of km takes one way under travel: identities.travel.min_gap_hours door
// to door plus the distance at identities.travel.max_speed_kmh. A detection of impossible travel compares
// distance with time; with the default (an airliner's 800 km/h) no baseline trip comes close to it.
func TransitHours(travel config.Travel, km float64) float64 {
	return travel.MinGapHours + km/travel.MaxSpeedKmh
}

// tripsOf plans the trips that start in week wk from the seed alone, so they do not depend on -n or the mix.
func (c *Ctx) tripsOf(wk int64) []trip {
	if t, ok := c.trips[wk]; ok {
		return t
	}
	if c.trips == nil {
		c.trips = map[int64][]trip{}
	}
	var out []trip
	w := c.World
	tr := w.Identities.Travel
	if rate := tr.TripsPerWeek; rate > 0 && len(w.ActivePeople) > 0 && len(w.Locations) > 1 {
		r := rand.New(rand.NewPCG(c.Stable("trips", strconv.FormatInt(wk, 10)), 0x7472697073))
		start := float64(wk) * tripWeek
		n := poisson(r, rate)
		// Mechanics, not realism: a trip lies inside its week and a person makes at most one at a time, so
		// whereabouts never jump. A rate above one trip per active person per week is therefore met only as far as
		// people are free; tries bounds the search.
	plan:
		for tries := 0; len(out) < n && tries < 10000; tries++ {
			p := w.ActivePeople[r.IntN(len(w.ActivePeople))]
			dest := w.Locations[r.IntN(len(w.Locations))]
			transit := TransitHours(tr, world.DistanceKm(p.Home, dest)) * 3600
			stay := (tr.StayDays.Min + (tr.StayDays.Max-tr.StayDays.Min)*r.Float64()) * 86400
			t := start + r.Float64()*(tripWeek-2*transit-stay)
			if dest.Name == p.Home.Name || 2*transit+stay >= tripWeek || r.Float64() >= w.Activity(t) { // trips start when people are at work
				continue
			}
			for _, o := range out {
				if o.handle == p.Handle {
					continue plan
				}
			}
			id := strconv.FormatInt(wk, 10) + "/" + strconv.Itoa(len(out))
			out = append(out, trip{handle: p.Handle, dest: dest, depart: t, arrive: t + transit, leave: t + transit + stay,
				back: t + 2*transit + stay, ip: c.StableIPIn(w.Net.Hotels, "trip-ip", p.Handle, id)})
		}
	}
	c.trips[wk] = out
	if len(c.trips) > 8 { // a long stream moves forward in time: forget weeks long gone
		for k := range c.trips {
			if k < wk-2 {
				delete(c.trips, k)
			}
		}
	}
	return out
}

// tripAt returns the trip p is on at ts, if any. A trip lies inside the week it starts in.
func (c *Ctx) tripAt(p world.Person, ts float64) (trip, bool) {
	if c.World.Identities.Travel.TripsPerWeek <= 0 {
		return trip{}, false
	}
	for _, t := range c.tripsOf(int64(math.Floor(ts / tripWeek))) {
		if t.handle == p.Handle && t.depart <= ts && ts < t.back {
			return t, true
		}
	}
	return trip{}, false
}

// Whereabouts says where p works from at ts in baseline traffic. It is derived from the seed, the person and the
// time only, so every source agrees and drawing it never moves the RNG.
func Whereabouts(c *Ctx, p world.Person, ts float64) Where {
	if t, ok := c.tripAt(p, ts); ok {
		kind := KindTravel
		if ts < t.arrive || ts >= t.leave {
			kind = KindTransit
		}
		return Where{Kind: kind, IP: t.ip, City: t.dest}
	}
	id := c.World.Identities
	n := uint64(max(1, id.PersonIPs))
	day := strconv.FormatInt(int64(math.Floor(ts/86400)), 10)
	h := c.Stable("home-ip-day", p.Handle, day)
	u := float64(h>>11) / (1 << 53)
	switch {
	case u < id.VPNDays:
		egress := uint64(max(1, id.VPNEgressIPs))
		return Where{Kind: KindVPN, IP: c.StableIPIn(c.World.Net.VPN, "vpn-egress", strconv.FormatUint(h%egress, 10)), City: p.Home}
	case u < id.VPNDays+id.ProxyISPDays:
		return Where{Kind: KindProxyISP, IP: c.StableIPIn(c.World.Net.Carrier, "mobile-ip", p.Handle, day), City: p.Home}
	}
	return Where{Kind: KindHome, IP: c.StableIPIn(c.World.Net.People, "home-ip", p.Handle, strconv.FormatUint(h%n, 10)), City: p.Home}
}

// Free reports whether p can act at ts and for the following horizon seconds: not travelling in that time.
//
// A person who has left the company by the end of the horizon (the lifecycle plan's left_at) is never free: a
// leave is final, so looking at the end of the sequence covers all of it.
func Free(c *Ctx, p world.Person, ts, horizon float64) bool {
	return !InTransit(c, p, ts) && (horizon <= 0 || !InTransit(c, p, ts+horizon)) && !c.Lifecycle.Left(p.Handle, ts+max(horizon, 0))
}

// PickFree picks one of people who is Free at ts for horizon seconds; when none is, one who has not left by the
// end of the horizon (a traveller still beats a leaver); when everyone has left, any of them.
func PickFree(c *Ctx, people []world.Person, ts, horizon float64) world.Person {
	var free []world.Person
	for _, p := range people {
		if Free(c, p, ts, horizon) {
			free = append(free, p)
		}
	}
	if len(free) == 0 {
		for _, p := range people {
			if !c.Lifecycle.Left(p.Handle, ts+max(horizon, 0)) {
				free = append(free, p)
			}
		}
	}
	if len(free) == 0 {
		free = people
	}
	return Pick(c, free)
}

// PersonFor is PersonAt for a sequence that lasts up to horizon seconds: the person is not travelling then.
//
// When four draws find nobody free, it takes the first active person who is, so a sequence never goes to someone
// who leaves before it ends while anyone else could take it.
func PersonFor(c *Ctx, ts, horizon float64) world.Person {
	p := PersonAt(c, ts)
	for i := 0; i < 4 && !Free(c, p, ts, horizon); i++ {
		p = PersonAt(c, ts)
	}
	if c.Lifecycle.Left(p.Handle, ts+max(horizon, 0)) {
		for _, q := range c.World.ActivePeople {
			if Free(c, q, ts, horizon) {
				return q
			}
		}
	}
	return p
}

// AwayAddresses lists the addresses p uses between start and end that are not one of their usual ones (the VPN
// egress, a mobile carrier, a hotel on a trip), so a check of address stability can tell them apart.
func AwayAddresses(c *Ctx, p world.Person, start, end float64) map[string]bool {
	out := map[string]bool{}
	for t := start; t <= end+3600; t += 900 {
		if wh := Whereabouts(c, p, t); wh.Kind != KindHome {
			out[wh.IP] = true
		}
	}
	return out
}

// InTransit reports whether p is travelling at ts (and so does nothing).
func InTransit(c *Ctx, p world.Person, ts float64) bool {
	t, ok := c.tripAt(p, ts)
	return ok && (ts < t.arrive || ts >= t.leave)
}

// poisson draws a Poisson-distributed count with mean lambda (small lambda: Knuth's method).
func poisson(r *rand.Rand, lambda float64) int {
	if !(lambda > 0) {
		return 0
	}
	if lambda > 500 {
		return max(0, int(math.Round(lambda+math.Sqrt(lambda)*r.NormFloat64())))
	}
	l, k, p := math.Exp(-lambda), 0, 1.0
	for {
		p *= r.Float64()
		if p <= l {
			return k
		}
		k++
	}
}

// Poisson draws a Poisson-distributed count with mean lambda from r.
func Poisson(r *rand.Rand, lambda float64) int { return poisson(r, lambda) }
