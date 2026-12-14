// Package core holds the types every source, the engine, the sinks and score share: the generation
// context, events, ground-truth labels, scenarios and the source registry.
package core

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

const b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// Ctx is everything a generator needs: the world, a seeded RNG and session caches.
// All randomness in event generation must go through Ctx so a seed reproduces a run.
type Ctx struct {
	Seed  int64
	World *world.World
	RNG   *rand.Rand
	// Sessions is a scratch cache for sources (for example baseline CI sessions). The engine never reads it.
	Sessions map[string]any
	// Start and End are the run's window in epoch seconds, set by the engine before generating (both 0 when
	// unknown). Clock-driven planners use them to count what was planned inside the window.
	Start, End float64
	// Lifecycle is the run's frozen credential plan, nil when identities.lifecycle is off (see Lifecycle).
	Lifecycle *Lifecycle

	trips map[int64][]trip // business trips per week, planned from the seed alone (see where.go)
}

// NewCtx returns a context over the built-in default world whose RNG is a PCG seeded from seed.
func NewCtx(seed int64) *Ctx { return NewCtxWorld(seed, world.Default()) }

// NewCtxWorld returns a context over w whose RNG is a PCG seeded from seed.
func NewCtxWorld(seed int64, w *world.World) *Ctx {
	return &Ctx{
		Seed:     seed,
		World:    w,
		RNG:      rand.New(rand.NewPCG(uint64(seed), 0x53696d706c654576)),
		Sessions: map[string]any{},
	}
}

// Derive returns a context with the same world and an independent RNG stream, seeded from the seed and stream.
// Generators that must not move the main stream (so the main output stays byte-identical with and without them)
// draw from a derived context.
func (c *Ctx) Derive(stream uint64) *Ctx {
	// The credential plan is shared (it is read-only), so derived generators also skip people who have left.
	return &Ctx{Seed: c.Seed, World: c.World, RNG: rand.New(rand.NewPCG(uint64(c.Seed), stream)), Sessions: map[string]any{}, Lifecycle: c.Lifecycle}
}

// IPIn returns a host address in p (never the network or broadcast address). For a /24 it draws exactly as
// IP does for the same block.
func (c *Ctx) IPIn(p netip.Prefix) string {
	size := uint32(1) << (32 - p.Bits())
	return hostAt(p, 1+uint32(c.RNG.IntN(int(size-2))))
}

// Stable returns a number derived only from the run seed and parts. The same seed and parts always give the
// same number, and drawing it does not move the RNG, so stable identities (a person's addresses, an IAM user's
// access key) stay the same however much other traffic is generated around them.
func (c *Ctx) Stable(parts ...string) uint64 {
	h := sha256.New()
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(c.Seed))
	h.Write(b[:])
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return binary.BigEndian.Uint64(h.Sum(nil))
}

// StableB32 returns n base32 characters (n <= 12) derived from the seed and parts, like Stable.
func (c *Ctx) StableB32(n int, parts ...string) string {
	v := c.Stable(parts...)
	out := make([]byte, n)
	for i := range out {
		out[i] = b32[v&31]
		v >>= 5
	}
	return string(out)
}

// StableIPIn returns a host address in p derived from the seed and parts, like Stable.
func (c *Ctx) StableIPIn(p netip.Prefix, parts ...string) string {
	size := uint64(1) << (32 - p.Bits())
	return hostAt(p, 1+uint32(c.Stable(parts...)%(size-2)))
}

// HomeIP is the address person p uses at ts in baseline traffic, the same all UTC day and in every source: one
// of identities.ips_per_person addresses in networks.people, or on some days a corporate VPN egress, a mobile
// carrier address or a hotel's on a business trip (see Whereabouts).
func HomeIP(c *Ctx, p world.Person, ts float64) string { return Whereabouts(c, p, ts).IP }

// hostAt is the address off hosts above the network address of p.
func hostAt(p netip.Prefix, off uint32) string {
	b := p.Addr().As4()
	n := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) + off
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}).String()
}

// Float returns a uniform float in [0, 1).
func (c *Ctx) Float() float64 { return c.RNG.Float64() }

// Uniform returns a uniform float in [lo, hi).
func (c *Ctx) Uniform(lo, hi float64) float64 { return lo + c.RNG.Float64()*(hi-lo) }

// Intn returns an int in [0, n).
func (c *Ctx) Intn(n int) int { return c.RNG.IntN(n) }

// Range returns an int in [lo, hi], both inclusive.
func (c *Ctx) Range(lo, hi int) int { return lo + c.RNG.IntN(hi-lo+1) }

// Pick returns a random element of s. s must not be empty.
func Pick[T any](c *Ctx, s []T) T { return s[c.RNG.IntN(len(s))] }

// UUID returns a random (version 4) UUID.
func (c *Ctx) UUID() string {
	hi, lo := c.RNG.Uint64(), c.RNG.Uint64()
	hi = hi&^(0xf<<12) | 4<<12
	lo = lo&^(3<<62) | 2<<62
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", hi>>32, (hi>>16)&0xffff, hi&0xffff, lo>>48, lo&0xffffffffffff)
}

// B32 returns n random characters from the base32 alphabet (A-Z, 2-7).
func (c *Ctx) B32(n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = b32[c.RNG.IntN(32)]
	}
	return string(out)
}

// Hex returns n random lowercase hex digits.
func (c *Ctx) Hex(n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = "0123456789abcdef"[c.RNG.IntN(16)]
	}
	return string(out)
}

// IP returns an address in block ("a.b.c", default 203.0.113). Only RFC 5737 documentation ranges may be used.
func (c *Ctx) IP(block string) string {
	if block == "" {
		block = "203.0.113"
	}
	return fmt.Sprintf("%s.%d", block, 1+c.RNG.IntN(254))
}

// ISO formats epoch seconds as RFC 3339 UTC, with microseconds when frac is true.
func ISO(ts float64, frac bool) string {
	t := FromEpoch(ts)
	if frac {
		return t.Format("2006-01-02T15:04:05.000000Z")
	}
	return t.Format("2006-01-02T15:04:05Z")
}

// ISOMillis formats epoch seconds with millisecond precision.
func ISOMillis(ts float64) string { return FromEpoch(ts).Format("2006-01-02T15:04:05.000Z") }

// FromEpoch converts epoch seconds to a UTC time, rounding to the microsecond.
func FromEpoch(ts float64) time.Time {
	us := int64(ts*1e6 + 0.5)
	if ts < 0 {
		us = int64(ts*1e6 - 0.5)
	}
	return time.UnixMicro(us).UTC()
}

// ParseISO parses an RFC 3339 time into epoch seconds.
func ParseISO(s string) (float64, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, err
	}
	return float64(t.UnixNano()) / 1e9, nil
}

// PickPresent picks one of pool who has not left the company at ts (the lifecycle plan's left_at), drawing again
// after a leaver; when everyone in pool has left, the first draw. When nobody leaves, it draws exactly as Pick.
func PickPresent(c *Ctx, pool []world.Person, ts float64) world.Person {
	p := Pick(c, pool)
	for i := 0; i < len(pool) && c.Lifecycle.Left(p.Handle, ts); i++ {
		p = Pick(c, pool)
	}
	return p
}

// PersonAt picks an active person to act at ts, weighted by who is inside their local working hours then.
// Baseline traffic uses it so each person is busiest in their own daytime.
// Nobody acts while travelling (see Whereabouts), and nobody acts after leaving the company (the lifecycle plan's
// left_at, read through Lifecycle.Left): such a pick is drawn again. When nobody leaves, the draws are exactly
// those of a run without a plan.
func PersonAt(c *Ctx, ts float64) world.Person {
	away := func(p world.Person) bool { return InTransit(c, p, ts) || c.Lifecycle.Left(p.Handle, ts) }
	p := c.World.PersonAt(ts, c.Float())
	for i := 0; i < 4 && away(p); i++ {
		p = c.World.PersonAt(ts, c.Float())
	}
	if away(p) {
		for _, q := range c.World.ActivePeople {
			if !away(q) {
				return q
			}
		}
	}
	return p
}

// Choose draws one uniform number and returns the index of the share it falls in; shares are laid end to end
// from 0 (config.Choose). Baseline generators use it for the share groups of the configuration.
func Choose(c *Ctx, shares ...float64) int { return config.Choose(c.Float(), shares...) }
