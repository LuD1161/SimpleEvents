// Package cadence paces a source's planned work: queues of steps spread over the company's working hours, gaps
// drawn from configured ranges, and per-kind counts for the run telemetry.
//
// The types are aliases of the engine's own pacing types, so queues built here share state with the engine and
// the output is unchanged.
//
// Experimental: may change before v1.0.
package cadence

import (
	"math/rand/v2"

	"github.com/LuD1161/SimpleEvents/internal/cadence"
	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Pacing types.
type (
	Next      = cadence.Next
	Planner   = cadence.Planner
	Queue     = cadence.Queue
	Seq       = cadence.Seq
	Spec      = cadence.Spec
	Stats     = cadence.Stats
	KindStats = cadence.KindStats
)

// Calendar constants in seconds and weeks.
const (
	Week          = cadence.Week
	WeeksPerMonth = cadence.WeeksPerMonth
)

// For returns the queue stored on c under key, creating it with mk on first use.
func For(c *core.Ctx, key string, mk func() *Queue) *Queue { return cadence.For(c, key, mk) }

// NewQueue builds a queue for stream that plans its work with plan on schedule s.
func NewQueue(stream string, s config.Schedule, w *world.World, plan Planner) *Queue {
	return cadence.NewQueue(stream, s, w, plan)
}

// Steps is a Next over a fixed list of event builders, each followed by a gap drawn in [lo, hi) seconds.
func Steps(lo, hi float64, steps ...func(c *core.Ctx, ts float64) core.Ev) Next {
	return cadence.Steps(lo, hi, steps...)
}

// Gap draws a gap in seconds from r.
func Gap(c *core.Ctx, r config.Range) float64 { return cadence.Gap(c, r) }

// IntIn draws an integer from x.
func IntIn(r *rand.Rand, x config.IntRange) int { return cadence.IntIn(r, x) }

// Poisson draws from a Poisson distribution with mean lambda.
func Poisson(r *rand.Rand, lambda float64) int { return cadence.Poisson(r, lambda) }

// Times returns n times in [start, start+length) in proportion to the company's activity.
func Times(r *rand.Rand, w *world.World, start, length float64, n int) []float64 {
	return cadence.Times(r, w, start, length, n)
}

// Collect returns the stats of every queue on c.
func Collect(c *core.Ctx) []Stats { return cadence.Collect(c) }

// Warnings lists the planned counts a run of count events could not deliver.
func Warnings(stats []Stats, count int) []string { return cadence.Warnings(stats, count) }

// Lookalike marks every event of next as part of the benign lookalike sequence name (Label.Lookalike): a planted
// near-miss of an attack that carries no detections. Wrap a lookalike's Next with it in the source's planner.
func Lookalike(name string, next Next) Next {
	return func(c *core.Ctx, ts float64) (core.Ev, float64, bool) {
		e, gap, done := next(c, ts)
		e.Label.Lookalike = name
		return e, gap, done
	}
}
