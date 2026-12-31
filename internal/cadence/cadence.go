// Package cadence schedules the activity that follows the clock rather than the event count: deploys by CI,
// hand-made changes, organization changes, admin console changes and the benign events that look like attacks.
// A source asks its Queue for an event at every baseline slot it gets; when a planned sequence is due, the slot
// carries the sequence's next event instead of routine traffic.
//
// The package is mechanics only. How often each object happens (its rate and unit), how counts are drawn, how
// much of the source's slots planned events may take and how long a sequence waits for a slot all come from the
// configuration (each source's `schedule` and `events`/`lookalikes` keys); nothing here caps or changes them.
//
// Plans are made one week at a time from a generator seeded by the run seed, the stream name and the week, so the
// same seed plans the same sequences whatever -n, the source mix or the other sources are. Event content is still
// drawn from the run's main generator when each event is emitted, so output stays a pure function of the seed
// and the arguments.
//
// Every queue counts, per planned object, the sequences planned inside the run's window, the ones that started,
// the ones that finished and the events they emitted. The counters are plain integers updated once per sequence
// step (never per routine event) and read once when the run ends (Collect).
package cadence

import (
	"container/heap"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Week is the planning period in seconds.
const Week = 7 * 86400

// day is one UTC day in seconds. Weeks start at a multiple of Week, which is midnight UTC.
const day = 86400

// secondsPerHour converts an hour-based UTC bucket to seconds.
const secondsPerHour = 3600

// WeeksPerMonth converts a monthly rate to a weekly one (52 weeks over 12 months).
const WeeksPerMonth = 52.0 / 12.0

// Next emits the next event of a sequence at ts. It returns the event, the least time until the following
// event, and whether the sequence is finished. A finished sequence may return the zero Ev (no time, source or
// record): it ended before the slot, and the slot goes to routine traffic.
type Next func(c *core.Ctx, ts float64) (e core.Ev, gap float64, done bool)

// Seq is one planned run of events: a deploy, a helpdesk ticket, an invitation.
type Seq struct {
	At   float64 // planned start, epoch seconds
	Next Next

	kind int // index into the queue's kinds
	due  float64
	// waitFrom is the first slot at or after At: max_wait_minutes counts from there, so a sequence planned where
	// the source has no slot for a while (a quiet night) waits for the next slot instead of expiring unseen.
	waitFrom float64
	started  bool
	inWindow bool // At lies inside the run's window: counted as planned
	inFlight bool // began before the window and runs into it (Spec.InFlight): counted apart
	order    int  // activation order: ties on due go to the sequence activated first
	// background is set from Spec.Background: the sequence never delays another and does not count against max_share.
	background bool
}

// Spec is one planned object of a source: its name, its configured rate and how to build one occurrence.
type Spec struct {
	Kind  string      // name in telemetry and warnings, for example "deploy" or "lookalikes.helpdesk_mfa_reset"
	Rate  config.Rate // from the configuration
	Scale float64     // multiplies the rate, for a rate per person (the active people); 0 means 1
	Units int         // independent occurrences streams, for a rate per CI repository; 0 means 1
	// Make builds the occurrence of unit at time at, drawing its choices from r. nil plans nothing (for example
	// when the world has no resource to change). For an occurrence in flight (InFlight) at is before the window's
	// start, when it began; the sequence is handed slots from the start on.
	Make func(r *rand.Rand, at float64, unit int) *Seq
	// InFlight is how many occurrences per unit are already running when the run's window opens; each began up to
	// InFlightLead seconds before the start. A run without a window has none.
	InFlight     int
	InFlightLead float64
	// Background sequences never delay another and do not count against max_share: one takes a slot only when
	// no other sequence is due, so a long job (an AWS API run: a coverage job that makes hundreds of calls)
	// takes only the slots the routine changes leave. Its size is the configuration's to bound (its rate).
	Background bool
	// Fixed, when set, plans the object at the times it returns for the run's window instead of by its rate: one
	// occurrence per time, built by Make with the time's index as its unit, each planned once whatever week it
	// falls in. Rate, Scale, Units and InFlight are not used. A run without a window plans none.
	Fixed func(start, end float64) []float64
	// MustFinish says that every planned occurrence is expected to run to its end: Warnings names the ones a run
	// planned but did not finish (dropped, unreached or cut off by the window's end), so -n can be raised.
	MustFinish bool
}

// Planner lists a source's planned objects. It is called once per queue.
type Planner func(w *world.World) []Spec

// KindStats are the counters of one planned object.
type KindStats struct {
	Kind     string `json:"kind"`
	Planned  int64  `json:"planned"`  // sequences planned to start inside the window
	Started  int64  `json:"started"`  // of those, sequences that got a slot
	Finished int64  `json:"finished"` // of those, sequences that emitted every event
	// Dropped were planned, never started, and slots within max_wait_minutes of their first chance went to other
	// work or past the max_share cap: -n too small.
	Dropped int64 `json:"dropped"`
	// Delayed started later than max_wait_minutes after their planned time because the source had no slot in
	// between (quiet hours with few slots). They are counted in started too.
	Delayed int64 `json:"delayed"`
	// Unreached were planned inside the window but the run ended first: their time came after the source's last
	// slot, or they were still within max_wait_minutes of their first slot, waiting for one.
	Unreached int64 `json:"unreached"`
	Events    int64 `json:"events"` // events emitted by sequences of this object
	// InFlight are the sequences that began before the window and emitted their first event inside it (Spec.InFlight);
	// they are not counted in planned, started or finished.
	InFlight int64 `json:"in_flight,omitempty"`
	// MustFinish is Spec.MustFinish: Warnings names the planned sequences of this object that did not finish.
	MustFinish bool `json:"-"`
}

// Stats are the counters of one source's queue.
type Stats struct {
	Source   string  `json:"source"`
	Slots    int64   `json:"slots"`     // baseline slots the source got
	Used     int64   `json:"used"`      // slots the routine planned events took
	MaxShare float64 `json:"max_share"` // schedule.max_share in effect
	// Background is the slots background sequences took, outside Used: they are not planned against max_share.
	Background int64       `json:"background,omitempty"`
	Kinds      []KindStats `json:"kinds"`
}

// Queue hands planned sequences out to a source's baseline slots, in time order.
type Queue struct {
	stream  string
	sched   config.Schedule
	maxWait float64
	specs   []Spec
	stats   []KindStats

	planned  bool
	week     int64  // next week to plan
	fixed    []*Seq // the occurrences of the specs with Fixed times, by time, each handed to planWeek in its week
	upcoming []*Seq
	active   seqHeap
	last     float64 // time of the latest slot
	first    float64 // time of the first slot
	slots    int
	used     int
	bgUsed   int // slots background sequences took, outside used
	bgActive int // of the active sequences, those that are background
	order    int
}

// NewQueue returns a queue for stream that plans the objects plan lists, under schedule s.
func NewQueue(stream string, s config.Schedule, w *world.World, plan Planner) *Queue {
	q := &Queue{stream: stream, sched: s, maxWait: s.MaxWaitMinutes * 60, specs: plan(w)}
	for _, sp := range q.specs {
		q.stats = append(q.stats, KindStats{Kind: sp.Kind, MustFinish: sp.MustFinish})
	}
	return q
}

// For returns the queue stored under key in c.Sessions, making it with mk on first use.
func For(c *core.Ctx, key string, mk func() *Queue) *Queue {
	if q, ok := c.Sessions[key].(*Queue); ok {
		return q
	}
	q := mk()
	c.Sessions[key] = q
	return q
}

func weekOf(ts float64) int64 { return int64(math.Floor(ts / Week)) }

// Next returns the planned event for the slot at ts, if one is due. Slots must come in time order, as the engine
// gives them.
func (q *Queue) Next(c *core.Ctx, ts float64) (core.Ev, bool) {
	q.slots++
	q.last = ts
	if q.slots == 1 {
		q.first = ts
	}
	wk := weekOf(ts)
	if !q.planned {
		q.planned, q.week = true, wk
		if c.End > c.Start && c.Start < ts { // plan from the window's start, so sequences before the first slot count
			q.week = min(wk, weekOf(c.Start))
		}
		q.planInFlight(c)
		q.planFixed(c)
	}
	for ; q.week <= wk; q.week++ {
		q.planWeek(c, q.week)
	}
	// Sequences whose time has come become active and wait at most max_wait_minutes for a slot. When -n gives the
	// source a slot every max_wait_minutes on average, the wait counts from this slot, the first the sequence
	// could take: a stretch with no slot at all (a night, a weekend) is the company's quiet hours, not too small
	// a -n, so the sequence starts late (delayed) instead of being dropped. With fewer slots than that the wait
	// counts from the planned time. Either way a sequence whose wait passed slots that other planned work or the
	// max_share cap took is dropped: -n left too few.
	n := 0
	for n < len(q.upcoming) && q.upcoming[n].At <= ts {
		s := q.upcoming[n]
		s.waitFrom = s.At
		if q.dense(c, ts) {
			s.waitFrom = ts
		}
		if s.waitFrom >= ts-q.maxWait {
			s.due, s.order = s.At, q.order
			q.order++
			if s.background {
				q.bgActive++
			}
			heap.Push(&q.active, s)
		}
		n++
	}
	q.upcoming = q.upcoming[n:]
	// A sequence nobody started that waited out max_wait_minutes is dropped: the one at the head, due first.
	for len(q.active) > 0 && !q.active[0].started && q.active[0].waitFrom < ts-q.maxWait {
		q.remove(0)
	}
	// The sequence that goes is the one whose time came first. A background sequence goes only when no routine
	// one is due, and the max_share cap is the routine sequences' alone. The others are looked for only when
	// the head is a background sequence or waits for the cap, so a queue of routine sequences alone costs what
	// it did.
	if len(q.active) == 0 || q.active[0].due > ts {
		return core.Ev{}, false
	}
	at, s := 0, q.active[0]
	switch {
	case s.background && q.bgActive < len(q.active) && !q.capped():
		if i, r := q.firstDue(ts, false); r != nil {
			at, s = i, r
		}
	case !s.background && q.capped():
		// The routine sequences wait for the cap: a background one may take the slot.
		i, b := q.firstDue(ts, true)
		if b == nil {
			return core.Ev{}, false
		}
		at, s = i, b
	}
	e, gap, done := s.Next(c, ts)
	st := &q.stats[s.kind]
	if done && e.TS == 0 && e.Source == "" && e.Record == nil {
		if s.inWindow {
			st.Finished++
		}
		q.remove(at)
		return core.Ev{}, false
	}
	if !s.started && s.inWindow {
		st.Started++
		if ts > s.At+q.maxWait {
			st.Delayed++
		}
	}
	if !s.started && s.inFlight {
		st.InFlight++
	}
	st.Events++
	s.started, s.due = true, ts+gap
	if s.background {
		q.bgUsed++
	} else {
		q.used++
	}
	if done {
		if s.inWindow {
			st.Finished++
		}
		q.remove(at)
	} else {
		heap.Fix(&q.active, at)
	}
	return e, true
}

// remove takes the sequence at i out of the active queue.
func (q *Queue) remove(i int) {
	if q.active[i].background {
		q.bgActive--
	}
	heap.Remove(&q.active, i)
}

// capped says whether the max_share cap is reached for the routine sequences.
func (q *Queue) capped() bool { return float64(q.used+1) > q.sched.MaxShare*float64(q.slots)+1 }

// firstDue returns the active sequence of the given kind that is due at ts and due first, or nil: one nobody
// started whose wait ran out is not a candidate, it is dropped when it reaches the head.
func (q *Queue) firstDue(ts float64, background bool) (int, *Seq) {
	at, s := -1, (*Seq)(nil)
	for i, x := range q.active {
		if x.due > ts || x.background != background || (!x.started && x.waitFrom < ts-q.maxWait) {
			continue
		}
		if s == nil || earlier(q.active, i, at) {
			at, s = i, x
		}
	}
	return at, s
}

// dense reports whether the source has had, up to the slot at ts, at least one slot every max_wait_minutes on
// average since the window's start. A run without a window measures from its first slot, so its first slot is
// never dense: the sequences planned between the start of that week and the first slot are not the run's to
// carry late.
func (q *Queue) dense(c *core.Ctx, ts float64) bool {
	if c.End > c.Start {
		return ts-min(q.first, c.Start) <= q.maxWait*float64(q.slots)
	}
	return q.slots > 1 && ts-q.first <= q.maxWait*float64(q.slots-1)
}

// planWeek plans every object for week wk and appends the sequences to upcoming in time order. Occurrences are
// planned per UTC day. A per_day rate gives each day the rate; a weekly rate (per_workday, per_week, per_month) is
// spread over the week's days in proportion to each day's share of the company's activity, so weekends see few.
// Times within a day follow the activity too.
func (q *Queue) planWeek(c *core.Ctx, wk int64) {
	start := float64(wk) * Week
	r := rand.New(rand.NewPCG(c.Stable("cadence", q.stream, strconv.FormatInt(wk, 10)), 0x636164656e6365))
	shares := dayShares(c.World, start)
	var seqs []*Seq
	for k, sp := range q.specs {
		if sp.Fixed != nil {
			continue // planned once, by planFixed; its occurrences join the week they fall in below
		}
		unit, rate := sp.Rate.Unit()
		if sp.Scale != 0 {
			rate *= sp.Scale
		}
		if !(rate > 0) {
			continue
		}
		weekly := rate * 7 // occurrences per week
		switch unit {
		case config.PerWorkday:
			weekly = rate * float64(c.World.WorkdaysPerWeek())
		case config.PerWeek:
			weekly = rate
		case config.PerMonth:
			weekly = rate / WeeksPerMonth
		}
		for u := 0; u < max(1, sp.Units); u++ {
			// cum is the expected number of occurrences from the epoch to the start of day d of this week.
			cum := func(d int) float64 {
				if unit == config.PerDay {
					return rate * float64(wk*7+int64(d))
				}
				return weekly * (float64(wk) + shares[d])
			}
			for d := 0; d < 7; d++ {
				lo, hi := cum(d), cum(d+1)
				n := q.count(c, r, sp.Kind, u, lo, hi)
				var times []float64
				dayStart := start + float64(d)*day
				if len(sp.Rate.HourMultipliers) > 0 {
					times = TimesByHour(r, dayStart, n, sp.Rate.HourMultipliers)
				} else {
					times = Times(r, c.World, dayStart, day, n)
				}
				for _, t := range times {
					s := sp.Make(r, t, u)
					if s == nil {
						continue
					}
					if c.End > c.Start && t < c.Start {
						continue // before the window: not this run's to emit
					}
					if c.End > c.Start && t > c.End {
						// After the window: no slot of this run reaches it. Make ran all the same, so the draws of
						// every later occurrence stay the same; the sequence is not kept, so a run planning a week
						// at a time holds only the window's sequences, not the rest of the week's.
						continue
					}
					s.At, s.kind = t, k
					s.background = sp.Background
					s.inWindow = !(c.End > c.Start) || t < c.End
					if s.inWindow {
						q.stats[k].Planned++
					}
					seqs = append(seqs, s)
				}
			}
		}
	}
	for len(q.fixed) > 0 && weekOf(q.fixed[0].At) <= wk {
		seqs = append(seqs, q.fixed[0])
		q.fixed = q.fixed[1:]
	}
	sort.SliceStable(seqs, func(i, j int) bool { return seqs[i].At < seqs[j].At })
	q.upcoming = append(q.upcoming, seqs...)
}

// planFixed plans the occurrences of the specs with Fixed times, once for the run: each time inside the window is
// one occurrence, built by Make with the time's index as its unit from a generator of its own, seeded by the run
// seed and the stream, so adding such a spec leaves every weekly plan as it was. They wait in q.fixed, by time,
// until planWeek reaches their week.
func (q *Queue) planFixed(c *core.Ctx) {
	if !(c.End > c.Start) {
		return
	}
	r := rand.New(rand.NewPCG(c.Stable("cadence-fixed", q.stream), 0x6669786564))
	for k, sp := range q.specs {
		if sp.Fixed == nil {
			continue
		}
		for i, t := range sp.Fixed(c.Start, c.End) {
			if t < c.Start || t > c.End {
				continue
			}
			s := sp.Make(r, t, i)
			if s == nil {
				continue
			}
			s.At, s.kind, s.background, s.inWindow = t, k, sp.Background, t < c.End
			if s.inWindow {
				q.stats[k].Planned++
			}
			q.fixed = append(q.fixed, s)
		}
	}
	sort.SliceStable(q.fixed, func(i, j int) bool { return q.fixed[i].At < q.fixed[j].At })
}

// planInFlight queues the occurrences already running when the window opens (Spec.InFlight per unit), due at the
// window's start. They draw from a generator of their own, seeded by the run seed and the stream, so turning them
// on leaves every weekly plan as it was.
func (q *Queue) planInFlight(c *core.Ctx) {
	if !(c.End > c.Start) {
		return
	}
	r := rand.New(rand.NewPCG(c.Stable("cadence-in-flight", q.stream), 0x696e666c69676874))
	for k, sp := range q.specs {
		for u := 0; u < max(1, sp.Units); u++ {
			for i := 0; i < sp.InFlight; i++ {
				s := sp.Make(r, c.Start-r.Float64()*sp.InFlightLead, u)
				if s == nil {
					continue
				}
				s.At, s.kind, s.inFlight = c.Start, k, true
				s.background = sp.Background
				q.upcoming = append(q.upcoming, s)
			}
		}
	}
}

// dayShares returns the cumulative share of the week's activity before each of its days (index 0 to 7, the last
// being 1), sampled every 15 minutes. A week with no activity at all is spread evenly.
func dayShares(w *world.World, start float64) [8]float64 {
	const step = 900
	var per [7]float64
	total := 0.0
	for d := 0; d < 7; d++ {
		for t := 0.0; t < day; t += step {
			per[d] += w.Activity(start + float64(d)*day + t)
		}
		total += per[d]
	}
	var out [8]float64
	for d := 0; d < 7; d++ {
		share := 1.0 / 7
		if total > 0 {
			share = per[d] / total
		}
		out[d+1] = out[d] + share
	}
	out[7] = 1
	return out
}

// count is how many occurrences of (kind, unit) fall between lo and hi, the expected number of occurrences from
// the epoch to the start and end of one day. exact carries fractions from day to day through a phase drawn from
// the seed alone, so the count over any run of days is the expected number rounded down or up, whatever window a
// run covers; poisson draws independently with mean hi - lo.
func (q *Queue) count(c *core.Ctx, r *rand.Rand, kind string, unit int, lo, hi float64) int {
	if q.sched.Counts == "poisson" {
		return Poisson(r, hi-lo)
	}
	phase := float64(c.Stable("cadence-phase", q.stream, kind, strconv.Itoa(unit))>>11) / (1 << 53)
	return max(0, int(math.Floor(phase+hi)-math.Floor(phase+lo)))
}

// Stats returns the queue's counters. It first plans the weeks up to the window's end that no slot reached, so
// sequences planned after the source's last slot count as unreached.
func (q *Queue) Stats(c *core.Ctx) Stats {
	if q.planned && c.End > c.Start {
		for ; q.week <= weekOf(c.End); q.week++ {
			q.planWeek(c, q.week)
		}
	}
	out := Stats{Source: q.stream, Slots: int64(q.slots), Used: int64(q.used), Background: int64(q.bgUsed), MaxShare: q.sched.MaxShare}
	unreached := make([]int64, len(q.stats))
	for _, s := range q.upcoming {
		if s.inWindow && s.At > q.last {
			unreached[s.kind]++
		}
	}
	for _, s := range q.active { // still waiting, within max_wait_minutes, when the run ended
		if s.inWindow && !s.started && s.waitFrom >= q.last-q.maxWait {
			unreached[s.kind]++
		}
	}
	for i, k := range q.stats {
		k.Unreached = unreached[i]
		k.Dropped = k.Planned - k.Started - k.Unreached
		out.Kinds = append(out.Kinds, k)
	}
	return out
}

// Collect returns the stats of every queue the run used, in source order.
func Collect(c *core.Ctx) []Stats {
	var out []Stats
	for _, v := range c.Sessions {
		if q, ok := v.(*Queue); ok {
			out = append(out, q.Stats(c))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// Poisson draws a Poisson-distributed count with mean lambda.
func Poisson(r *rand.Rand, lambda float64) int { return core.Poisson(r, lambda) }

// Times returns n times in [start, start+length), sampled in proportion to the company's activity
// (world.Activity), so planned work happens when people are at work. If the company is almost never active in the
// period (for example a weekend with weekend_weight 0), the times still number n: after many rejected draws the
// rest are uniform in the period. The count is never cut.
func Times(r *rand.Rand, w *world.World, start, length float64, n int) []float64 {
	out := make([]float64, 0, n)
	for tries := 0; len(out) < n && tries < 100*n+1000; tries++ {
		t := start + r.Float64()*length
		if r.Float64() < w.Activity(t) {
			out = append(out, t)
		}
	}
	for len(out) < n {
		out = append(out, start+r.Float64()*length)
	}
	return out
}

// TimesByHour samples within a UTC day according to relative hour weights. Omitted hours have weight 1; the
// caller has already planned the day's count, so multipliers change timing without changing volume.
func TimesByHour(r *rand.Rand, start float64, n int, overrides []config.HourMultiplier) []float64 {
	weights := [24]float64{}
	for i := range weights {
		weights[i] = 1
	}
	for _, h := range overrides {
		if h.Hour >= 0 && h.Hour < len(weights) && h.Multiplier >= 0 {
			weights[h.Hour] = h.Multiplier
		}
	}
	var total float64
	for _, weight := range weights {
		total += weight
	}
	if total <= 0 {
		return nil
	}
	out := make([]float64, n)
	for i := range out {
		x := r.Float64() * total
		hour := 0
		for hour < len(weights)-1 && x >= weights[hour] {
			x -= weights[hour]
			hour++
		}
		out[i] = start + float64(hour)*secondsPerHour + r.Float64()*secondsPerHour
	}
	return out
}

// Steps is a Next over a fixed list of event builders, each followed by a gap drawn in [lo, hi) seconds.
func Steps(lo, hi float64, steps ...func(c *core.Ctx, ts float64) core.Ev) Next {
	i := 0
	return func(c *core.Ctx, ts float64) (core.Ev, float64, bool) {
		e := steps[i](c, ts)
		i++
		return e, c.Uniform(lo, hi), i == len(steps)
	}
}

// Gap draws a gap in seconds within a configured range.
func Gap(c *core.Ctx, r config.Range) float64 { return c.Uniform(r.Min, r.Max) }

// IntIn draws a whole number within a configured range from r.
func IntIn(r *rand.Rand, x config.IntRange) int { return x.Min + r.IntN(x.Max-x.Min+1) }

// seqHeap orders active sequences by due time, then activation order.
type seqHeap []*Seq

func (h seqHeap) Len() int           { return len(h) }
func (h seqHeap) Less(i, j int) bool { return earlier(h, i, j) }

// earlier says whether sequence i is due before sequence j: the earlier due time, ties by activation order.
func earlier(h seqHeap, i, j int) bool {
	if h[i].due != h[j].due {
		return h[i].due < h[j].due
	}
	return h[i].order < h[j].order
}
func (h seqHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *seqHeap) Push(x any)   { *h = append(*h, x.(*Seq)) }
func (h *seqHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return x
}

// Warnings explains, one line per source, planned sequences a run dropped because -n (count) left the source too
// few slots for its configured rates. It is empty when nothing was dropped. The estimate of the -n that would
// carry them scales count by what the source needed over what it got: planned events over the slots
// schedule.max_share lets them take, or planned over started sequences when slots came too late rather than too
// few (max_wait_minutes).
func Warnings(stats []Stats, count int) []string {
	var out []string
	for _, s := range stats {
		var planned, started, dropped int64
		need := 0.0 // events the planned sequences need
		var parts []string
		for _, k := range s.Kinds {
			planned += k.Planned
			started += k.Started
			dropped += k.Dropped
			perSeq := 2.0 // a sequence nobody started: assume a step and a follow-up
			if k.Started > 0 && k.Events > 0 {
				perSeq = float64(k.Events) / float64(k.Started)
			}
			need += float64(k.Planned) * perSeq
			if k.Dropped > 0 {
				parts = append(parts, fmt.Sprintf("%s %d of %d", k.Kind, k.Dropped, k.Planned))
			}
		}
		out = append(out, unfinished(s, count)...)
		if dropped == 0 {
			continue
		}
		allowed := s.MaxShare * float64(s.Slots)
		ratio := float64(planned) / float64(max(started, 1))
		if allowed > 0 {
			ratio = max(ratio, need/allowed)
		}
		// Slots follow the company's activity like planned work does, but sequences that waited out
		// max_wait_minutes behind others in a busy stretch need more than the average: a margin of 2 covers that.
		suggest := roundUp(float64(count) * ratio * 2)
		out = append(out, fmt.Sprintf("%s: the configured rates planned %d sequences (about %d events) in the window, but -n %d gave the source %d slots and %s.schedule.max_share %g lets planned events take about %d of them, so %d planned sequences were dropped (%s); raise -n to about %d or lower the rates",
			s.Source, planned, int64(math.Round(need)), count, s.Slots, s.Source, s.MaxShare, int64(allowed), dropped, strings.Join(parts, ", "), suggest))
	}
	return out
}

// unfinished explains, one line per object that must finish (Spec.MustFinish), the planned sequences of s that
// did not run to their end: dropped, unreached, or still running when the window ended.
func unfinished(s Stats, count int) []string {
	var out []string
	for _, k := range s.Kinds {
		if !k.MustFinish || k.Finished >= k.Planned {
			continue
		}
		perSeq := 2.0
		if k.Started > 0 && k.Events > 0 {
			perSeq = float64(k.Events) / float64(k.Started)
		}
		need := float64(k.Planned) * perSeq
		suggest := roundUp(float64(count) * max(2, need/float64(max(k.Events, 1))))
		out = append(out, fmt.Sprintf("%s: %s planned %d sequences in the window and %d of them did not finish (%d started, %d finished, %d events): -n %d gave the source %d slots; raise -n to about %d",
			s.Source, k.Kind, k.Planned, k.Planned-k.Finished, k.Started, k.Finished, k.Events, count, s.Slots, suggest))
	}
	return out
}

// roundUp rounds x up to two significant digits.
func roundUp(x float64) int64 {
	if x <= 100 {
		return int64(math.Ceil(x))
	}
	p := math.Pow(10, math.Floor(math.Log10(x))-1)
	return int64(math.Ceil(x/p) * p)
}
