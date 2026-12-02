package world

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// hours is the company's working-hours rule, applied in each person's local time zone.
type hours struct {
	start, end      int // minutes after local midnight
	workday         [7]bool
	outside, wkdayW float64
}

func newHours(h config.WorkingHours) (hours, error) {
	start, err := config.ClockMinutes(h.Start)
	if err != nil {
		return hours{}, fmt.Errorf("world: working_hours.start: %w", err)
	}
	end, err := config.ClockMinutes(h.End)
	if err != nil {
		return hours{}, fmt.Errorf("world: working_hours.end: %w", err)
	}
	out := hours{start: start, end: end, outside: h.OutsideWeight, wkdayW: h.WeekendWeight}
	for _, d := range h.Weekdays {
		out.workday[config.Weekdays[d]] = true
	}
	return out, nil
}

// weight is how active a person in tz is at t: 1 inside working hours, outside_hours_weight outside them, and
// times weekend_weight on a day that is not a working day.
func (h hours) weight(t time.Time, tz *time.Location) float64 {
	local := t.In(tz)
	m := local.Hour()*60 + local.Minute()
	w := h.outside
	if m >= h.start && m < h.end {
		w = 1
	}
	if !h.workday[local.Weekday()] {
		w *= h.wkdayW
	}
	return w
}

// slotSeconds is the resolution of the activity table: 15 minutes, which every time zone offset in use is a
// multiple of.
const slotSeconds = 900

// slot is the activity of every active person during one 15-minute slot: cumulative weights in ActivePeople
// order, so a weighted pick is one binary search.
type slot struct {
	cum  []float64
	mean float64 // average weight per active person, in [0, 1]
}

// activity caches one slot per 15 minutes visited. A backfill touches a few hundred slots, so the table stays
// small and each event costs a map lookup instead of a time zone conversion per person.
type activity struct {
	mu    sync.Mutex
	slots map[int64]*slot
}

func (w *World) slotAt(ts float64) *slot {
	k := int64(math.Floor(ts / slotSeconds))
	w.act.mu.Lock()
	defer w.act.mu.Unlock()
	if s, ok := w.act.slots[k]; ok {
		return s
	}
	if w.act.slots == nil {
		w.act.slots = map[int64]*slot{}
	}
	t := time.Unix(k*slotSeconds, 0).UTC()
	s := &slot{cum: make([]float64, len(w.ActivePeople))}
	total := 0.0
	for i, p := range w.ActivePeople {
		total += w.hours.weight(t, p.Home.TZ)
		s.cum[i] = total
	}
	if len(w.ActivePeople) > 0 {
		s.mean = total / float64(len(w.ActivePeople))
	}
	w.act.slots[k] = s
	return s
}

// Activity is how busy the company is at ts, in [0, 1]: the mean of every active person's working-hours weight
// in their own time zone. Baseline traffic is sampled in proportion to it.
func (w *World) Activity(ts float64) float64 { return w.slotAt(ts).mean }

// peakScanSlots bounds ActivityPeak's scan: eight days of slots. Working hours repeat every week in local time,
// so a longer window holds no activity level the first eight days do not (daylight saving shifts an hour, not
// a level).
const peakScanSlots = 8 * 96

// ActivityPeak is the highest Activity of any 15-minute slot in [start, end), scanning at most the first eight
// days. 0 means nobody is active anywhere in the window (for example weekend_weight 0 and a window inside a
// weekend), so sampling times in proportion to Activity is impossible and a caller falls back to uniform times.
func (w *World) ActivityPeak(start, end float64) float64 {
	k0 := math.Floor(start / slotSeconds)
	peak := 0.0
	for i := 0; i < peakScanSlots; i++ {
		ts := (k0 + float64(i)) * slotSeconds
		if i > 0 && ts >= end {
			break
		}
		peak = max(peak, w.slotAt(max(ts, start)).mean)
	}
	return peak
}

// PersonAt picks an active person for an event at ts, in proportion to how active each is then. u is a uniform
// number in [0, 1) the caller draws from its seeded generator.
func (w *World) PersonAt(ts, u float64) Person {
	s := w.slotAt(ts)
	n := len(s.cum)
	if n == 0 {
		return Person{}
	}
	total := s.cum[n-1]
	if total <= 0 {
		return w.ActivePeople[int(u*float64(n))%n]
	}
	i := sort.SearchFloat64s(s.cum, u*total)
	for i < n-1 && s.cum[i] <= u*total {
		i++
	}
	return w.ActivePeople[min(i, n-1)]
}

// WorkdaysPerWeek is the number of working days in company.working_hours.weekdays.
func (w *World) WorkdaysPerWeek() int {
	n := 0
	for _, d := range w.hours.workday {
		if d {
			n++
		}
	}
	return n
}
