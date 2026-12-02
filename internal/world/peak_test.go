package world

import (
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// ActivityPeak is 0 exactly when nobody is active in the window, and otherwise the busiest slot's activity.
func TestActivityPeak(t *testing.T) {
	c := config.Default()
	c.Company.WorkingHours.WeekendWeight = 0
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	sat := float64(time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC).Unix()) // a Saturday afternoon everywhere
	if p := w.ActivityPeak(sat, sat+6*3600); p != 0 {
		t.Fatalf("weekend window with weekend_weight 0: peak %v, want 0", p)
	}
	week := w.ActivityPeak(sat, sat+30*86400) // longer than the scan bound: still finds the working week
	if week <= 0 || week > 1 {
		t.Fatalf("a month: peak %v, want in (0, 1]", week)
	}
	for ts := sat; ts < sat+8*86400; ts += 900 {
		if a := w.Activity(ts); a > week {
			t.Fatalf("activity %v at %v above the peak %v", a, ts, week)
		}
	}
	if p := w.ActivityPeak(sat+100, sat+200); p != w.Activity(sat+100) {
		t.Fatalf("a window inside one slot: peak %v, want that slot's activity %v", p, w.Activity(sat+100))
	}
}
