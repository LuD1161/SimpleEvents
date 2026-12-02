package engine

import (
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// A backfill window in which nobody is active (weekend_weight 0 and a window inside one weekend) still finishes:
// the times fall back to uniform instead of rejection sampling forever. Both weights are documented as valid in
// [0, 1], so the configuration is legal. The run is guarded by a timeout because the failure mode is a hang.
func TestBackfillWithZeroActivityFinishes(t *testing.T) {
	c := config.Default()
	c.Company.WorkingHours.WeekendWeight = 0
	w, err := world.New(c)
	if err != nil {
		t.Fatal(err)
	}
	// 2026-11-07 is a Saturday: 12:00 to 18:00 UTC is a weekend afternoon in every configured time zone.
	start := float64(time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC).Unix())
	p := Plan{Count: 1000, Start: start, End: start + 6*3600, Mix: []core.Weighted{mix("a", 1)}}
	done := make(chan int, 1)
	go func() {
		seq, err := Generate(registry(), core.NewCtxWorld(1, w), p)
		if err != nil {
			done <- -1
			return
		}
		n := 0
		for _, e := range seq {
			if e.TS < p.Start || e.TS > p.End {
				done <- -2
				return
			}
			n++
		}
		done <- n
	}()
	select {
	case n := <-done:
		if n != p.Count {
			t.Fatalf("got %d events, want %d (-1: plan error, -2: a time outside the window)", n, p.Count)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("backfill over a window with zero activity did not finish within 20 s")
	}
}
