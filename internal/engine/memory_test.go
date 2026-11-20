package engine

import (
	"runtime"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Stream mode must not retain memory as the count grows: the baseline times are generated one at a
// time, not materialised, so the live heap mid-run is flat in the event count. Backfill keeps its times in a
// slice (it sorts them), so this pins the stream case the harness  checks.
func TestStreamMemoryStaysFlat(t *testing.T) {
	p := Plan{Count: 1_000_000, Start: end, Mix: []core.Weighted{mix("a", 1)}, Rate: 200000}
	seq, err := Generate(registry(), core.NewCtx(1), p)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	i := 0
	for range seq {
		i++
		if i == p.Count/2 {
			runtime.GC()
			var mid runtime.MemStats
			runtime.ReadMemStats(&mid)
			if grew := int64(mid.HeapAlloc) - int64(before.HeapAlloc); grew > 4<<20 {
				t.Fatalf("live heap grew %d bytes halfway through a 1M-event stream; stream memory is not flat", grew)
			}
		}
	}
	if i != p.Count {
		t.Fatalf("yielded %d events, want %d", i, p.Count)
	}
}
