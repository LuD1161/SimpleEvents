package telemetry

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// sink keeps the test's allocation reachable so the sampler sees it.
var sink []byte

func TestMemSamplerSeesThePeak(t *testing.T) {
	m := StartMemSampler()
	sink = make([]byte, 64<<20) // 64 MiB held for a few samples
	for i := range sink {
		sink[i] = byte(i)
	}
	runtime.GC() // a collection while the 64 MiB is held, so the live heap marks it
	time.Sleep(4 * MemSampleEvery)
	sink = nil
	runtime.GC()
	d := m.Stop()
	// Only what the runtime guarantees: both peaks saw the 64 MiB, and the heap peak is not below the live peak.
	// No upper bound: other goroutines in the process may allocate too, and the heap reads can miss a spike that a
	// collection marked live.
	if d.PeakHeapLiveBytes < 64<<20 {
		t.Fatalf("peak live heap %d, want at least the 64 MiB a collection marked", d.PeakHeapLiveBytes)
	}
	if d.PeakHeapBytes < d.PeakHeapLiveBytes {
		t.Fatalf("peak heap %d below peak live heap %d", d.PeakHeapBytes, d.PeakHeapLiveBytes)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if d.PeakRSSBytes < 64<<20 {
			t.Fatalf("peak RSS %d, want at least the 64 MiB touched", d.PeakRSSBytes)
		}
	}
	if !strings.Contains(d.Method, "getrusage") || !strings.Contains(d.Method, metricHeapObjects) ||
		!strings.Contains(d.Method, metricGCCycles) {
		t.Fatalf("method does not say how: %s", d.Method)
	}
}

// The live heap a collection marked before the sampler started is the process's earlier work, not the run's.
func TestMemSamplerIgnoresLiveHeapFromBeforeTheStart(t *testing.T) {
	const stale = 128 << 20
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)           // what the process keeps live without the test's allocation
	ceiling := base.HeapAlloc + stale*3/4 // a stale figure is base + 128 MiB; 96 MiB of room for anything else
	sink = make([]byte, stale)
	for i := range sink {
		sink[i] = byte(i)
	}
	runtime.GC() // marks the 128 MiB live
	sink = nil   // dead now, but the live figure keeps 128 MiB until the next collection
	m := StartMemSampler()
	// A collection may finish before Stop; it marks only what the process keeps, well under the ceiling.
	if d := m.Stop(); d.PeakHeapLiveBytes >= ceiling {
		t.Fatalf("peak live heap %d counts the 128 MiB marked before the start (process keeps %d)", d.PeakHeapLiveBytes, base.HeapAlloc)
	}
	m = StartMemSampler()
	runtime.GC() // a collection after the start: its live heap counts, and the 128 MiB is no longer in it
	if d := m.Stop(); d.PeakHeapLiveBytes == 0 || d.PeakHeapLiveBytes >= ceiling {
		t.Fatalf("peak live heap %d, want the process's own live heap (about %d) from the collection after the start", d.PeakHeapLiveBytes, base.HeapAlloc)
	}
}

func TestMemorySummary(t *testing.T) {
	if got := (MemoryDoc{PeakHeapBytes: 123_456_789, PeakRSSBytes: 250_000_000}).Summary(); got != "peak heap 123 MB, peak RSS 250 MB" {
		t.Fatal(got)
	}
	if got := (MemoryDoc{PeakHeapBytes: 2_000_000}).Summary(); got != "peak heap 2 MB" {
		t.Fatal(got) // no RSS where the platform has none
	}
}
