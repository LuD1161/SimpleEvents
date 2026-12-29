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
	time.Sleep(4 * MemSampleEvery)
	sink = nil
	runtime.GC()
	d := m.Stop()
	if d.PeakHeapBytes < 64<<20 {
		t.Fatalf("peak heap %d, want at least the 64 MiB held", d.PeakHeapBytes)
	}
	if d.PeakHeapLiveBytes == 0 || d.PeakHeapLiveBytes > d.PeakHeapBytes+64<<20 {
		t.Fatalf("peak live heap %d out of range (peak heap %d)", d.PeakHeapLiveBytes, d.PeakHeapBytes)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if d.PeakRSSBytes < 64<<20 {
			t.Fatalf("peak RSS %d, want at least the 64 MiB touched", d.PeakRSSBytes)
		}
	}
	if !strings.Contains(d.Method, "getrusage") || !strings.Contains(d.Method, metricHeapObjects) {
		t.Fatalf("method does not say how: %s", d.Method)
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
