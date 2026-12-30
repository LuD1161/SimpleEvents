package telemetry

import (
	"fmt"
	"runtime/metrics"
	"sync"
	"time"
)

// MemSampleEvery is how often MemSampler reads the heap size. A read is one runtime/metrics call on the sampler's
// own goroutine: no stop-the-world (runtime.ReadMemStats would stop it) and nothing on the generate loop.
const MemSampleEvery = 50 * time.Millisecond

// Heap metrics the sampler reads: the bytes of heap objects (live ones and dead ones not yet swept, what the
// heap holds at that moment), the live heap the last garbage collection marked (what the run keeps), and the
// count of finished collections.
//
// The two heap figures are not read the same way. Heap objects is a value at the moment of the read, so a spike
// between two reads is missed. The live heap is set when a collection finishes and keeps that value until the next
// one, so the sampler sees a spike that a collection marked, even after it has gone. Two rules keep the pair
// consistent:
//   - A live heap counts only once a collection has finished after StartMemSampler. Before that the figure belongs
//     to whatever the process did earlier.
//   - The heap peak is never below the live peak. A collection marks only objects that are in the heap at that
//     moment, so the heap held at least the live bytes it marked; when the reads missed that, the live peak is the
//     better lower bound for the heap peak too.
const (
	metricHeapObjects = "/memory/classes/heap/objects:bytes"
	metricHeapLive    = "/gc/heap/live:bytes"
	metricGCCycles    = "/gc/cycles/total:gc-cycles"
)

// MemoryDoc is the run's peak memory. Peak RSS is the operating system's high-water mark of the process's
// resident memory (getrusage), 0 where the platform has none. The heap peaks are lower bounds: they come from
// reads every MemSampleEvery, and a peak shorter than that can be missed. PeakHeapLiveBytes is the
// largest live heap of a collection that finished during the run, 0 when none did. PeakHeapBytes is the larger of
// the heap-object bytes read and PeakHeapLiveBytes: partly inferred, since the heap held at least what a
// collection marked even when no read caught that moment.
type MemoryDoc struct {
	PeakRSSBytes      int64  `json:"peak_rss_bytes"`
	PeakHeapBytes     uint64 `json:"peak_heap_bytes"`
	PeakHeapLiveBytes uint64 `json:"peak_heap_live_bytes"`
	Method            string `json:"method"`
}

// MemSampler tracks the peak heap of the process from a goroutine of its own, until Stop.
type MemSampler struct {
	stop     chan struct{}
	done     sync.WaitGroup
	samples  []metrics.Sample
	heap     uint64
	heapLive uint64
	cycles0  uint64 // collections finished before the sampler started
}

// StartMemSampler reads the heap now and then every MemSampleEvery until Stop.
func StartMemSampler() *MemSampler {
	m := &MemSampler{stop: make(chan struct{}),
		samples: []metrics.Sample{{Name: metricHeapObjects}, {Name: metricHeapLive}, {Name: metricGCCycles}}}
	metrics.Read(m.samples)
	if s := m.samples[2].Value; s.Kind() == metrics.KindUint64 {
		m.cycles0 = s.Uint64()
	}
	m.read()
	m.done.Add(1)
	go func() {
		defer m.done.Done()
		t := time.NewTicker(MemSampleEvery)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
				m.read()
			}
		}
	}()
	return m
}

func (m *MemSampler) read() {
	metrics.Read(m.samples)
	if s := m.samples[0].Value; s.Kind() == metrics.KindUint64 {
		m.heap = max(m.heap, s.Uint64())
	}
	if c := m.samples[2].Value; c.Kind() == metrics.KindUint64 && c.Uint64() > m.cycles0 {
		if s := m.samples[1].Value; s.Kind() == metrics.KindUint64 {
			m.heapLive = max(m.heapLive, s.Uint64())
		}
	}
	m.heap = max(m.heap, m.heapLive)
}

// Stop ends the sampling, reads once more, and returns the peaks with the process's peak RSS.
func (m *MemSampler) Stop() MemoryDoc {
	close(m.stop)
	m.done.Wait()
	m.read()
	return MemoryDoc{PeakRSSBytes: peakRSS(), PeakHeapBytes: m.heap, PeakHeapLiveBytes: m.heapLive,
		Method: fmt.Sprintf("peak_rss_bytes: getrusage ru_maxrss of the process (0 where unavailable); heap peaks: largest of %s and %s read every %s from a goroutine of their own (runtime/metrics, no stop-the-world); the live heap counts only from collections finished after the start (%s), and the heap peak is at least the live peak",
			metricHeapObjects, metricHeapLive, MemSampleEvery, metricGCCycles)}
}

// Summary is the peaks for the run's closing line, in MB (10^6 bytes); the RSS part is left out where the
// platform has none.
func (d MemoryDoc) Summary() string {
	s := fmt.Sprintf("peak heap %d MB", int64(d.PeakHeapBytes/1e6))
	if d.PeakRSSBytes > 0 {
		s += fmt.Sprintf(", peak RSS %d MB", d.PeakRSSBytes/1e6)
	}
	return s
}
