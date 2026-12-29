package engine

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

// Run statuses, as written to telemetry.
const (
	StatusOK          = "ok"
	StatusBrokenPipe  = "broken_pipe"
	StatusInterrupted = "interrupted"
	StatusError       = "error"
)

// Out is a record the injector wants emitted after a good event.
type Out struct {
	Ev       *core.Ev
	Rendered any
}

// Injector adds extra records (poison) after each good event. rendered is what the sink received for e.
type Injector interface {
	Inject(c *core.Ctx, e *core.Ev, rendered any) []Out
}

// NewInjector builds the injector for --poison. The poison package sets it from its init function; it stays nil
// until that package is linked in.
var NewInjector func(c *core.Ctx, rate float64, sources []string) (Injector, error)

// Options are the inputs of Run.
type Options struct {
	Sink     sinks.Sink
	Labels   sinks.Sink // optional
	Format   string     // --format; "raw" or "" leaves records untouched
	Pace     bool       // sleep until each event's delivery time (stream mode)
	Inject   Injector   // optional
	Counters *telemetry.Counters
	// Part, when set, writes only the records delivered inside one slice of the window (part N of M). Every event
	// is still generated, rendered and injected in the same order, so the random stream and the shared resource
	// state match the whole run exactly; records outside the slice are counted in Counters.PartSkipped and dropped.
	Part *Part
}

// Part is the delivery-time slice [Lo, Hi) of one part of a run split with --part/--parts. The engine yields
// records in non-decreasing delivery time, so the slices of parts 1..M are consecutive runs of the whole stream:
// their outputs concatenated in part order are byte-identical to the unsplit run. Lo is -Inf for the first part
// and Hi is +Inf for the last, so records delivered before the window or after it (late deliveries) belong to the
// first or last part.
type Part struct {
	Lo, Hi float64
	// StopAtHi ends the run at the first record delivered at or after Hi instead of generating the rest. Only safe
	// when nothing read after the loop depends on the whole stream: the timeline truth is rebuilt once the stream
	// is out, so a run that writes it must not stop early.
	StopAtHi bool
}

// keep reports whether a record delivered at due belongs to the part; a nil part keeps everything.
func (p *Part) keep(due float64) bool { return p == nil || (p.Lo <= due && due < p.Hi) }

// Run generates plan and writes it to the sinks. It does not close them. The status is one of the Status
// constants; a closed pipe or a cancelled ctx (also one that cut a sink write short) end the run early with a nil
// error and a matching status.
func Run(ctx context.Context, reg *core.Registry, c *core.Ctx, plan Plan, o Options) (status string, err error) {
	status = StatusError
	events, err := Generate(reg, c, plan)
	if err != nil {
		return status, err
	}
	cnt := o.Counters
	if cnt == nil {
		cnt = telemetry.NewCounters(false)
	}
	renderers := map[string]core.Renderer{}
	if o.Format != "" && o.Format != "raw" {
		for _, s := range reg.Sources() {
			if r, ok := s.(core.Renderer); ok {
				renderers[s.Kind()] = r
			}
		}
	}
	detailed := cnt.Detailed
	var iters int64
	pending := int64(-1)
	done := ctx.Done()

	fail := func(err error) (string, error) {
		if errors.Is(err, syscall.EPIPE) {
			return StatusBrokenPipe, nil
		}
		// A sink write cut short by the cancellation (an HTTP request or wait in progress) is an interruption, not
		// a failure.
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.Cause(ctx))) {
			return StatusInterrupted, nil
		}
		return StatusError, err
	}
	part := o.Part
	for due, e := range events {
		if part != nil && part.StopAtHi && due >= part.Hi {
			cnt.PartStoppedEarly = true
			break
		}
		keep := part.keep(due)
		select {
		case <-done:
			cnt.Iterations.Store(iters)
			return StatusInterrupted, nil
		default:
		}
		if e.NoEvent {
			if o.Pace && !sleepUntil(due, done) {
				cnt.Iterations.Store(iters)
				return StatusInterrupted, nil
			}
			if !keep {
				cnt.PartSkipped++
				continue
			}
			if o.Labels != nil {
				if err := o.Labels.Write(e, &e.Label); err != nil {
					cnt.Iterations.Store(iters)
					return fail(fmt.Errorf("write label: %w", err))
				}
			}
			cnt.CountNoEvent(e.Label.NoEvent.Reason)
			continue
		}
		if pending >= 0 { // time since the last sampled iteration ended = generating this event
			cnt.GenNS += telemetry.Now() - pending
			cnt.GenSamples++
			pending = -1
		}
		sampled := detailed && iters&telemetry.SampleMask == 0
		iters++
		if o.Pace && !sleepUntil(due, done) {
			cnt.Iterations.Store(iters)
			return StatusInterrupted, nil
		}
		var t1, t2 int64
		if sampled {
			t1 = telemetry.Now()
		}
		rec := e.Record
		if r, ok := renderers[e.Source]; ok {
			rec = r.Render(c, e, o.Format)
		}
		var extra []Out
		if o.Inject != nil {
			extra = o.Inject.Inject(c, e, rec)
		}
		if sampled {
			t2 = telemetry.Now()
		}
		if !keep {
			// Rendered and injected above all the same: both may draw from the run's random stream.
			cnt.PartSkipped += int64(1 + len(extra))
			if sampled {
				pending = telemetry.Now()
			}
			continue
		}
		if err := write(o, cnt, e, rec); err != nil {
			cnt.Iterations.Store(iters)
			return fail(err)
		}
		for _, x := range extra {
			if err := write(o, cnt, x.Ev, x.Rendered); err != nil {
				cnt.Iterations.Store(iters)
				return fail(err)
			}
		}
		if sampled {
			pending = telemetry.Now()
			cnt.RenderNS += t2 - t1
			cnt.SinkNS += pending - t2
			cnt.Samples++
		}
	}
	cnt.Iterations.Store(iters)
	return StatusOK, nil
}

func write(o Options, cnt *telemetry.Counters, e *core.Ev, rec any) error {
	if err := o.Sink.Write(e, rec); err != nil {
		return fmt.Errorf("write event: %w", err)
	}
	if o.Labels != nil {
		if err := o.Labels.Write(e, &e.Label); err != nil {
			return fmt.Errorf("write label: %w", err)
		}
	}
	cnt.Count(e.Source, &e.Label)
	return nil
}

// sleepUntil waits until the wall-clock epoch time due (stream mode). It reports false when done closed first.
func sleepUntil(due float64, done <-chan struct{}) bool {
	wait := time.Duration((due - float64(time.Now().UnixNano())/1e9) * 1e9)
	if wait <= 0 {
		return true
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-done:
		return false
	}
}
