package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// Exit codes of a run stopped by a signal: 128 plus the signal number, as a shell reports a process the signal
// killed, so scripts and CI see an interrupted run as failed.
const (
	exitSIGINT  = 130
	exitSIGTERM = 143
)

// interruptCode is the exit code for a run whose context ctx was cancelled: 143 when SIGTERM cancelled it, else
// 130 (Ctrl-C, or a cancellation without a signal). os/signal.NotifyContext records the signal as the
// context's cause, "<signal> signal received".
func interruptCode(ctx context.Context) int {
	if c := context.Cause(ctx); c != nil && strings.HasPrefix(c.Error(), syscall.SIGTERM.String()+" signal") {
		return exitSIGTERM
	}
	return exitSIGINT
}

// interrupted is the error an interrupted run returns, after its sinks and telemetry are written: done says what
// made it out before the signal.
func interrupted(ctx context.Context, done string) error {
	code := interruptCode(ctx)
	sig := "SIGINT"
	if code == exitSIGTERM {
		sig = "SIGTERM"
	}
	return &ExitError{Code: code, Msg: fmt.Sprintf("simple-events: interrupted (%s): %s", sig, done)}
}

// forceExit ends the process on a second signal; tests replace it.
var forceExit = os.Exit

// watchSecondSignal makes a second Ctrl-C or SIGTERM end the process at once (exit 130 or 143) while the run is
// still flushing after the first, which only cancels ctx. It arms itself only once ctx was cancelled by a signal
// (the cause names it), so a run that is never interrupted installs no handler. The returned function stops the
// watcher; call it when the command returns.
func watchSecondSignal(ctx context.Context) (stop func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-done:
			return
		case <-ctx.Done():
		}
		if c := context.Cause(ctx); c == nil || !strings.HasSuffix(c.Error(), " signal received") {
			return
		}
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(ch)
		select {
		case <-done:
		case s := <-ch:
			code := exitSIGINT
			if s == syscall.SIGTERM {
				code = exitSIGTERM
			}
			forceExit(code)
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}
