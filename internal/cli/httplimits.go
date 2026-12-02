package cli

import (
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/sinks"
	"github.com/LuD1161/SimpleEvents/internal/telemetry"
)

// The request limits of the HTTP output. Each comes from, in order of precedence: the flag (--http-rps,
// --http-max-bytes) for one run, the delivery.http.<format> block of the configuration in effect, and the
// built-in default of the format (sinks.DefaultLimits).

var (
	httpRPSSpec = Spec{"http-rps", "", "N", "", "most HTTP requests per second, retries included, a finite number > 0 " +
		"(default: delivery.http.<format>.requests_per_second in the configuration, else 10)"}
	httpMaxBytesSpec = Spec{"http-max-bytes", "", "N", "", "largest HTTP request body in bytes; a batch that would pass it is sent early " +
		"(default: delivery.http.<format>.max_request_bytes in the configuration, else 1048576 raw, 1000000 splunk-hec, 10485760 elastic-bulk)"}
)

// The timing flags of the HTTP output, on generate and replay.
var (
	httpTimeoutSpec = Spec{"http-timeout", "", "DURATION", "30s", "how long one HTTP request may take, response included, e.g. 10s or 2m; " +
		"a request that times out is retried like a connection failure, within the retry limits"}
	httpFlushIntervalSpec = Spec{"http-flush-interval", "", "DURATION", "1s", "with --rate (live streaming), send a partial batch once its " +
		"oldest record has waited this long, so events arrive within about that time instead of once per --batch records (0: full batches only)"}
)

// Bounds of the HTTP timing flags.
const (
	maxHTTPTimeout       = time.Hour
	maxHTTPFlushInterval = time.Hour
)

// checkHTTPTimingFlags rejects an --http-timeout or --http-flush-interval the HTTP output cannot use: exit 2.
func checkHTTPTimingFlags(cmd string, timeout, flush time.Duration) error {
	bad := func(flag string, v time.Duration, why string) error {
		return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: %s: invalid value %q for --%s: %s", cmd, v.String(), flag, why)}
	}
	if timeout <= 0 || timeout > maxHTTPTimeout {
		return bad("http-timeout", timeout, "must be more than 0 and at most 1h")
	}
	if flush < 0 || flush > maxHTTPFlushInterval {
		return bad("http-flush-interval", flush, "must be 0 (full batches only) or a duration of at most 1h")
	}
	return nil
}

// checkHTTPLimitFlags rejects an --http-rps or --http-max-bytes that was given but can never work: exit 2.
func checkHTTPLimitFlags(cmd string, rps float64, maxBytes int, given func(string) bool) error {
	bad := func(flag, value, why string) error {
		return &ExitError{Code: 2, Msg: fmt.Sprintf("simple-events: %s: invalid value %q for --%s: %s", cmd, value, flag, why)}
	}
	if given != nil && given("http-rps") && (math.IsNaN(rps) || math.IsInf(rps, 0) || rps <= 0) {
		return bad("http-rps", strconv.FormatFloat(rps, 'g', -1, 64), "must be a finite number of requests per second > 0")
	}
	if given != nil && given("http-max-bytes") && maxBytes < 1 {
		return bad("http-max-bytes", strconv.Itoa(maxBytes), "must be at least 1 byte")
	}
	return nil
}

// resolveHTTPLimits applies the precedence flag > configuration > built-in default for one --http-format.
func resolveHTTPLimits(format string, cfg *config.DeliveryHTTP, rps float64, maxBytes int, given func(string) bool) sinks.Limits {
	l := sinks.DefaultLimits(format)
	if c := cfg.For(format); c != nil {
		if c.RequestsPerSecond != nil {
			l.RequestsPerSecond = *c.RequestsPerSecond
		}
		if c.MaxRequestBytes != nil {
			l.MaxRequestBytes = *c.MaxRequestBytes
		}
		if c.MaxRetries != nil {
			l.MaxRetries = *c.MaxRetries
		}
		if c.MaxRetryWaitSeconds != nil {
			l.MaxRetryWait = time.Duration(*c.MaxRetryWaitSeconds * float64(time.Second))
		}
	}
	if given != nil && given("http-rps") {
		l.RequestsPerSecond = rps
	}
	if given != nil && given("http-max-bytes") {
		l.MaxRequestBytes = maxBytes
	}
	return l
}

// httpTelemetry is the http section of the run telemetry.
func httpTelemetry(s *sinks.HTTP, format string) *telemetry.HTTPDoc {
	st, l := s.Stats(), s.Limits()
	d := &telemetry.HTTPDoc{Format: format, Requests: st.Requests, Retries: st.Retries, Responses429: st.Status429,
		Responses503: st.Status503, BytesSent: st.BytesSent, BatchesSplitBySize: st.SplitBatches,
		BackoffSeconds: telemetry.Round6(st.BackoffWait.Seconds()), ThrottleSeconds: telemetry.Round6(st.ThrottleWait.Seconds()),
		RequestsPerSecond: l.RequestsPerSecond, MaxRequestBytes: l.MaxRequestBytes, MaxRetries: l.MaxRetries,
		MaxRetryWaitSeconds: l.MaxRetryWait.Seconds(), TimedFlushes: st.TimedFlushes}
	if format == sinks.FormatElasticBulk {
		d.BulkItemsRetried, d.BulkItemsRejected = &st.BulkItemsRetried, &st.BulkItemsRejected
	}
	return d
}

// httpSummary is the one stderr line about what the HTTP output sent.
func httpSummary(s *sinks.HTTP) string {
	st := s.Stats()
	return fmt.Sprintf("HTTP: %s requests (%s retries, %s answered 429), %s bytes; waited %.1fs for the rate limit and %.1fs between retries",
		telemetry.Comma(st.Requests), telemetry.Comma(st.Retries), telemetry.Comma(st.Status429), telemetry.Comma(st.BytesSent),
		st.ThrottleWait.Seconds(), st.BackoffWait.Seconds())
}
