package sinks

import (
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Limits bound what the HTTP sink sends to one service. The sink sends one request at a time (it never has two
// requests in flight), so there is no concurrency limit to set.
type Limits struct {
	// RequestsPerSecond is the most requests started per second, retries included. Requests are spaced evenly,
	// 1/RequestsPerSecond apart, so there is no burst above the rate.
	RequestsPerSecond float64
	// MaxRequestBytes is the largest request body. A batch that would grow past it is sent early, so a --batch
	// of N records may go out as several smaller requests.
	MaxRequestBytes int
	// MaxRetries is how often one request is resent after a transient failure (0 = never).
	MaxRetries int
	// MaxRetryWait caps the total time one request spends waiting between its retries. A wait that would go past
	// it (a long Retry-After, say) ends the retries with an error instead.
	MaxRetryWait time.Duration
}

// Built-in limits. Vendors publish request size limits but no request-rate limits for these APIs, so the rate
// and the retry budget are this tool's own conservative choices; the sources are in docs/decisions.md.
const (
	// DefaultRequestsPerSecond is our choice, not a vendor limit: none of the three targets publishes one.
	DefaultRequestsPerSecond = 10.0
	// DefaultMaxRetries keeps the retry chain of earlier versions: three retries.
	DefaultMaxRetries = 3
	// DefaultMaxRetryWait is our choice: one request waits at most a minute in total between its retries.
	DefaultMaxRetryWait = 60 * time.Second

	// SplunkHECMaxRequestBytes is the Splunk Cloud Platform HEC payload limit. Splunk Enterprise accepts far more
	// by default ([http_input] max_content_length = 838860800, "~ 800 MB", limits.conf), but the same tool
	// points at both, so the stricter documented limit is the default.
	//
	// https://help.splunk.com/en/splunk-cloud-platform/get-started/service-terms-and-policies/10.8/information-about-the-service/splunk-cloud-platform-service-details
	// "HEC is enabled by default for your Splunk Cloud Platform environment with a 1 MB size limit on the maximum
	// content length." and "A HEC request can have one or more Splunk events batched into it but the payload size
	// should be no larger than this limit."
	SplunkHECMaxRequestBytes = 1_000_000

	// ElasticBulkMaxRequestBytes stays well under both Elasticsearch limits: the hard 100mb request limit and the
	// advice to stay under "a couple tens of megabytes".
	//
	// https://www.elastic.co/guide/en/elasticsearch/reference/current/docs-bulk.html
	// "Elasticsearch limits the maximum size of a HTTP request to 100mb by default so clients must ensure that no
	// request exceeds this size."
	// https://www.elastic.co/guide/en/elasticsearch/reference/current/tune-for-indexing-speed.html
	// "Beware that too large bulk requests might put the cluster under memory pressure when many of them are sent
	// concurrently, so it is advisable to avoid going beyond a couple tens of megabytes per request even if larger
	// requests seem to perform better."
	ElasticBulkMaxRequestBytes = 10 << 20

	// RawMaxRequestBytes is for an unknown collector or webhook: the default request body limit of nginx, a
	// common front for one. https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size
	// "Default: client_max_body_size 1m;" and "If the size in a request exceeds the configured value, the 413
	// (Request Entity Too Large) error is returned to the client."
	RawMaxRequestBytes = 1 << 20
)

// DefaultLimits returns the built-in limits for an --http-format value (raw for anything unknown).
func DefaultLimits(format string) Limits {
	l := Limits{RequestsPerSecond: DefaultRequestsPerSecond, MaxRequestBytes: RawMaxRequestBytes,
		MaxRetries: DefaultMaxRetries, MaxRetryWait: DefaultMaxRetryWait}
	switch format {
	case FormatSplunkHEC:
		l.MaxRequestBytes = SplunkHECMaxRequestBytes
	case FormatElasticBulk:
		l.MaxRequestBytes = ElasticBulkMaxRequestBytes
	}
	return l
}

// maxInterval keeps the request spacing of a tiny rate representable as a time.Duration.
const maxInterval = time.Duration(math.MaxInt64 / 4)

// pacer spaces requests evenly at a fixed rate: a token bucket of capacity one. It is not safe for concurrent
// use; the sink sends one request at a time.
type pacer struct {
	interval time.Duration
	next     time.Time // earliest start of the next request; zero before the first
}

func newPacer(rps float64) *pacer {
	if !(rps > 0) || math.IsInf(rps, 1) {
		return &pacer{}
	}
	sec := 1 / rps
	if sec >= maxInterval.Seconds() {
		return &pacer{interval: maxInterval}
	}
	return &pacer{interval: time.Duration(sec * float64(time.Second))}
}

// reserve books the next request slot at or after now and returns how long to wait for it.
func (p *pacer) reserve(now time.Time) time.Duration {
	start := now
	if p.next.After(now) {
		start = p.next
	}
	p.next = start.Add(p.interval)
	return start.Sub(now)
}

// backoff is exponential backoff with jitter: the n-th wait (from 0) is base*2^n, capped, times a factor drawn
// uniformly from [0.5, 1.5). The jitter comes from the sink's own RNG seeded with --seed, so a run's waits are
// reproducible and the event stream's RNG is never touched.
type backoff struct {
	rng       *rand.Rand
	base, cap time.Duration
}

func newBackoff(seed int64) *backoff {
	return &backoff{rng: rand.New(rand.NewPCG(uint64(seed), 0x7265747279)), base: 500 * time.Millisecond, cap: 30 * time.Second}
}

func (b *backoff) next(attempt int) time.Duration {
	d := b.cap
	if attempt < 16 {
		d = min(b.base<<attempt, b.cap)
	}
	return time.Duration(float64(d) * (0.5 + b.rng.Float64()))
}

// parseRetryAfter reads a Retry-After header: delay seconds or an HTTP date (RFC 9110, section 10.2.3). A date in
// the past means no wait. ok is false when the header is missing or unreadable.
func parseRetryAfter(v string, now time.Time) (d time.Duration, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 {
			return 0, false
		}
		if n > int64(maxInterval/time.Second) {
			return maxInterval, true
		}
		return time.Duration(n) * time.Second, true
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return max(t.Sub(now), 0), true
}
