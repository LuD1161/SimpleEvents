package sinks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// HTTP POSTs batches in one of three body shapes: raw NDJSON records (the default, point it at a collector, a
// webhook or a Redpanda HTTP proxy), Splunk HEC events, or Elastic bulk actions. It sends one request at a time,
// paced and size-capped by its Limits, and retries transient failures with backoff (see send).
//
// Redirects are never followed: Go would turn a POST answered with 301, 302 or 303 into a GET without the body,
// and would send custom headers (tokens) to whatever host the redirect names. A 3xx answer is an error that
// names the Location instead.
//
// Every message names the URL with its user info and query values masked (RedactURL).
type HTTP struct {
	url     string
	shown   string // url with its secrets masked: the only form that appears in logs and errors
	batch   int
	headers map[string]string
	format  string // FormatRaw, FormatSplunkHEC or FormatElasticBulk
	index   string // _index written into the bulk action, FormatElasticBulk only
	client  *http.Client
	timeout time.Duration
	buf     bytes.Buffer
	ends    []int // end offset in buf of each record's envelope, FormatElasticBulk only: a partial retry resends single items
	count   int
	enc     *encoder
	n       int64

	limits  Limits
	pace    *pacer
	backoff *backoff
	log     *slog.Logger
	ctx     context.Context
	stats   HTTPStats

	hecOverride string            // --hec-sourcetype: one sourcetype for every HEC event
	hecBySource map[string]string // configured sourcetype per source kind, over the built-in one

	// mu guards the sink while the flush timer runs: the timer flushes from its own goroutine.
	mu sync.Mutex
	// failed is the first batch that could not be delivered. Later writes return it, and Close sends nothing: the
	// batch is not POSTed a second time.
	failed   error
	interval time.Duration // FlushInterval; 0 means no timer
	oldest   time.Time     // when the first record of the buffered batch arrived (interval > 0 only)
	stop     chan struct{}
	stopped  chan struct{}
	stopOnce sync.Once
}

// HTTPOptions configure NewHTTPOptions. The zero value means the built-in limits of the format, no logging,
// jitter seed 0, the default request timeout, no time-based flush and no cancellation.
type HTTPOptions struct {
	Limits *Limits         // nil: DefaultLimits(format)
	Seed   int64           // seeds the backoff jitter, so retry waits are reproducible
	Logger *slog.Logger    // each backoff is logged at warn level; nil logs nothing
	Ctx    context.Context // cancelling it ends a request, a rate-limit wait or a retry wait early; nil never cancels

	// Timeout is how long one request may take, response included (0: DefaultRequestTimeout). A request that
	// times out is retried like a connection failure, within MaxRetries and MaxRetryWait.
	Timeout time.Duration
	// FlushInterval, when > 0, sends a partial batch once its oldest record has waited this long, so a slow live
	// stream reaches the collector within about that time instead of once per full batch. 0 sends full batches only.
	FlushInterval time.Duration

	// HECSourcetype, when set, is the sourcetype of every splunk-hec event (--hec-sourcetype).
	HECSourcetype string
	// HECSourcetypes maps a source kind (aws.cloudtrail, ...) to its sourcetype, over the built-in one.
	HECSourcetypes map[string]string
}

// DefaultRequestTimeout is the per-request timeout when HTTPOptions.Timeout is 0.
const DefaultRequestTimeout = 30 * time.Second

// closeGrace bounds the final flush of an interrupted run: one attempt, no retries, at most this long.
const closeGrace = 5 * time.Second

// HTTPStats count what the sink sent. They are updated once per request, never per record.
type HTTPStats struct {
	Requests     int64         // POSTs sent, retries included
	Retries      int64         // POSTs that were resends of a failed one
	Status429    int64         // 429 Too Many Requests responses
	Status503    int64         // 503 Service Unavailable responses
	BytesSent    int64         // request body bytes, every attempt counted
	SplitBatches int64         // batches sent before --batch records because the next record would pass MaxRequestBytes
	TimedFlushes int64         // partial batches sent because their oldest record reached the flush interval
	BackoffWait  time.Duration // total time waiting between retries (Retry-After or backoff)
	ThrottleWait time.Duration // total time waiting for the requests-per-second limit

	// BulkItemsRetried counts elastic-bulk items the bulk API answered 429 or 5xx for inside a 200 response;
	// they are resent on their own, within the retry limits.
	BulkItemsRetried int64
	// BulkItemsRejected counts elastic-bulk items that were not indexed: rejected for good (a mapping error, any
	// other 4xx), or still failing when the retries ran out.
	BulkItemsRejected int64
}

// HTTP body formats.
const (
	FormatRaw         = "raw"
	FormatSplunkHEC   = "splunk-hec"
	FormatElasticBulk = "elastic-bulk"
)

// HTTPFormats lists the accepted --http-format values in documentation order.
var HTTPFormats = []string{FormatRaw, FormatSplunkHEC, FormatElasticBulk}

// NewHTTP returns a raw-format sink that POSTs every batch records.
func NewHTTP(url string, batch int, headers map[string]string) *HTTP {
	return NewHTTPFormat(url, batch, headers, FormatRaw, "")
}

// NewHTTPFormat returns an HTTP sink that POSTs every batch records in the given format (one of HTTPFormats),
// with the format's built-in limits; index names the target index for FormatElasticBulk (simple-events when empty).
func NewHTTPFormat(url string, batch int, headers map[string]string, format, index string) *HTTP {
	return NewHTTPOptions(url, batch, headers, format, index, HTTPOptions{})
}

// NewHTTPOptions is NewHTTPFormat with explicit limits, jitter seed, logger, timeouts and cancellation. With a
// FlushInterval it starts a timer goroutine that Close stops, so Close must be called.
func NewHTTPOptions(url string, batch int, headers map[string]string, format, index string, o HTTPOptions) *HTTP {
	if batch < 1 {
		batch = 500
	}
	if format == "" {
		format = FormatRaw
	}
	if index == "" {
		index = "simple-events"
	}
	l := DefaultLimits(format)
	if o.Limits != nil {
		l = *o.Limits
	}
	ctx := o.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	s := &HTTP{url: url, shown: RedactURL(url), batch: batch, headers: headers, format: format, index: index,
		client: &http.Client{Timeout: timeout, CheckRedirect: noRedirects}, timeout: timeout, enc: newEncoder(),
		limits: l, pace: newPacer(l.RequestsPerSecond), backoff: newBackoff(o.Seed), log: o.Logger, ctx: ctx,
		hecOverride: o.HECSourcetype, hecBySource: o.HECSourcetypes}
	if o.FlushInterval > 0 {
		s.interval = o.FlushInterval
		s.stop, s.stopped = make(chan struct{}), make(chan struct{})
		go s.runTimer()
	}
	return s
}

// noRedirects makes the client return a 3xx response as it is, instead of following it.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Stats returns what the sink has sent so far.
func (s *HTTP) Stats() HTTPStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Limits returns the limits the sink enforces.
func (s *HTTP) Limits() Limits { return s.limits }

// URL returns the target URL with its user info and query values masked, for messages.
func (s *HTTP) URL() string { return s.shown }

func (s *HTTP) Write(e *core.Ev, rendered any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	b, err := s.enc.line(rendered)
	if err != nil {
		return err
	}
	// The encoder's own output is valid JSON. A string or []byte is written verbatim and may not be: a poison
	// record, which the HEC and bulk envelopes then carry as a JSON string.
	verbatim := false
	switch rendered.(type) {
	case string, []byte:
		verbatim = true
	}
	if e != nil && s.format == FormatSplunkHEC {
		return s.append(b, verbatim, &e.TS, s.sourcetype(e.Source, e.Log, b))
	}
	return s.append(b, verbatim, nil, "")
}

// WriteLine sends a raw line (replay). For splunk-hec its sourcetype is inferred from the record's own fields.
func (s *HTTP) WriteLine(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	st := ""
	if s.format == FormatSplunkHEC {
		src, logName := "", ""
		if s.hecOverride == "" {
			src, logName = inferSource(raw)
		}
		st = s.sourcetype(src, logName, raw)
	}
	return s.append(raw, true, nil, st)
}

// sourcetype picks the HEC sourcetype: --hec-sourcetype, else the configured one for the source, else the
// add-on's documented one, else none.
func (s *HTTP) sourcetype(src, logName string, line []byte) string {
	if s.hecOverride != "" {
		return s.hecOverride
	}
	if st := s.hecBySource[src]; st != "" {
		return st
	}
	return hecSourcetype(src, logName, line)
}

// append buffers one record in the configured body shape and flushes when the batch is full. A record that
// would push the body past MaxRequestBytes flushes the batch before it instead. check says the record may not be
// valid JSON (replay, poison). ts is the event time and st the sourcetype for the HEC envelope; replay's
// WriteLine passes no time, because a raw line's time stays inside the record. The caller holds mu.
func (s *HTTP) append(record []byte, check bool, ts *float64, st string) error {
	var b []byte
	switch s.format {
	case FormatSplunkHEC:
		b = hecLine(record, check, ts, st)
	case FormatElasticBulk:
		b = bulkAction(record, check, s.index)
	default:
		b = record
	}
	if limit := s.limits.MaxRequestBytes; limit > 0 {
		if len(b) > limit {
			return fmt.Errorf("a record of %d bytes (with its %s envelope) is larger than the %d-byte request limit; raise --http-max-bytes or delivery.http max_request_bytes", len(b), s.format, limit)
		}
		if s.count > 0 && s.buf.Len()+len(b) > limit {
			s.stats.SplitBatches++
			if err := s.flush(s.ctx, s.limits.MaxRetries); err != nil {
				return err
			}
		}
	}
	if s.count == 0 && s.interval > 0 {
		s.oldest = time.Now()
	}
	s.buf.Write(b)
	if s.format == FormatElasticBulk {
		s.ends = append(s.ends, s.buf.Len())
	}
	s.n += int64(len(b))
	s.count++
	if s.count >= s.batch {
		return s.flush(s.ctx, s.limits.MaxRetries)
	}
	return nil
}

// validJSON reports whether a record can be embedded in an envelope as it is. With object set it must also be a
// JSON object, as an Elasticsearch document must.
func validJSON(line []byte, object bool) bool {
	t := bytes.TrimSpace(line)
	if len(t) == 0 || object && t[0] != '{' {
		return false
	}
	return json.Valid(t)
}

// appendJSONString appends line as a JSON string. Invalid UTF-8 becomes U+FFFD, as encoding/json writes it.
func appendJSONString(b, line []byte) []byte {
	q, _ := json.Marshal(string(line)) // marshalling a string cannot fail
	return append(b, q...)
}

// hecLine wraps one record for the Splunk HTTP Event Collector:
// {"time": <epoch seconds>, "sourcetype": <st>, "event": <record>}. Without an event time the field is omitted
// and Splunk parses the time from the record itself; without a sourcetype the HEC token's default applies. When
// check is set and the record is not valid JSON (a poison record), it is sent as a JSON string, "event": "<raw
// line>", which HEC indexes as raw text; embedding it as it is would make the whole request invalid.
func hecLine(record []byte, check bool, ts *float64, st string) []byte {
	line := bytes.TrimSuffix(record, []byte{'\n'})
	b := make([]byte, 0, len(line)+64+len(st))
	b = append(b, '{')
	if ts != nil {
		b = append(b, `"time":`...)
		b = strconv.AppendFloat(b, *ts, 'f', -1, 64)
		b = append(b, ',')
	}
	if st != "" {
		b = append(b, `"sourcetype":`...)
		b = strconv.AppendQuote(b, st)
		b = append(b, ',')
	}
	b = append(b, `"event":`...)
	if check && !validJSON(line, false) {
		b = appendJSONString(b, line)
	} else {
		b = append(b, line...)
	}
	return append(b, '}', '\n')
}

// bulkAction wraps one record for the Elastic bulk API: an index action line, then the record line. When check
// is set and the record is not a JSON object (a poison record), the document is {"message": "<raw line>"}:
// message is the Elastic Common Schema field for the original log text, and an invalid source line would make
// Elasticsearch reject the whole request.
func bulkAction(record []byte, check bool, index string) []byte {
	line := bytes.TrimSuffix(record, []byte{'\n'})
	b := make([]byte, 0, len(line)+len(index)+40)
	b = append(b, `{"index":{"_index":`...)
	b = strconv.AppendQuote(b, index)
	b = append(b, '}', '}', '\n')
	if check && !validJSON(line, true) {
		b = append(b, `{"message":`...)
		b = appendJSONString(b, line)
		b = append(b, '}')
	} else {
		b = append(b, line...)
	}
	return append(b, '\n')
}

// contentType is the body type of the configured format: NDJSON for raw and bulk, JSON for HEC.
func (s *HTTP) contentType() string {
	if s.format == FormatSplunkHEC {
		return "application/json"
	}
	return "application/x-ndjson"
}

// flush sends the buffered batch. A batch that cannot be delivered is dropped and remembered in failed, so it is
// never sent again; one that was cut short by cancellation stays buffered for the final flush in Close. The
// caller holds mu.
func (s *HTTP) flush(ctx context.Context, retries int) error {
	if s.count == 0 {
		return nil
	}
	body := make([]byte, s.buf.Len())
	copy(body, s.buf.Bytes())
	var items [][]byte
	if s.format == FormatElasticBulk {
		items = make([][]byte, len(s.ends))
		start := 0
		for i, end := range s.ends {
			items[i] = body[start:end:end]
			start = end
		}
	}
	if err := s.send(ctx, body, items, retries); err != nil {
		if s.ctx.Err() != nil {
			return err
		}
		s.failed = err
		s.reset()
		return err
	}
	s.reset()
	return nil
}

func (s *HTTP) reset() {
	s.buf.Reset()
	s.ends = s.ends[:0]
	s.count = 0
}

// send POSTs one body, paced by the requests-per-second limit, and resends it on a transient failure: a network
// error (a timeout included), 408, 429 or any 5xx, and for elastic-bulk the items a 200 answer marks 429 or 5xx
// (only those are resent). A 429 or 503 with a Retry-After header waits as long as the server asks; every other
// retry waits with exponential backoff and jitter. Retries stop after maxRetries, or when the next wait would take
// the total past MaxRetryWait. Every wait ends early when ctx is cancelled. A retry resends a body the server may
// already have processed (a timeout), so delivery is at least once.
func (s *HTTP) send(ctx context.Context, body []byte, items [][]byte, maxRetries int) error {
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		if d := s.pace.reserve(time.Now()); d > 0 {
			if err := s.sleep(ctx, d); err != nil {
				return fmt.Errorf("POST %s: stopped while waiting for the request rate limit: %w", s.shown, err)
			}
			s.stats.ThrottleWait += d
		}
		if attempt > 0 {
			s.stats.Retries++
		}
		s.stats.Requests++
		s.stats.BytesSent += int64(len(body))
		r := s.post(ctx, body, items)
		switch r.status {
		case http.StatusTooManyRequests:
			s.stats.Status429++
		case http.StatusServiceUnavailable:
			s.stats.Status503++
		}
		if r.retryItems != nil {
			items = r.retryItems
			body = bytes.Join(items, nil)
		}
		if !r.retryable {
			return r.err
		}
		if attempt >= maxRetries {
			s.stats.BulkItemsRejected += int64(len(r.retryItems))
			return fmt.Errorf("POST %s after %d attempts: %w", s.shown, attempt+1, r.err)
		}
		var d time.Duration
		why := "Retry-After"
		if r.hasRetryAfter && (r.status == http.StatusTooManyRequests || r.status == http.StatusServiceUnavailable) {
			d = r.retryAfter
		} else {
			d, why = s.backoff.next(attempt), "backoff" // the jitter RNG draws only for a backoff wait
		}
		if waited+d > s.limits.MaxRetryWait {
			s.stats.BulkItemsRejected += int64(len(r.retryItems))
			return fmt.Errorf("POST %s: giving up after %d attempts: the next retry would wait %s (%s), past the %s total retry wait limit: %w",
				s.shown, attempt+1, d, why, s.limits.MaxRetryWait, r.err)
		}
		if s.log != nil {
			s.log.Warn(fmt.Sprintf("%v; retry %d of %d in %s (%s)", r.err, attempt+1, maxRetries, d.Round(time.Millisecond), why))
		}
		if err := s.sleep(ctx, d); err != nil {
			return fmt.Errorf("POST %s: stopped while waiting to retry: %w (last failure: %w)", s.shown, err, r.err)
		}
		waited += d
		s.stats.BackoffWait += d
		s.stats.BulkItemsRetried += int64(len(r.retryItems))
	}
}

// sleep waits d, or until ctx is cancelled.
func (s *HTTP) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// postResult is the outcome of one POST.
type postResult struct {
	err           error
	retryable     bool // the failure is transient and the body should be resent
	status        int  // HTTP status, 0 when no response came back
	retryAfter    time.Duration
	hasRetryAfter bool
	// retryItems, for elastic-bulk, are the items of a 200 answer that failed with 429 or 5xx: the next attempt
	// resends only these.
	retryItems [][]byte
}

// maxBulkResponse bounds how much of a bulk response is read. A response lists one short item per action, so a
// full 10 MiB request of small records answers with a few MiB at most.
const maxBulkResponse = 64 << 20

// redactedError carries a message with the URL's secrets masked, while errors.Is and errors.As still see the
// original error.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

// post sends one batch body once.
func (s *HTTP) post(ctx context.Context, body []byte, items [][]byte) postResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // url.Error repeats the URL, secrets included
			err = &redactedError{msg: ue.Err.Error(), err: err}
		}
		return postResult{err: fmt.Errorf("build request for %s: %w", s.shown, err)}
	}
	req.Header.Set("Content-Type", s.contentType())
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		inner := err
		var ue *url.Error
		if errors.As(err, &ue) { // its text repeats the URL with the query values in clear
			inner = ue.Err
		}
		e := &redactedError{msg: fmt.Sprintf("POST %s: %v", s.shown, inner), err: err}
		if ctx.Err() != nil { // cancelled, or the final flush ran out of time: never retried
			return postResult{err: e}
		}
		return postResult{err: e, retryable: !permanent(err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && s.format == FormatElasticBulk && items != nil {
		return s.bulkResult(resp, items)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
	switch {
	case resp.StatusCode < 300:
		return postResult{status: resp.StatusCode}
	case resp.StatusCode < 400:
		loc := "no Location header"
		if u, err := resp.Location(); err == nil {
			loc = "Location " + RedactURL(u.String())
		}
		return postResult{status: resp.StatusCode, err: fmt.Errorf("HTTP %d redirect from %s (%s): redirects are not followed, because the POST would arrive as a GET without its body and the headers would go to the new address; set --out to the final URL",
			resp.StatusCode, s.shown, loc)}
	}
	r := postResult{err: fmt.Errorf("HTTP %d from %s", resp.StatusCode, s.shown), status: resp.StatusCode,
		retryable: retryableStatus(resp.StatusCode)}
	r.retryAfter, r.hasRetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
	return r
}

// bulkResponse is the part of an Elasticsearch bulk API response the sink reads: errors is true when any item
// failed, and items holds one {"<action>": {"status", "error"}} per action, in request order.
type bulkResponse struct {
	Errors bool                        `json:"errors"`
	Items  []map[string]bulkItemResult `json:"items"`
}

type bulkItemResult struct {
	Status int             `json:"status"`
	Error  json.RawMessage `json:"error"`
}

// bulkResult reads a 2xx bulk response. The bulk API answers 200 even when items fail ("errors": true); then
// items answered 429 or 5xx are resent on their own, and any other failed item fails the batch. A body that is
// not a bulk response (a proxy, a test collector) is taken as success, as for the other formats.
func (s *HTTP) bulkResult(resp *http.Response, items [][]byte) postResult {
	ok := postResult{status: resp.StatusCode}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBulkResponse))
	if err != nil {
		return postResult{status: resp.StatusCode, retryable: true, err: fmt.Errorf("read bulk response from %s: %w", s.shown, err)}
	}
	var br bulkResponse
	if json.Unmarshal(raw, &br) != nil || !br.Errors {
		return ok
	}
	if len(br.Items) != len(items) {
		s.stats.BulkItemsRejected += int64(len(items))
		return postResult{status: resp.StatusCode, err: fmt.Errorf("elastic bulk response from %s reports errors but lists %d items for the %d sent, so the failed ones cannot be told apart; check the Elasticsearch logs",
			s.shown, len(br.Items), len(items))}
	}
	var retry [][]byte
	rejected, firstRetry, firstReject := 0, "", ""
	for i, it := range br.Items {
		var res bulkItemResult
		for _, v := range it { // one key: the action name
			res = v
		}
		switch {
		case res.Status < 300 && len(res.Error) == 0:
		case res.Status == http.StatusTooManyRequests || res.Status >= 500:
			retry = append(retry, items[i])
			if firstRetry == "" {
				firstRetry = bulkItemText(res)
			}
		default:
			rejected++
			if firstReject == "" {
				firstReject = bulkItemText(res)
			}
		}
	}
	if rejected > 0 {
		s.stats.BulkItemsRejected += int64(rejected + len(retry))
		return postResult{status: resp.StatusCode, err: fmt.Errorf("elastic bulk at %s rejected %d of %d items (HTTP %d with \"errors\": true); first: %s",
			s.shown, rejected, len(items), resp.StatusCode, firstReject)}
	}
	if len(retry) == 0 {
		return ok
	}
	return postResult{status: resp.StatusCode, retryable: true, retryItems: retry,
		err: fmt.Errorf("elastic bulk at %s: %d of %d items answered 429 or 5xx; first: %s", s.shown, len(retry), len(items), firstRetry)}
}

// bulkItemText describes one failed bulk item: its status and the error type and reason Elasticsearch gives.
func bulkItemText(r bulkItemResult) string {
	var e struct {
		Type   string `json:"type"`
		Reason string `json:"reason"`
	}
	text := "status " + strconv.Itoa(r.Status)
	if json.Unmarshal(r.Error, &e) == nil && (e.Type != "" || e.Reason != "") {
		text += ": " + strings.TrimPrefix(e.Type+": "+e.Reason, ": ")
	} else if len(r.Error) > 0 {
		text += ": " + string(r.Error)
	}
	if len(text) > 300 {
		text = text[:300] + "..."
	}
	return text
}

// retryableStatus reports whether a response status is worth resending the same body for: 408 Request Timeout,
// 429 Too Many Requests and every 5xx. Any other 4xx means the request itself is wrong and fails at once.
func retryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500
}

// permanent reports whether a failed request can never succeed when resent: a URL without a host, a header the
// client refuses to send, or a TLS failure (an https:// URL pointed at a plain HTTP port, an untrusted
// certificate). Connection failures such as a refused connection, and timeouts, stay retryable.
func permanent(err error) bool {
	var rh tls.RecordHeaderError
	var cv *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	if errors.As(err, &rh) || errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) {
		return true
	}
	msg := err.Error()
	for _, s := range []string{"no Host in request URL", "invalid header field", "unsupported protocol scheme", "http: server gave HTTP response to HTTPS client"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// runTimer sends a partial batch once its oldest record has waited the flush interval. A failure is kept in
// failed and returned by the next Write or by Close.
func (s *HTTP) runTimer() {
	defer close(s.stopped)
	t := time.NewTimer(s.interval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		s.mu.Lock()
		next := s.interval
		if s.count > 0 && s.failed == nil && s.ctx.Err() == nil {
			if age := time.Since(s.oldest); age >= s.interval {
				s.stats.TimedFlushes++
				_ = s.flush(s.ctx, s.limits.MaxRetries)
			} else {
				next = s.interval - age
			}
		}
		s.mu.Unlock()
		t.Reset(next)
	}
}

func (s *HTTP) Bytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// Close stops the flush timer and sends what is still buffered. A batch that already failed is not sent again:
// Close returns that failure. After cancellation (Ctrl-C) the remainder gets one attempt without retries, bounded
// by closeGrace, so an interrupted run still delivers what it can.
func (s *HTTP) Close() error {
	if s.stop != nil {
		s.stopOnce.Do(func() { close(s.stop) })
		<-s.stopped
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	if s.ctx.Err() != nil && s.count > 0 {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), min(s.timeout, closeGrace))
		defer cancel()
		err := s.send(ctx, s.buf.Bytes(), nil, 0)
		s.reset()
		if err != nil {
			return fmt.Errorf("final flush after interrupt: %w", err)
		}
		return nil
	}
	return s.flush(s.ctx, s.limits.MaxRetries)
}
