package config

import (
	"math"
	"strings"
	"unicode"
)

// DeliveryHTTP holds the request limits of the HTTP output, one block per --http-format. The built-in values
// live with the HTTP sink (internal/sinks/ratelimit.go), with the vendor documentation they come from; the
// default file repeats them so `config default` shows what is in effect.
type DeliveryHTTP struct {
	Raw         *HTTPLimits `yaml:"raw,omitempty" doc:"Limits for --http-format raw (a generic collector or webhook)."`
	SplunkHEC   *SplunkHEC  `yaml:"splunk_hec,omitempty" doc:"Limits and sourcetypes for --http-format splunk-hec (Splunk HTTP Event Collector)."`
	ElasticBulk *HTTPLimits `yaml:"elastic_bulk,omitempty" doc:"Limits for --http-format elastic-bulk (Elasticsearch bulk API)."`
}

// HTTPLimits are the request limits for one HTTP format. A key left out takes the built-in default.
type HTTPLimits struct {
	RequestsPerSecond   *float64 `yaml:"requests_per_second,omitempty" doc:"Most requests started per second, retries included, > 0. Requests are spaced evenly. --http-rps overrides."`
	MaxRequestBytes     *int     `yaml:"max_request_bytes,omitempty" doc:"Largest request body in bytes, >= 1; a batch that would grow past it is sent early. --http-max-bytes overrides."`
	MaxRetries          *int     `yaml:"max_retries,omitempty" doc:"Resends of one request after a network error, 408, 429 or 5xx, in [0, 100]. 0 never retries."`
	MaxRetryWaitSeconds *float64 `yaml:"max_retry_wait_seconds,omitempty" doc:"Most seconds one request waits in total between its retries (Retry-After or backoff), >= 0. A wait that would pass it ends the retries with an error."`
}

// SplunkHEC is the splunk_hec block: the same limits as the other formats, plus the sourcetype of each source.
type SplunkHEC struct {
	RequestsPerSecond   *float64        `yaml:"requests_per_second,omitempty" doc:"Most requests started per second, retries included, > 0. Requests are spaced evenly. --http-rps overrides."`
	MaxRequestBytes     *int            `yaml:"max_request_bytes,omitempty" doc:"Largest request body in bytes, >= 1; a batch that would grow past it is sent early. --http-max-bytes overrides."`
	MaxRetries          *int            `yaml:"max_retries,omitempty" doc:"Resends of one request after a network error, 408, 429 or 5xx, in [0, 100]. 0 never retries."`
	MaxRetryWaitSeconds *float64        `yaml:"max_retry_wait_seconds,omitempty" doc:"Most seconds one request waits in total between its retries (Retry-After or backoff), >= 0. A wait that would pass it ends the retries with an error."`
	Sourcetypes         *HECSourcetypes `yaml:"sourcetypes,omitempty" doc:"The sourcetype field of each source's HEC events, over the built-in one (the sourcetype the source's Splunk add-on documents).."`
}

// HECSourcetypes names the Splunk sourcetype per source. A source left out keeps the built-in sourcetype.
type HECSourcetypes struct {
	AWS       string `yaml:"aws,omitempty" doc:"Sourcetype of aws events. Built-in: aws:cloudtrail (Splunk Add-on for AWS)."`
	GCP       string `yaml:"gcp,omitempty" doc:"Sourcetype of every gcp event. Built-in: google:gcp:pubsub:audit:<type> by the record's audit log (admin_activity, data_access, system_event, policy_denied; Splunk Add-on for Google Cloud Platform)."`
	Okta      string `yaml:"okta,omitempty" doc:"Sourcetype of okta events. Built-in: OktaIM2:log (Splunk Add-on for Okta Identity Cloud)."`
	GitHub    string `yaml:"github,omitempty" doc:"Sourcetype of github events. Built-in: github:cloud:audit (Splunk Add-on for GitHub)."`
	Workspace string `yaml:"workspace,omitempty" doc:"Sourcetype of every workspace event. Built-in: gws:reports:<application> by the record's applicationName (Splunk Add-on for Google Workspace)."`
}

// BySource maps the configured sourcetypes by source kind (aws.cloudtrail, ...), leaving out the unset ones.
func (h *HECSourcetypes) BySource() map[string]string {
	m := map[string]string{}
	if h == nil {
		return m
	}
	for k, v := range map[string]string{"aws.cloudtrail": h.AWS, "gcp.audit": h.GCP, "okta.system_log": h.Okta,
		"github.audit": h.GitHub, "google.workspace": h.Workspace} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

// Limits returns the limit keys of the block.
func (h *SplunkHEC) Limits() *HTTPLimits {
	if h == nil {
		return nil
	}
	return &HTTPLimits{RequestsPerSecond: h.RequestsPerSecond, MaxRequestBytes: h.MaxRequestBytes, MaxRetries: h.MaxRetries,
		MaxRetryWaitSeconds: h.MaxRetryWaitSeconds}
}

// HECSourcetypes returns the configured sourcetypes, or nil.
func (d *DeliveryHTTP) HECSourcetypes() *HECSourcetypes {
	if d == nil || d.SplunkHEC == nil {
		return nil
	}
	return d.SplunkHEC.Sourcetypes
}

// For returns the block for an --http-format value (raw, splunk-hec or elastic-bulk), or nil when the
// configuration has none.
func (d *DeliveryHTTP) For(format string) *HTTPLimits {
	if d == nil {
		return nil
	}
	switch format {
	case "splunk-hec":
		return d.SplunkHEC.Limits()
	case "elastic-bulk":
		return d.ElasticBulk
	case "raw", "":
		return d.Raw
	}
	return nil
}

// validateDeliveryHTTP checks the delivery.http blocks.
func (v *validator) validateDeliveryHTTP() {
	h := v.c.Delivery.HTTP
	if h == nil {
		return
	}
	v.validateHECSourcetypes()
	for _, b := range []struct {
		key string
		l   *HTTPLimits
	}{{"raw", h.Raw}, {"splunk_hec", h.SplunkHEC.Limits()}, {"elastic_bulk", h.ElasticBulk}} {
		if b.l == nil {
			continue
		}
		p := "delivery.http." + b.key + "."
		if r := b.l.RequestsPerSecond; r != nil && (math.IsNaN(*r) || math.IsInf(*r, 0) || *r <= 0) {
			v.addf(p+"requests_per_second", "must be a finite number > 0, got %v", *r)
		}
		if n := b.l.MaxRequestBytes; n != nil && *n < 1 {
			v.addf(p+"max_request_bytes", "must be >= 1, got %d", *n)
		}
		if n := b.l.MaxRetries; n != nil && (*n < 0 || *n > 100) {
			v.addf(p+"max_retries", "must be within [0, 100], got %d", *n)
		}
		if w := b.l.MaxRetryWaitSeconds; w != nil && (math.IsNaN(*w) || math.IsInf(*w, 0) || *w < 0 || *w > 86400) {
			v.addf(p+"max_retry_wait_seconds", "must be within [0, 86400], got %v", *w)
		}
	}
}

// validateHECSourcetypes checks delivery.http.splunk_hec.sourcetypes: printable, no surrounding space.
func (v *validator) validateHECSourcetypes() {
	st := v.c.Delivery.HTTP.HECSourcetypes()
	if st == nil {
		return
	}
	for k, val := range map[string]string{"aws": st.AWS, "gcp": st.GCP, "okta": st.Okta, "github": st.GitHub, "workspace": st.Workspace} {
		if val != "" && !ValidSourcetype(val) {
			v.addf("delivery.http.splunk_hec.sourcetypes."+k, "%q is not a sourcetype: printable characters only, no leading or trailing space", val)
		}
	}
}

// ValidSourcetype reports whether s can be sent as a Splunk sourcetype: non-empty, printable, no surrounding space.
func ValidSourcetype(s string) bool {
	if s == "" || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
