package config

import (
	"strings"
	"testing"
)

// The default file carries one delivery.http block per format; For picks the block of an --http-format value.
func TestDeliveryHTTPDefaultsAndFor(t *testing.T) {
	h := Default().Delivery.HTTP
	if h == nil || h.For("raw") != h.Raw || h.For("") != h.Raw || *h.For("splunk-hec").MaxRequestBytes != 1000000 || h.For("elastic-bulk") != h.ElasticBulk || h.For("bogus") != nil {
		t.Fatalf("delivery.http: %+v", h)
	}
	if *h.SplunkHEC.MaxRequestBytes != 1000000 || *h.ElasticBulk.MaxRequestBytes != 10485760 || *h.Raw.MaxRequestBytes != 1048576 {
		t.Fatal("max_request_bytes defaults")
	}
	var none *DeliveryHTTP
	if none.For("raw") != nil {
		t.Fatal("no delivery.http means no block")
	}
}

// delivery.http and every key in it are optional: a file without them is valid, and a block may set only some keys.
func TestDeliveryHTTPIsOptional(t *testing.T) {
	src := string(defaultYAML)
	i := strings.Index(src, "  # Request limits when --out")
	j := strings.Index(src, "\n# AWS CloudTrail")
	if i < 0 || j < i {
		t.Fatal("default.yaml layout changed")
	}
	if c := mustParse(t, src[:i]+src[j:], Options{}); c.Delivery.HTTP != nil {
		t.Fatal("delivery.http left out must stay nil")
	}
	c := mustParse(t, edit(t, "      max_request_bytes: 1000000   # Splunk Cloud Platform HEC payload limit (1 MB)\n", ""), Options{})
	if c.Delivery.HTTP.HECSourcetypes() != nil || len(c.Delivery.HTTP.HECSourcetypes().BySource()) != 0 {
		t.Fatal("no sourcetypes configured by default: the built-in ones apply")
	}
	if c.Delivery.HTTP.SplunkHEC.MaxRequestBytes != nil || *c.Delivery.HTTP.SplunkHEC.RequestsPerSecond != 10 {
		t.Fatal("a key left out stays unset")
	}
}

func TestDeliveryHTTPValidation(t *testing.T) {
	for _, c := range []struct{ old, new, want string }{
		{"requests_per_second: 10      # our conservative choice; no vendor limit", "requests_per_second: 0", "delivery.http.raw.requests_per_second: must be a finite number > 0, got 0"},
		{"requests_per_second: 10      # our conservative choice; no vendor limit", "requests_per_second: .nan", "delivery.http.raw.requests_per_second: must be a finite number > 0"},
		{"requests_per_second: 10      # our conservative choice; no vendor limit", "requests_per_second: .inf", "delivery.http.raw.requests_per_second: must be a finite number > 0"},
		{"max_request_bytes: 1000000", "max_request_bytes: 0", "delivery.http.splunk_hec.max_request_bytes: must be >= 1, got 0"},
		{"max_request_bytes: 10485760", "max_request_bytes: -5", "delivery.http.elastic_bulk.max_request_bytes: must be >= 1, got -5"},
		{"max_retries: 3               # resends", "max_retries: -1               # resends", "delivery.http.raw.max_retries: must be within [0, 100], got -1"},
		{"max_retry_wait_seconds: 60   # total", "max_retry_wait_seconds: -1   # total", "delivery.http.raw.max_retry_wait_seconds: must be within [0, 86400], got -1"},
		{"max_request_bytes: 1048576", "max_request_bytes: lots", "max_request_bytes"},
		{"    splunk_hec:", "    splunk:", `unknown key "splunk"`},
	} {
		src := edit(t, c.old, c.new)
		if err := parseErr(t, src, Options{}); !strings.Contains(err, c.want) {
			t.Errorf("%s -> %s: %s", c.old, c.new, err)
		}
	}
}

func TestHECSourcetypesConfig(t *testing.T) {
	src := edit(t, "      max_retry_wait_seconds: 60   # as for raw\n    elastic_bulk:", "      max_retry_wait_seconds: 60   # as for raw\n      sourcetypes: {aws: \"my:cloudtrail\", workspace: \"gws:custom\"}\n    elastic_bulk:")
	c := mustParse(t, src, Options{})
	m := c.Delivery.HTTP.HECSourcetypes().BySource()
	if len(m) != 2 || m["aws.cloudtrail"] != "my:cloudtrail" || m["google.workspace"] != "gws:custom" {
		t.Fatalf("%v", m)
	}
	bad := edit(t, "      max_retry_wait_seconds: 60   # as for raw\n    elastic_bulk:", "      max_retry_wait_seconds: 60   # as for raw\n      sourcetypes: {okta: \" x\"}\n    elastic_bulk:")
	if err := parseErr(t, bad, Options{}); !strings.Contains(err, "delivery.http.splunk_hec.sourcetypes.okta") {
		t.Fatal(err)
	}
	unknown := edit(t, "      max_retry_wait_seconds: 60   # as for raw\n    elastic_bulk:", "      max_retry_wait_seconds: 60   # as for raw\n      sourcetypes: {azure: x}\n    elastic_bulk:")
	if err := parseErr(t, unknown, Options{}); !strings.Contains(err, `unknown key "azure"`) {
		t.Fatal(err)
	}
	if ValidSourcetype("") || ValidSourcetype("a\nb") || !ValidSourcetype("aws:cloudtrail") {
		t.Fatal("ValidSourcetype")
	}
}
