package provenance

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Provenance records describe real captures, so they are where a tenant name, an account id or an address
// would most easily slip in. Leaks scans every string value for identifiers that look real. The allowances are
// the placeholders the house rules prescribe (example.com, account 111111111111, documentation address ranges)
// and the public domains of the vendors and datasets the records name.
var (
	leakEmail   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	leakIPv4    = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	leakAccount = regexp.MustCompile(`\b\d{12}\b`)
	leakUUID    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	leakKeyID   = regexp.MustCompile(`\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b`)
	leakToken   = regexp.MustCompile(`[A-Za-z0-9+=_-]{32,}`)
	leakDigit   = regexp.MustCompile(`[0-9]`)
	leakUpper   = regexp.MustCompile(`[A-Z]`)
	leakLower   = regexp.MustCompile(`[a-z]`)
	leakHex     = regexp.MustCompile(`^[0-9a-f]{32,}$`)
	leakHost    = regexp.MustCompile(`(?i)\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|cloud|co|ai|app|us|uk|de|in))\b`)
	leakProject = regexp.MustCompile(`projects/([a-z][a-z0-9-]{4,28}[a-z0-9])`)
)

// allowedAccounts are the placeholder AWS account ids used in documentation and in this repository.
var allowedAccounts = map[string]bool{"111111111111": true, "123456789012": true, "000000000000": true}

// allowedDomains are registrable domains a record may name: the reserved example domains, the vendors whose
// formats are captured, and the public datasets and tools the corpus credits. A tenant subdomain of a vendor
// domain (anything.okta.com) is still refused unless it is an example name.
var allowedDomains = []string{
	"example.com", "example.org", "example.net",
	"amazonaws.com", "amazon.com", "aws.amazon.com",
	"okta.com", "oktapreview.com",
	"google.com", "google.cloud", "googleapis.com", "gserviceaccount.com", "cloud.google.com",
	"github.com", "githubusercontent.com",
	"flaws.cloud", "summitroute.com", "splunk.com", "datadoghq.com",
}

// tenantDomains are vendor domains whose subdomains name a customer's tenant.
var tenantDomains = []string{"okta.com", "oktapreview.com", "okta-emea.com", "slack.com", "atlassian.net"}

// vendorHosts are the vendor's own subdomains of a tenant domain (its documentation and support sites).
var vendorHosts = map[string]bool{"developer": true, "help": true, "support": true, "status": true}

var documentationRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("0.0.0.0/32"),
}

// Leaks returns a description of every real-looking identifier in the string values of a JSON document. A
// document that does not parse is reported as one finding.
func Leaks(b []byte) []string {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return []string{fmt.Sprintf("not JSON: %v", err)}
	}
	var out []string
	walkStrings(v, func(s string) { out = append(out, leaksIn(s)...) })
	sort.Strings(out)
	return dedupe(out)
}

func walkStrings(v any, fn func(string)) {
	switch t := v.(type) {
	case string:
		fn(t)
	case []any:
		for _, e := range t {
			walkStrings(e, fn)
		}
	case map[string]any:
		for k, e := range t {
			fn(k)
			walkStrings(e, fn)
		}
	}
}

func leaksIn(s string) []string {
	var out []string
	for _, m := range leakEmail.FindAllStringSubmatch(s, -1) {
		if !isExampleDomain(strings.ToLower(m[1])) {
			out = append(out, "email "+m[0])
		}
	}
	for _, m := range leakIPv4.FindAllString(s, -1) {
		addr, err := netip.ParseAddr(m)
		if err != nil {
			continue // not an address, such as a four-part version number past 255
		}
		if !inDocumentationRange(addr) {
			out = append(out, "IP address "+m)
		}
	}
	for _, m := range leakAccount.FindAllString(s, -1) {
		if !allowedAccounts[m] {
			out = append(out, "12-digit account id "+m)
		}
	}
	for _, m := range leakUUID.FindAllString(s, -1) {
		out = append(out, "UUID "+m)
	}
	for _, m := range leakKeyID.FindAllString(s, -1) {
		out = append(out, "AWS key or principal id "+m)
	}
	for _, m := range leakToken.FindAllString(s, -1) {
		// Mixed case with digits (base64 and similar) or a long hex run; a lower-case slug such as a record id is not.
		if (leakDigit.MatchString(m) && leakUpper.MatchString(m) && leakLower.MatchString(m)) || leakHex.MatchString(m) {
			out = append(out, "opaque token "+m)
		}
	}
	for _, m := range leakHost.FindAllString(s, -1) {
		if reason := hostLeak(strings.ToLower(m)); reason != "" {
			out = append(out, reason+" "+m)
		}
	}
	for _, m := range leakProject.FindAllStringSubmatch(s, -1) {
		if !strings.Contains(m[1], "example") {
			out = append(out, "GCP project "+m[1])
		}
	}
	return out
}

func isExampleDomain(d string) bool {
	for _, e := range []string{"example.com", "example.org", "example.net"} {
		if d == e || strings.HasSuffix(d, "."+e) {
			return true
		}
	}
	return false
}

func inDocumentationRange(a netip.Addr) bool {
	for _, p := range documentationRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// hostLeak returns why a host name looks real, or "" when it is allowed.
func hostLeak(h string) string {
	for _, t := range tenantDomains {
		if strings.HasSuffix(h, "."+t) {
			sub := strings.TrimSuffix(h, "."+t)
			if !strings.HasPrefix(sub, "example") && !vendorHosts[sub] {
				return "tenant host"
			}
			return ""
		}
	}
	for _, d := range allowedDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return ""
		}
	}
	return "host name"
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
