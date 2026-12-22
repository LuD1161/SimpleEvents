package apispec

import (
	"net/netip"
	"regexp"
)

// A spec keeps an address or a block of addresses as captured only when no network routes it: a private one
// (RFC 1918, RFC 4193), the unspecified one (0.0.0.0/0, ::/0), a documentation one (RFC 5737, RFC 3849) or a
// benchmarking one (RFC 2544). A VPC's run names its own blocks (10.0.0.0/16) and the open internet in its rules;
// any address of the internet (an Elastic IP, an Amazon-provided IPv6 block) is the capture's and is replaced.
var (
	ipv4Candidate = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)
	ipv6Candidate = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`)
	unrouted      = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
)

// RoutableAddress is the first address in s that a network routes ("" when there is none): one a spec must not
// keep.
func RoutableAddress(s string) string {
	for _, re := range []*regexp.Regexp{ipv4Candidate, ipv6Candidate} {
		for _, loc := range re.FindAllStringIndex(s, -1) {
			m := s[loc[0]:loc[1]]
			if !wordEdge(s, loc[0]-1) || !wordEdge(s, loc[1]) {
				continue // part of a longer word ("AWS::S3::Bucket" holds 3::B) or a longer colon-separated run (a key's fingerprint), not an address
			}
			if a, err := netip.ParseAddr(m); err == nil && routable(a) {
				return m
			}
		}
	}
	return ""
}

func routable(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range unrouted {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// wordEdge is true when s has no letter, digit or colon at i: an address stands on its own there.
func wordEdge(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return true
	}
	c := s[i]
	return (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != ':'
}
