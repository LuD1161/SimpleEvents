package fixtures

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var (
	emailRe   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	ipv4Re    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	arnAcctRe = regexp.MustCompile(`arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12}):`)
	// RFC 5737 documentation ranges: the only IPs a fixture may carry.
	docRanges = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	}
	allowedAccounts = []string{"111111111111", "222222222222"}
	confidences     = []string{"high", "medium", "low", "none"}
	sidecarKeys     = []string{"actor", "confidence", "clickops", "planned_in_code", "actor_is_platform", "write", "detections"}
)

// versionAtLeast reports whether a CloudTrail eventVersion such as "1.10" is 1.08 or later. The parts are
// compared as numbers: "1.10" is later than "1.08", "1.9" is not.
func versionAtLeast(v string, major, minor int) bool {
	a, b, ok := strings.Cut(v, ".")
	if !ok {
		return false
	}
	ma, err1 := strconv.Atoi(a)
	mi, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || (ma == major && mi >= minor)
}

func isDocIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(docRanges, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// walkStrings collects every string value in a decoded JSON document, skipping the userAgent field: browser and
// SDK version numbers there can look like IPs.
func walkStrings(v any, key string, out *[]string, accounts *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			walkStrings(c, k, out, accounts)
		}
	case []any:
		for _, c := range x {
			walkStrings(c, key, out, accounts)
		}
	case string:
		if key == "accountId" || key == "recipientAccountId" {
			*accounts = append(*accounts, x)
		}
		if key != "userAgent" {
			*out = append(*out, x)
		}
	}
}

// checkRecord returns every way one raw record breaks the synthetic-data rules.
func checkRecord(raw []byte) []string {
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		return []string{"does not parse: " + err.Error()}
	}
	var bad []string
	if v, _ := rec["eventVersion"].(string); !versionAtLeast(v, 1, 8) {
		bad = append(bad, fmt.Sprintf("eventVersion %q is older than 1.08", v))
	}
	var strs, accounts []string
	walkStrings(rec, "", &strs, &accounts)
	for _, m := range arnAcctRe.FindAllStringSubmatch(strings.Join(strs, "\n"), -1) {
		accounts = append(accounts, m[1])
	}
	for _, a := range accounts {
		if !slices.Contains(allowedAccounts, a) {
			bad = append(bad, "account "+a+" is not 111111111111 or 222222222222")
		}
	}
	text := strings.Join(strs, "\n")
	if ua, _ := rec["userAgent"].(string); emailRe.MatchString(ua) {
		text += "\n" + ua
	}
	for _, e := range emailRe.FindAllString(text, -1) {
		if !strings.HasSuffix(e, "@example.com") {
			bad = append(bad, "email "+e+" is not @example.com")
		}
	}
	for _, ip := range ipv4Re.FindAllString(text, -1) {
		// 0.0.0.0 is the "any address" in a security-group rule (0.0.0.0/0), not a host.
		if ip != "0.0.0.0" && !isDocIP(ip) {
			bad = append(bad, "IP "+ip+" is outside the RFC 5737 ranges")
		}
	}
	// A service principal is the one legitimate non-IP source: the service DNS name.
	if src, _ := rec["sourceIPAddress"].(string); src == "" {
		bad = append(bad, "sourceIPAddress missing")
	} else if !isDocIP(src) && !strings.HasSuffix(src, ".amazonaws.com") {
		bad = append(bad, "sourceIPAddress "+src+" is neither an RFC 5737 IP nor an amazonaws.com service name")
	}
	return bad
}

func checkSidecar(raw []byte) []string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return []string{"sidecar does not parse: " + err.Error()}
	}
	var bad []string
	for _, k := range sidecarKeys {
		if _, ok := m[k]; !ok {
			bad = append(bad, "sidecar lacks key "+k)
		}
	}
	if c, _ := m["confidence"].(string); !slices.Contains(confidences, c) {
		bad = append(bad, fmt.Sprintf("sidecar confidence %q is not one of %v", c, confidences))
	}
	return bad
}

// Validate checks every fixture in dir: records parse, are eventVersion 1.08 or later, and carry only the
// synthetic accounts, @example.com emails and RFC 5737 IPs; every record has a well-formed sidecar and every
// sidecar has a record. It returns all problems at once.
func Validate(dir string) error {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return fmt.Errorf("list %s: %w", dir, err)
	}
	sort.Strings(names)
	var errs []error
	records := 0
	for _, p := range names {
		base := filepath.Base(p)
		if before, ok := strings.CutSuffix(base, ".expected.json"); ok {
			if _, err := os.Stat(filepath.Join(dir, before+".json")); err != nil {
				errs = append(errs, fmt.Errorf("%s: sidecar has no record", base))
			}
			continue
		}
		records++
		raw, err := os.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, b := range checkRecord(raw) {
			errs = append(errs, fmt.Errorf("%s: %s", base, b))
		}
		side, err := os.ReadFile(strings.TrimSuffix(p, ".json") + ".expected.json")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: no sidecar: %w", base, err))
			continue
		}
		for _, b := range checkSidecar(side) {
			errs = append(errs, fmt.Errorf("%s: %s", base, b))
		}
	}
	if records == 0 {
		errs = append(errs, fmt.Errorf("%s: no fixtures found", dir))
	}
	return errors.Join(errs...)
}

// Verify reports every file in dir that differs from, or is missing against, the freshly generated set: the
// committed fixtures must be exactly what the pinned generator writes, never hand-edited.
func Verify(dir string, fs []Fixture) error {
	var errs []error
	for _, f := range fs {
		for ext, want := range map[string][]byte{".json": f.Record, ".expected.json": f.Sidecar} {
			got, err := os.ReadFile(filepath.Join(dir, f.Name+ext))
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("%s%s: %w", f.Name, ext, err))
			case !bytes.Equal(got, want):
				errs = append(errs, fmt.Errorf("%s%s differs from the generated file", f.Name, ext))
			}
		}
	}
	return errors.Join(errs...)
}
