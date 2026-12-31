package sanity

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	citeRFC5737 = "https://www.rfc-editor.org/rfc/rfc5737"
	citeRFC2606 = "https://www.rfc-editor.org/rfc/rfc2606"
	citeRFC5398 = "https://www.rfc-editor.org/rfc/rfc5398"
	citeReadme  = "https://github.com/LuD1161/SimpleEvents#ground-truth"
)

// identityEmails returns the e-mail addresses r uses to name the person acting or acted on.
func identityEmails(r *Rec) []string {
	var out []string
	add := func(s string) {
		if strings.Contains(s, "@") {
			out = append(out, s)
		}
	}
	switch r.Ev.Source {
	case awsKind:
		add(sanity.Str(r.M, "userIdentity.userName"))
		if a, err := sanity.ParseARN(sanity.Str(r.M, "userIdentity.arn")); err == nil && strings.HasPrefix(a.Resource, "assumed-role/") {
			add(a.Resource[strings.LastIndexByte(a.Resource, '/')+1:])
		}
	case gcpKind:
		add(sanity.Str(r.M, "protoPayload.authenticationInfo.principalEmail"))
	case oktaKind:
		if sanity.Str(r.M, "actor.type") == "User" {
			add(sanity.Str(r.M, "actor.alternateId"))
		}
		for _, t := range sanity.Arr(r.M, "target") {
			if sanity.Str(t, "type") == "User" {
				add(sanity.Str(t, "alternateId"))
			}
		}
	case workspaceKind:
		add(sanity.Str(r.M, "actor.email"))
	}
	return out
}

// ipFields returns the client addresses r records.
func ipFields(r *Rec) map[string]string {
	out := map[string]string{}
	set := func(path string) {
		if s := sanity.Str(r.M, path); s != "" {
			out[path] = s
		}
	}
	switch r.Ev.Source {
	case awsKind:
		set("sourceIPAddress")
	case gcpKind:
		set("protoPayload.requestMetadata.callerIp")
	case oktaKind:
		set("client.ipAddress")
		for i := range sanity.Arr(r.M, "request.ipChain") {
			set(fmt.Sprintf("request.ipChain.%d.ip", i))
		}
	case githubKind:
		set("actor_ip")
	case workspaceKind:
		set("ipAddress")
	}
	return out
}

// walkStrings calls f with every string value in v and the path to it.
func walkStrings(v any, path string, f func(path, s string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			walkStrings(c, path+"."+k, f)
		}
	case []any:
		for i, c := range t {
			walkStrings(c, fmt.Sprintf("%s.%d", path, i), f)
		}
	case string:
		f(path, t)
	}
}

// vendorMailDomains are real domains that synthetic data may still use, because the vendor fixes them: Google
// service accounts and service agents.
var vendorMailDomains = []string{"gserviceaccount.com"}

// defaultVPC is the private range of every AWS account's default VPC (172.31.0.0/16): an EC2 API run draws an
// instance's private address in it, as the capture's instances had, and it names no one.
var defaultVPC = netip.MustParsePrefix("172.31.0.0/16")

// vendorMailAddresses are real addresses the vendor fixes for its own principal: Okta's SystemPrincipal (the
// actor of events Okta itself performs, such as a group rule run) has alternateId system@okta.com. Google's System
// Event entries name system@google.com, Google's own systems acting on a resource (sources/gcp/streams_doc.go).
var vendorMailAddresses = []string{"system@okta.com", "system@google.com"}

func tokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '/' || r == ' ' || r == ',' || r == '"' || r == '=' })
}

// CrossRules are the rules that span sources or look at every value.
func CrossRules() []Rule {
	return []Rule{
		{
			ID: "cross.person_email", Source: "*", Citation: citeReadme,
			Description: "An address at the company domain that names an actor or target (CloudTrail SAML user or session name, GCP principalEmail, Okta User alternateId, Workspace actor.email) is a configured person's address, written the same way in every source; a story event's person is one of them.",
			Event: func(x *Env, r *Rec) []string {
				var out []string
				for _, e := range identityEmails(r) {
					_, d, _ := strings.Cut(e, "@")
					if !strings.EqualFold(d, x.World.Domain) {
						continue
					}
					p, ok := x.Person(e)
					if !ok {
						out = append(out, fmt.Sprintf("%s is not a configured person", e))
					} else if e != p.Email() {
						out = append(out, fmt.Sprintf("%s is written differently from the configured %s", e, p.Email()))
					}
				}
				if ps := r.Ev.Label.Person; ps != "" {
					if _, ok := x.Person(ps); !ok {
						out = append(out, fmt.Sprintf("label person %s is not a configured person", ps))
					}
				}
				return out
			},
		},
		{
			ID: "cross.ip_network", Source: "*", Citation: citeReadme,
			Description: "Every client address (sourceIPAddress, callerIp, client.ipAddress and ipChain, ip, ipAddress) lies in one of the configured networks (people, vpn, carrier, hotels, servers, ci, platform, far_away, unfamiliar).",
			Event: func(x *Env, r *Rec) []string {
				n := x.World.Net
				nets := []netip.Prefix{n.People, n.VPN, n.Carrier, n.Hotels, n.Servers, n.CI, n.Platform, n.FarAway, n.Unfamiliar}
				var out []string
				for f, s := range ipFields(r) {
					ip, err := netip.ParseAddr(s)
					if err != nil {
						continue // service names and documented redactions; the per-source rules check them
					}
					if !slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.IsValid() && p.Contains(ip) }) {
						out = append(out, fmt.Sprintf("%s %s is outside every configured network", f, ip))
					}
				}
				return out
			},
		},
		{
			ID: "cross.time_window", Source: "*", Citation: citeReadme,
			Description: "Every event happens inside the run window [start, end].",
			Event: func(x *Env, r *Rec) []string {
				if x.Start == 0 && x.End == 0 {
					return nil
				}
				if r.Ev.TS < x.Start || r.Ev.TS > x.End {
					return []string{fmt.Sprintf("event time %s is outside the window %s to %s", sanity.ISOUTC(r.Ev.TS), sanity.ISOUTC(x.Start), sanity.ISOUTC(x.End))}
				}
				return nil
			},
		},
		{
			ID: "cross.incident_order", Source: "*", Citation: citeReadme,
			Description: "Within an incident, events delivered on time (not late, not re-delivered) arrive in event-time order, so the story reads forward.",
			Run: func(x *Env, rs []*Rec) []Violation {
				last := map[string]*Rec{}
				var out []Violation
				for _, r := range rs {
					l := r.Ev.Label
					if l.Incident == nil || l.DeliveredLate || l.Duplicate {
						continue
					}
					if p, ok := last[*l.Incident]; ok && r.Ev.TS < p.Ev.TS {
						out = append(out, Violation{Rule: "cross.incident_order", EventID: r.ID, Source: r.Ev.Source,
							Message: fmt.Sprintf("%s: event at %s delivered after %s at %s", *l.Incident, sanity.ISOUTC(r.Ev.TS), p.ID, sanity.ISOUTC(p.Ev.TS))})
					}
					last[*l.Incident] = r
				}
				return out
			},
		},
		{
			ID: "cross.synthetic_values", Source: "*", Citation: citeRFC5737 + " " + citeRFC2606 + " " + citeRFC5398,
			Description: "Every value is synthetic unless real values are allowed: IP addresses in the RFC 5737 / RFC 3849 documentation ranges (a private address in the default VPC's 172.31.0.0/16 under a member named privateIpAddress too), e-mail domains reserved by RFC 2606 (or Google's fixed service-account domains), AWS accounts in ARNs only the configured ones (or aws for managed policies, or the AWS documentation's example accounts), Okta ASNs in the RFC 5398 documentation ranges.",
			Event: func(x *Env, r *Rec) []string {
				if x.AllowRealValues {
					return nil
				}
				var out []string
				walkStrings(r.M, "", func(path, s string) {
					// A four-part engine version (Neptune's 1.4.5.1) parses as an address but is none.
					if ip, err := netip.ParseAddr(s); err == nil && !strings.HasSuffix(path, "ngineVersion") {
						if !sanity.SyntheticIP(ip) && (!defaultVPC.Contains(ip) || !strings.HasSuffix(path, ".privateIpAddress")) {
							out = append(out, fmt.Sprintf("%s: address %s is outside the documentation ranges", path[1:], s))
						}
						return
					}
					if strings.HasPrefix(s, "arn:") {
						if a, err := sanity.ParseARN(s); err == nil && a.Account != "" && a.Account != "aws" && !sanity.SyntheticAccount(a.Account) &&
							!slices.Contains(x.World.AWSAccountIDs, a.Account) {
							out = append(out, fmt.Sprintf("%s: account %s is not a configured account", path[1:], a.Account))
						}
					}
					for _, t := range tokens(s) {
						if sanity.ValidEmail(t) != nil || sanity.SyntheticEmail(t) || slices.Contains(vendorMailAddresses, t) {
							continue
						}
						_, d, _ := strings.Cut(t, "@")
						if !slices.ContainsFunc(vendorMailDomains, func(v string) bool { return d == v || strings.HasSuffix(d, "."+v) }) {
							out = append(out, fmt.Sprintf("%s: address %s is not at a reserved example domain", path[1:], t))
						}
					}
				})
				if r.Ev.Source == oktaKind {
					if n, ok := sanity.Num(r.M, "securityContext.asNumber"); ok {
						if v, err := n.Int64(); err != nil || !sanity.SyntheticASN(v) {
							out = append(out, fmt.Sprintf("securityContext.asNumber %s is not a documentation ASN", n))
						}
					}
				}
				slices.Sort(out)
				return out
			},
		},
	}
}
