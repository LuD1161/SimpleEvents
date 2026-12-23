package okta

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	citeOktaLog     = "https://developer.okta.com/docs/api/openapi/okta-management/management/tag/SystemLog/"
	citeOktaOutcome = "https://developer.okta.com/okta-sdk-java/apidocs/com/okta/sdk/resource/model/LogOutcome.ResultEnum.html"
	citeOktaUsers   = "https://developer.okta.com/docs/api/openapi/okta-management/management/tag/User/"
	citeLookalikes  = "https://github.com/LuD1161/SimpleEvents#lookalikes"
	// citeOktaDevice: the spec's LogDevice ("a device enrolled with passwordless authentication using Okta Verify").
	citeOktaDevice = "https://github.com/okta/okta-management-openapi-spec/blob/master/dist/current/management-minimal.yaml"
	// citeOktaDT: a real policy.evaluate_sign_on capture carrying debugData.dtHash (64 hex digits).
	citeOktaDT = "https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1539"
)

var oktaDTHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// oktaIDPrefix is the id prefix Okta uses per object type: users 00u, application instances 0oa.
var oktaIDPrefix = map[string]string{"User": "00u", "AppInstance": "0oa", "UserGroup": "00g"}

var oktaIDRe = regexp.MustCompile(`^[0-9A-Za-z]{20}$`)

// oktaClientIDRe matches an OIDC client application's registration id (okta.<uuid>), the form a PublicClientApp
// actor carries on a token grant. The same app also has an app-instance id (0oa…), which it keeps elsewhere.
var oktaClientIDRe = regexp.MustCompile(`^okta\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// oktaOutcomes is the documented Outcome.result enum, plus UNANSWERED: the captured records
// (testdata/real/records.json) report an Okta Verify push nobody answered with it, outside the documented enum.
var oktaOutcomes = map[string]bool{"SUCCESS": true, "FAILURE": true, "SKIPPED": true, "ALLOW": true, "DENY": true,
	"CHALLENGE": true, "UNKNOWN": true, "UNANSWERED": true}

// OktaRules are the Okta System Log value rules.
func init() { sanity.Register(Kind, OktaRules) }

func OktaRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "okta.id_prefix", Source: Kind, Citation: citeOktaUsers,
			Description: "Okta object ids are 20 alphanumeric characters with the type's prefix: users (actor and targets of type User) start 00u, application instances 0oa. A PublicClientApp actor carries either that app-instance id or an OIDC client registration id of the form okta.<uuid>, as a token grant does.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				check := func(where string, o map[string]any) {
					typ := sanity.Str(o, "type")
					id := sanity.Str(o, "id")
					if typ == "PublicClientApp" {
						// A client app is referenced by its app-instance id (0oa…) or its OIDC client
						// registration id (okta.<uuid>), the latter as the actor of a token grant.
						if !(oktaIDRe.MatchString(id) && id[:3] == "0oa") && !oktaClientIDRe.MatchString(id) {
							out = append(out, fmt.Sprintf("%s PublicClientApp id %q is not 0oa plus 17 alphanumerics or okta.<uuid>", where, id))
						}
						return
					}
					pfx, ok := oktaIDPrefix[typ]
					if !ok {
						return
					}
					if !oktaIDRe.MatchString(id) || id[:3] != pfx {
						out = append(out, fmt.Sprintf("%s %s id %q is not %s plus 17 alphanumerics", where, typ, id, pfx))
					}
				}
				check("actor", sanity.Obj(r.M, "actor"))
				for i, t := range sanity.Arr(r.M, "target") {
					if o, ok := t.(map[string]any); ok {
						check(fmt.Sprintf("target[%d]", i), o)
					}
				}
				return out
			},
		},
		{
			ID: "okta.uuid", Source: Kind, Citation: citeOktaLog,
			Description: "uuid is a lowercase hyphenated UUID, unique in the run (re-deliveries excepted).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if err := sanity.ValidUUID(sanity.Str(r.M, "uuid")); err != nil {
					return []string{"uuid: " + err.Error()}
				}
				return nil
			},
			Run: func(x *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				return sanity.UniqueBy("okta.uuid", rs, func(r *sanity.Rec) string { return sanity.Str(r.M, "uuid") })
			},
		},
		{
			ID: "okta.outcome", Source: Kind, Citation: citeOktaOutcome,
			Description: "outcome.result is one of SUCCESS, FAILURE, SKIPPED, ALLOW, DENY, CHALLENGE, UNKNOWN, or UNANSWERED (an unanswered push in real captures, outside the documented enum), and a FAILURE, DENY or UNANSWERED carries a reason.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				res := sanity.Str(r.M, "outcome.result")
				if !oktaOutcomes[res] {
					return []string{fmt.Sprintf("outcome.result %q is not in the documented enum", res)}
				}
				if (res == "FAILURE" || res == "DENY" || res == "UNANSWERED") && sanity.Str(r.M, "outcome.reason") == "" {
					return []string{res + " without outcome.reason"}
				}
				return nil
			},
		},
		{
			ID: "okta.security_context_network", Source: Kind, Citation: citeOktaLog + " " + citeLookalikes,
			Description: "securityContext agrees with the configured owner (network_owners) of the sign-in network the client address lies in (people, vpn, carrier, hotels, far_away, unfamiliar): asOrg and isp are the owner, asNumber is in its range, isProxy and domain match. An address in no sign-in network is a violation.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				sc := sanity.Obj(r.M, "securityContext")
				if sc == nil || sanity.Get(r.M, "client.ipAddress") == nil {
					return nil // no client: Okta itself acted (a group rule run), and securityContext is all nulls
				}
				ip, err := netip.ParseAddr(sanity.Str(r.M, "client.ipAddress"))
				if err != nil {
					return []string{fmt.Sprintf("client.ipAddress %q is not an IP", sanity.Str(r.M, "client.ipAddress"))}
				}
				asn, _ := sanity.Num(sc, "asNumber")
				an, aerr := asn.Int64()
				proxy, _ := sanity.Get(sc, "isProxy").(bool)
				var in []string
				var why []string
				for _, name := range cfg.NetworkNames {
					// Each network and what IP intelligence reports for it come from the configuration (network_owners).
					pfx, o := x.World.ByName(name)
					if !pfx.IsValid() || !pfx.Contains(ip) {
						continue
					}
					in = append(in, name)
					var bad []string
					if sanity.Str(sc, "asOrg") != o.Org || sanity.Str(sc, "isp") != o.Org {
						bad = append(bad, fmt.Sprintf("asOrg/isp %q/%q, want %q", sanity.Str(sc, "asOrg"), sanity.Str(sc, "isp"), o.Org))
					}
					if aerr != nil || an < int64(o.ASN) || an >= int64(o.ASN+max(o.ASNs, 1)) {
						bad = append(bad, fmt.Sprintf("asNumber %s outside %d..%d", asn, o.ASN, o.ASN+max(o.ASNs, 1)-1))
					}
					if proxy != o.Proxy {
						bad = append(bad, fmt.Sprintf("isProxy %v, want %v", proxy, o.Proxy))
					}
					if d := sanity.Str(sc, "domain"); d != "" && d != o.Domain {
						bad = append(bad, fmt.Sprintf("domain %q, want %q", d, o.Domain))
					}
					if len(bad) == 0 {
						return nil
					}
					why = append(why, name+": "+strings.Join(bad, ", "))
				}
				if len(in) == 0 {
					return []string{fmt.Sprintf("client address %s is in no configured sign-in network", ip)}
				}
				return []string{fmt.Sprintf("securityContext does not match the owner of the network of %s (%s)", ip, strings.Join(why, "; "))}
			},
		},
		{
			ID: "okta.client_ip_chain", Source: Kind, Citation: citeOktaLog,
			Description: "client.ipAddress equals request.ipChain[0].ip, the address the request reached Okta from.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ip := sanity.Str(r.M, "client.ipAddress")
				if ip == "" {
					return nil
				}
				if first := sanity.Str(r.M, "request.ipChain.0.ip"); first != ip {
					return []string{fmt.Sprintf("client.ipAddress %s but request.ipChain[0].ip %q", ip, first)}
				}
				return nil
			},
		},
		{
			ID: "okta.published", Source: Kind, Citation: citeOktaLog,
			Description: "published is RFC 3339 UTC with milliseconds (yyyy-mm-ddThh:mm:ss.sssZ) and is the event's own time.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				t, err := sanity.RFC3339UTC(sanity.Str(r.M, "published"), 3)
				if err != nil {
					return []string{"published: " + err.Error()}
				}
				if !sanity.Near(t, r.Ev.TS, 0.001) {
					return []string{fmt.Sprintf("published %s is not the event time %.3f", sanity.Str(r.M, "published"), r.Ev.TS)}
				}
				return nil
			},
		},
		{
			ID: "okta.actor_person", Source: Kind, Citation: citeOktaUsers,
			Description: "A User actor or target is a configured person: alternateId is their e-mail and id is their Okta user id, the same person everywhere. Two exceptions: a target that is a test account of okta.lookalikes.test_account_cleanup, with its own stable id, and a target that is a new hire given an offboarded person's recycled address (change.recycled_email), with the new account's own stable id.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				check := func(where string, o map[string]any) {
					if sanity.Str(o, "type") != "User" {
						return
					}
					if alt := sanity.Str(o, "alternateId"); where != "actor" && x.World.Okta != nil && testAccountLogin(x.World, alt) {
						if id := sanity.Str(o, "id"); id != testAccountID(alt) {
							out = append(out, fmt.Sprintf("%s test account %s has id %s, want %s", where, alt, id, testAccountID(alt)))
						}
						return
					}
					p, ok := x.Person(sanity.Str(o, "alternateId"))
					if !ok {
						out = append(out, fmt.Sprintf("%s alternateId %q is not a configured person", where, sanity.Str(o, "alternateId")))
						return
					}
					if id := sanity.Str(o, "id"); id != p.OktaID() && (where == "actor" || !p.Offboarded || !rehired(p, id)) {
						out = append(out, fmt.Sprintf("%s %s has id %s, want %s", where, p.Email(), id, p.OktaID()))
					}
				}
				check("actor", sanity.Obj(r.M, "actor"))
				for i, t := range sanity.Arr(r.M, "target") {
					if o, ok := t.(map[string]any); ok {
						check(fmt.Sprintf("target[%d]", i), o)
					}
				}
				return out
			},
		},
		{
			ID: "okta.deactivate_no_device", Source: Kind, Citation: citeOktaDevice,
			Description: "user.lifecycle.deactivate carries no device object (device null), planted or baseline: LogDevice describes a device enrolled with Okta Verify, and a deactivation is an administrative call.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "eventType") == "user.lifecycle.deactivate" && sanity.Get(r.M, "device") != nil {
					return []string{"user.lifecycle.deactivate carries a device object"}
				}
				return nil
			},
		},
		{
			ID: "okta.dt_hash", Source: Kind, Citation: citeOktaDT,
			Description: "policy.evaluate_sign_on carries debugContext.debugData.dtHash, 64 lowercase hex digits, as a real capture does.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "eventType") != "policy.evaluate_sign_on" {
					return nil
				}
				if h := sanity.Str(r.M, "debugContext.debugData.dtHash"); !oktaDTHashRe.MatchString(h) {
					return []string{fmt.Sprintf("dtHash %q is not 64 lowercase hex digits", h)}
				}
				return nil
			},
		},
	}
}

// rehired reports whether id is the account of one of the new hires given offboarded person p's address
// (change.recycled_email): a new account, so a new id.
func rehired(p sdk.Person, id string) bool {
	for n := 0; n < maxRehires; n++ {
		if id == p.RehireOktaID(n) {
			return true
		}
	}
	return false
}
