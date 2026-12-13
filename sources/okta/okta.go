// Package okta is the Okta System Log source: sign-ins, SSO, OAuth token grants, sign-on policy evaluations,
// admin changes and scenarios.
//
// Field names follow Okta's published System Log API reference and the okta/okta-management-openapi-spec
// LogEvent schema (LogEvent, LogActor, LogClient, LogAuthenticationContext, LogSecurityContext, LogOutcome,
// LogTarget, LogTransaction, LogRequest), plus the documented top-level `device` object (Okta System Log API
// reference, "device"). There is no real Okta capture behind this yet, so conformance is documentation-based
// (see corpus/SOURCES.md); records will be checked against real test-account captures when those exist.
// The org comes from the configuration (example.okta.com by default) and every id is derived from the fictional company, never real.
//
// Why plain maps and not okta-sdk-golang's LogEvent: the SDK type has the right JSON names for most fields
// (the spec conformance test in this package checks every emitted name, at every path, against it, and
// decodes every record into it), but it cannot produce the wire form. Every LogEvent field carries
// omitempty, so the explicit nulls real records carry (client.id, device, authenticationContext.
// credentialProvider, authenticationContext.issuer, target detailEntry) cannot be emitted, Published is
// *time.Time (RFC 3339 with nanosecond precision, not Okta's millisecond form), and the SDK does not model
// the top-level `device` object at all. Two more gaps are the SDK lagging the current spec rather than our
// records being wrong: the spec's LogActor carries `detailEntry` where the SDK still has `detail`, and the
// spec's ListLogs example carries `authenticationContext.rootSessionId`, absent from the SDK type. The
// `device` object is example-and-schema backed (the ListLogs example plus the spec's LogDevice schema), not
// part of the LogEvent schema itself. So records are plain maps, and the SDK (github.com/okta/okta-sdk-
// golang/v2, in go.mod for this test only; nothing imports it at run time) is the vendor reference for
// names and types. Real captures are still pending ; until then conformance is documentation-
// based, and the fields we could not confirm from the spec are marked unverified where they appear.
package okta

import (
	"math"
	"slices"
	"strconv"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Kind is the event source id carried in records and labels.
const Kind = "okta.system_log"

const (
	// chromeMac and firefoxWin are the two browsers the fictional company uses; each person keeps theirs.
	chromeMac  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	firefoxWin = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
)

// ua is one row of uas: raw user agent plus the os and os_version the device object reports.
type ua struct{ raw, os, browser, osPlatform, osVersion string }

// scriptUA is an HTTP library rather than a browser, as automated sign-in attempts send; Okta parses no browser
// or operating system from it.
var scriptUA = ua{raw: "python-requests/2.32.3", os: "Unknown", browser: "UNKNOWN"}

var uas = []ua{
	{chromeMac, "Mac OS X", "CHROME", "macOS", "14.6"},
	{firefoxWin, "Windows 10", "FIREFOX", "Windows", "10"},
}

// app is one Okta application instance in the org; ids are synthetic (sdk.OktaID).
var apps = func() map[string][2]string {
	m := map[string][2]string{}
	for _, n := range []string{"AWS IAM Identity Center", "Google Cloud Console", "GitHub Enterprise", "Slack", "Datadog"} {
		m[n] = [2]string{sdk.OktaID("0oa", "app:"+n), n}
	}
	return m
}()

var appList = func() [][2]string {
	out := make([][2]string, 0, len(apps))
	for _, n := range []string{"AWS IAM Identity Center", "Google Cloud Console", "GitHub Enterprise", "Slack", "Datadog"} {
		out = append(out, apps[n])
	}
	return out
}()

var awsApp = apps["AWS IAM Identity Center"]

// admins are the people allowed to change the org: active people of okta.admin_teams.
func admins(w *sdk.World) []sdk.Person { return w.TeamMembers(w.Okta.AdminTeams) }

// nonAdmins are the active people outside okta.admin_teams.
func nonAdmins(w *sdk.World) []sdk.Person {
	var out []sdk.Person
	for _, p := range w.ActivePeople {
		if !slices.Contains(w.Okta.AdminTeams, p.Team) {
			out = append(out, p)
		}
	}
	return out
}

// session is where a person signs in from: a fixed city and browser per person, at home their address of the
// day, and one session id shared by every event of that sign-in session (the spec: future events of a sign-in
// share the externalSessionId). The id doubles as rootSessionId, as in the spec's ListLogs example.
type session struct {
	person    sdk.Person
	ip        string
	city      sdk.Location
	browser   ua
	managed   bool
	sessionID string
	away      bool   // far from home (see away): every event of the session reports a new place and device
	network   string // where a baseline session comes from: sdk.KindHome, KindVPN, KindProxyISP or KindTravel
	owner     string // the configured network the address lies in (cfg.NetworkNames): who owns it
	foreign   bool   // not the person's own device (an outside sign-in attempt): no device object
}

type source struct{}

func init() { sdk.Register(source{}) }

func (source) Name() string { return "okta" }
func (source) Kind() string { return Kind }

// Available: the source needs the okta section of the configuration.
func (source) Available(w *sdk.World) bool { return w.HasOkta }

// home is where the person signs in from in everyday traffic, on their own managed laptop: their address of the
// day (sdk.Whereabouts), which is usually one of their home addresses, sometimes the corporate VPN or a mobile
// carrier, and on a business trip a hotel in another city. The session id is stable per person and UTC day, so
// the everyday events of one person correlate within a day; away sessions mint a fresh address and id per sign-in.
func home(c *sdk.Ctx, p sdk.Person, ts float64) session {
	i := 0
	for j, q := range c.World.People {
		if q.Handle == p.Handle {
			i = j
		}
	}
	day := strconv.FormatInt(int64(math.Floor(ts/86400)), 10)
	wh := sdk.Whereabouts(c, p, ts)
	return session{person: p, ip: wh.IP, city: wh.City, browser: uas[i%len(uas)], network: wh.Kind, owner: sdk.Network(wh.Kind),
		managed: true, sessionID: sdk.OktaID("idx", "session:"+p.Handle+":"+day)}
}

// securityContext is what Okta's IP intelligence says about the session's address: the owner of the configured
// network it lies in (network_owners: AS number, owner, domain, proxy flag). A residential network spreads over
// several AS numbers (asns), picked from the address so one address always reports the same one. Corporate VPN
// egress and some mobile carrier ranges are flagged as proxies in real orgs too, and planted attacks also come
// from those networks (attackers), so neither the proxy flag nor the owner alone tells an attack apart.
func securityContext(w *sdk.World, sess *session) map[string]any {
	name := "people"
	if sess != nil && sess.owner != "" {
		name = sess.owner
	}
	_, o := w.ByName(name)
	asn := int64(o.ASN)
	if sess != nil && o.ASNs > 1 {
		asn += int64(countBytes(sess.ip, '1') % o.ASNs)
	}
	return map[string]any{"asNumber": asn, "asOrg": o.Org, "isp": o.Org, "domain": o.Domain, "isProxy": o.Proxy}
}

// securityContextOf is securityContext for a session, and all nulls for an event no client made (Okta itself
// acting, for example a group rule run): there is no address for IP intelligence to describe.
func securityContextOf(w *sdk.World, sess *session) map[string]any {
	if sess == nil {
		return map[string]any{"asNumber": nil, "asOrg": nil, "isp": nil, "domain": nil, "isProxy": nil}
	}
	return securityContext(w, sess)
}

// away is a sign-in from far from home (at least okta.min_travel_km), on an unmanaged device, from a fresh address
// in network (one of cfg.NetworkNames). Validation guarantees every active person has such a place.
func away(c *sdk.Ctx, p sdk.Person, network string) session {
	far := c.World.FarFrom(p)
	city := p.Home
	if len(far) > 0 {
		city = sdk.Pick(c, far)
	}
	block, _ := c.World.ByName(network)
	return session{person: p, ip: c.IPIn(block), city: city, browser: uas[1], managed: false,
		sessionID: "idx" + lowerB32(c, 21), away: true, owner: network}
}

// attackNetwork picks a network for a planted attack by the weights w (attackers in the configuration).
func attackNetwork(c *sdk.Ctx, w cfg.NetworkWeights) string {
	return cfg.NetworkNames[cfg.ChooseWeighted(c.Float(), w.List()...)]
}

func userActor(p sdk.Person) map[string]any {
	return map[string]any{"id": p.OktaID(), "type": "User", "alternateId": p.Email(), "displayName": p.DisplayName(),
		"detailEntry": nil}
}

func userTarget(p sdk.Person) map[string]any {
	return map[string]any{"id": p.OktaID(), "type": "User", "alternateId": p.Email(), "displayName": p.DisplayName(),
		"detailEntry": nil}
}

func appTarget(app [2]string) map[string]any {
	// alternateId carries the app label per the spec's ListLogs AppInstance example.
	return map[string]any{"id": app[0], "type": "AppInstance", "alternateId": app[1], "displayName": app[1],
		"detailEntry": nil}
}

// opts are the optional inputs of ev; the zero values give an everyday successful event.
type opts struct {
	sess        *session
	deviceless  bool // no device object although a session is known (see deactivate)
	severity    string
	result      string
	reason      any
	write       bool
	provider    string // "" means null: the spec enum has no empty value and its example carries null
	credential  any
	step        int
	scenario    string
	incident    string
	detections  []string
	extraDebug  map[string]any
	issuer      map[string]any // unverified against the spec (token-grant detailEntry.issuer); real captures pending
	attribution *sdk.Attribution
	noise       string // hostile background activity (Label.Noise)
	story       string
	person      string // story events: the email that links the person across sources
	uri         string // debugData requestUri/url; debugData is "not a data contract" per the spec, so these
	// are plausible paths, not verified captures
}

// ev builds one LogEvent and its label. actor is the person who acted, or nil for the Okta system itself.
func ev(c *sdk.Ctx, ts float64, actor *sdk.Person, eventType, message, legacy string, targets []map[string]any, o opts) sdk.Ev {
	req := c.B32(24)
	sess := o.sess
	if sess == nil && actor != nil {
		s := home(c, *actor, ts)
		sess = &s
	}
	var client, device any
	var chain []any
	if sess != nil {
		ct := sess.city
		geo := map[string]any{"city": ct.Name, "state": ct.Region, "country": ct.Country, "postalCode": ct.Postal,
			"geolocation": map[string]any{"lat": ct.Lat, "lon": ct.Lon}}
		client = map[string]any{"userAgent": map[string]any{"rawUserAgent": sess.browser.raw, "os": sess.browser.os,
			"browser": sess.browser.browser}, "zone": "null", "device": "Computer", "id": nil, "ipAddress": sess.ip,
			"geographicalContext": geo}
		chain = []any{map[string]any{"ip": sess.ip, "geographicalContext": geo, "version": "V4", "source": nil}}
		// The device object: shape and values from the spec's ListLogs example and its LogDevice schema.
		// os_platform OSX is the example's value; disk_encryption_type ALL_INTERNAL_VOLUMES is example-backed
		// too, though the spec enum says ALL_INTERNAL_VALUES; the spec is internally inconsistent there.
		dev := map[string]any{"name": nil, "os_platform": sess.browser.osPlatform, "os_version": sess.browser.osVersion,
			"managed": sess.managed, "registered": sess.managed, "device_integrator": nil,
			"disk_encryption_type": "NONE", "screen_lock_type": "NONE", "jailbreak": false,
			"secure_hardware_present": sess.managed, "id": nil}
		if actor != nil {
			dev["name"] = actor.Handle + "-laptop"
			dev["id"] = sdk.OktaID("guo", "device:"+actor.Handle)
		}
		if sess.managed {
			dev["disk_encryption_type"] = "ALL_INTERNAL_VOLUMES"
			dev["screen_lock_type"] = "BIOMETRIC"
		}
		device = dev
		if sess.foreign || o.deviceless {
			device = nil
		}
	} else {
		client = map[string]any{"userAgent": map[string]any{"rawUserAgent": nil, "os": "Unknown", "browser": "UNKNOWN"},
			"zone": "null", "device": "Unknown", "id": nil, "ipAddress": nil, "geographicalContext": nil}
		chain, device = []any{}, nil
	}
	var act any
	if actor != nil {
		act = userActor(*actor)
	} else {
		act = map[string]any{"id": "pfd" + lowerB32(c, 17), "type": "SystemPrincipal", "alternateId": "system@okta.com",
			"displayName": "Okta System", "detailEntry": nil}
	}
	cred := o.credential
	if cred == nil && actor != nil {
		cred = "PASSWORD"
	}
	var provider any
	if o.provider != "" {
		provider = o.provider
	}
	// One session id per sign-in session, doubling as rootSessionId (the spec's example carries the same value
	// in both). A system event belongs to no user session; it carries a fresh request id and null roots.
	extSession := "idx" + lowerB32(c, 21)
	var rootSession any
	if sess != nil {
		extSession, rootSession = sess.sessionID, sess.sessionID
	}
	uri := o.uri
	if uri == "" {
		uri = "/api/v1/authn"
	}
	rec := map[string]any{
		"actor": act, "client": client, "device": device,
		"authenticationContext": map[string]any{"authenticationProvider": provider, "authenticationStep": o.step,
			"credentialProvider": nil, "credentialType": cred,
			"externalSessionId": extSession, "rootSessionId": rootSession, "interface": nil, "issuer": o.issuer},
		"displayMessage": message, "eventType": eventType,
		"outcome":         map[string]any{"result": resultOr(o.result), "reason": o.reason},
		"published":       sdk.ISOMillis(ts),
		"securityContext": securityContextOf(c.World, sess),
		"severity":        sevOr(o.severity),
		"debugContext": map[string]any{"debugData": merge(map[string]any{"requestId": req, "requestUri": uri,
			"threatSuspected": "false", "url": uri}, o.extraDebug)},
		"legacyEventType": legacy,
		"transaction":     map[string]any{"type": "WEB", "id": req, "detail": map[string]any{}},
		"uuid":            c.UUID(), "version": "0",
		"request": map[string]any{"ipChain": chain},
		"target":  targetsAny(targets),
	}
	attr := o.attribution
	if attr == nil {
		if actor != nil {
			attr = &sdk.Attribution{Kind: "person", Value: actor.Email(), Confidence: "high"}
		} else {
			attr = &sdk.Attribution{Kind: "okta_system", Value: "okta", Confidence: "high"}
		}
	}
	lab := sdk.NewLabel(rec["uuid"].(string), Kind, sdk.LabelOpts{
		Scenario: o.scenario, Incident: o.incident, Write: o.write, Attribution: *attr,
		Detections: o.detections, Story: o.story, Person: o.person, Noise: o.noise})
	return sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: c.World.OktaOrg, Region: "global"}
}

// Baseline returns one everyday Okta event for an active person.
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev { return baseline(c, ts) }

// Retime moves e to ts; published follows.
func (source) Retime(e *sdk.Ev, ts, _ float64) {
	e.Record.(map[string]any)["published"] = sdk.ISOMillis(ts)
}

func (source) Scenarios() []sdk.Scenario {
	return append([]sdk.Scenario{
		{Name: "okta_user_deactivated", Source: Kind, Summary: "An admin deactivates an offboarded person and removes " +
			"the AWS app assignment.", Detections: []string{"okta_user_deactivated"}, Class: sdk.ClassNotableChange,
			MaxSpan: sdk.Span(deactivationSpan), Plan: planDeactivated, Gen: scDeactivated},
		{Name: "okta_mfa_factor_reset", Source: Kind, Summary: "An admin resets all MFA factors; the user then enrolls " +
			"a new one from an unfamiliar network on an unmanaged device. The reset carries the detection; the enrolment and sign-in that follow, where that evidence is, are anchors (anchor_for).", Detections: []string{"okta_mfa_factor_reset"},
			Attack: "T1556.006", GenAt: scMFAReset, Class: sdk.ClassAttack,
			Anchors: map[string][]string{"okta_mfa_factor_reset": {"user.mfa.factor.activate", "user.session.start"}}},
		{Name: "okta_admin_role_granted", Source: Kind, Summary: "An admin grants Super Administrator to a non-admin.",
			Detections: []string{"okta_admin_role_granted"}, Attack: "T1098.003", GenAt: scAdminGranted, Class: sdk.ClassAttack},
		{Name: "okta_suspicious_session", Source: Kind, Summary: "A sign-in from a new country through a proxy minutes " +
			"after a normal one (impossible travel).",
			Detections: []string{"okta_impossible_travel", "okta_new_country_login"}, Attack: "T1078.004", GenAt: scSuspicious, Class: sdk.ClassAttack,
			Anchors: map[string][]string{"okta_impossible_travel": {"policy.evaluate_sign_on"}, "okta_new_country_login": {"policy.evaluate_sign_on"}}},
	}, changeScenarios()...)
}

// ---- small helpers the record builder needs

func sevOr(s string) string {
	if s == "" {
		return "INFO"
	}
	return s
}

func resultOr(s string) string {
	if s == "" {
		return "SUCCESS"
	}
	return s
}

func countBytes(s string, b byte) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			n++
		}
	}
	return n
}

func merge(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func targetsAny(ts []map[string]any) []any {
	out := make([]any, len(ts))
	for i, t := range ts {
		out[i] = t
	}
	return out
}

// lowerB32 is B32 in lowercase, the case Okta publishes ids in.
func lowerB32(c *sdk.Ctx, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = "abcdefghijklmnopqrstuvwxyz234567"[c.Intn(32)]
	}
	return string(out)
}
