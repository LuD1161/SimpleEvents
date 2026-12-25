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
// Why this package's own structs and not okta-sdk-golang's LogEvent (ADR-0003): the SDK type has the right JSON
// names for most fields, but it cannot produce the wire form. Every LogEvent field carries omitempty, so the
// explicit nulls real records carry (client.id, device, authenticationContext.credentialProvider,
// authenticationContext.issuer, target detailEntry) cannot be emitted, Published is *time.Time (RFC 3339 with
// nanosecond precision, not Okta's millisecond form), and the SDK does not model the top-level `device` object at
// all. Two more gaps are the SDK lagging the current spec rather than our records being wrong: the spec's LogActor
// carries `detailEntry` where the SDK still has `detail`, and the spec's ListLogs example carries
// `authenticationContext.rootSessionId`, absent from the SDK type. The `device` object is example-and-schema backed
// (the ListLogs example plus the spec's LogDevice schema), not part of the LogEvent schema itself. So records are
// built as structs that mirror LogEvent (record.go) and lowered to plain maps, and the SDK
// (github.com/okta/okta-sdk-golang/v2, in go.mod for tests only; nothing imports it at run time) is the vendor
// reference: record_test.go compares the structs' JSON tags with it and decodes every emitted record into it with
// unknown fields rejected. Evidence level: shape from the vendor SDK model, not yet checked against a real tenant;
// the fields we could not confirm from the spec are marked unverified where they appear.
package okta

import (
	"math"
	"slices"
	"strconv"
	"time"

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

// ua is one row of uas: raw user agent plus the os and os_version the device object reports. device is
// client.device; "" is Computer.
type ua struct{ raw, os, browser, osPlatform, osVersion, device string }

// scriptUA is an HTTP library rather than a browser, as automated sign-in attempts send; Okta parses no browser
// or operating system from it.
var scriptUA = ua{raw: "python-requests/2.32.3", os: "Unknown", browser: "UNKNOWN"}

var uas = []ua{
	{chromeMac, "Mac OS X", "CHROME", "macOS", "14.6", ""},
	{firefoxWin, "Windows 10", "FIREFOX", "Windows", "10", ""},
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
func securityContext(w *sdk.World, sess *session) logSecurityContext {
	name := "people"
	if sess != nil && sess.owner != "" {
		name = sess.owner
	}
	_, o := w.ByName(name)
	asn := int64(o.ASN)
	if sess != nil && o.ASNs > 1 {
		asn += int64(countBytes(sess.ip, '1') % o.ASNs)
	}
	return logSecurityContext{AsNumber: &asn, AsOrg: &o.Org, ISP: &o.Org, Domain: &o.Domain, IsProxy: &o.Proxy}
}

// securityContextOf is securityContext for a session, and all nulls for an event no client made (Okta itself
// acting, for example a group rule run): there is no address for IP intelligence to describe.
func securityContextOf(w *sdk.World, sess *session) logSecurityContext {
	if sess == nil {
		return logSecurityContext{}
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

func userActor(p sdk.Person) logActor {
	return logActor{ID: p.OktaID(), Type: "User", AlternateID: p.Email(), DisplayName: p.DisplayName()}
}

func userTarget(p sdk.Person) logTarget {
	return logTarget{ID: p.OktaID(), Type: "User", AlternateID: p.Email(), DisplayName: p.DisplayName()}
}

func appTarget(app [2]string) logTarget {
	// alternateId carries the app label per the spec's ListLogs AppInstance example.
	return logTarget{ID: app[0], Type: "AppInstance", AlternateID: app[1], DisplayName: app[1]}
}

// password is the credentialType of a person's sign-in session.
var password = "PASSWORD"

// opts are the optional inputs of ev; the zero values give an everyday successful event.
type opts struct {
	sess       *session
	deviceless bool // no device object although a session is known (see deactivate)
	severity   string
	result     string
	reason     string // "" means null
	write      bool
	apiOrigin  bool // made with an API token, not a browser: null client, device, network/security context and
	// transaction.type, and no requestId/requestUri/url/threatSuspected debugData (as captured on role grants)
	provider     string // "" means null: the spec enum has no empty value and its example carries null
	credential   string // "" means PASSWORD when a person acts, null when Okta itself does
	noCredential bool   // credentialType null although a person acts (factor verifications and pushes, as captured)
	credProvider string // authenticationContext.credentialProvider; "" means null
	noThreat     bool   // debugData without threatSuspected, which the captured factor and push records lack
	step         int
	scenario     string
	incident     string
	detections   []string
	extraDebug   map[string]any
	issuer       *logIssuer // authenticationContext.issuer; set on a token grant (real captures show null here: a realismKnown gap)
	actor        *logActor  // an actor that is no configured person (an API service app); nil: the person, or Okta
	clientID     *string    // client.id; nil means null, a string (the app's id) on an OAuth token grant
	attribution  *sdk.Attribution
	noise        string // hostile background activity (Label.Noise)
	story        string
	person       string // story events: the email that links the person across sources
	uri          string // debugData requestUri/url; debugData is "not a data contract" per the spec, so these
	// are plausible paths, not verified captures
}

// ev builds one LogEvent and its label. actor is the person who acted, or nil for the Okta system itself (or the
// app in o.actor). Random draws happen in a fixed order (request id, the session, the system actor's id, the
// session id, the uuid), so a seed gives the same event every time.
func ev(c *sdk.Ctx, ts float64, actor *sdk.Person, eventType, message, legacy string, targets []logTarget, o opts) sdk.Ev {
	req := c.B32(24)
	sess := o.sess
	if sess == nil && actor != nil {
		s := home(c, *actor, ts)
		sess = &s
	}
	e := logEvent{DisplayMessage: message, EventType: eventType, Published: sdk.ISOMillis(ts),
		Outcome: logOutcome{Result: resultOr(o.result)}, Severity: sevOr(o.severity),
		Transaction: logTransaction{Type: ptr("WEB"), ID: req, Detail: map[string]any{}}, Version: "0", Target: targets}
	if legacy != "" {
		e.LegacyEventType = &legacy
	}
	switch {
	case o.apiOrigin:
		// Made with an API token: no client at all. The zero-value logClient makes userAgent, device, zone,
		// address and geographicalContext null in the record; the session still stands behind the event, so its
		// external/root session ids below are kept. The transaction is the API call, not a browser one: null
		// type, id "unknown".
		e.Client = logClient{}
		e.Transaction.Type, e.Transaction.ID = nil, "unknown"
	case sess != nil:
		ct := sess.city
		geo := logGeo{City: ct.Name, State: ct.Region, Country: ct.Country, PostalCode: ct.Postal,
			Geolocation: logGeolocation{Lat: ct.Lat, Lon: ct.Lon}}
		e.Client = logClient{UserAgent: &logUserAgent{RawUserAgent: &sess.browser.raw, OS: sess.browser.os,
			Browser: sess.browser.browser}, Zone: ptr("null"), Device: ptr(deviceOr(sess.browser.device)), IPAddress: &sess.ip, GeographicalContext: &geo}
		e.Request.IPChain = []logIPAddress{{IP: sess.ip, GeographicalContext: geo, Version: "V4"}}
		// The device object: shape and values from the spec's ListLogs example and its LogDevice schema.
		// The example's os_platform is OSX, while this source sends macOS and Windows: unverified until a real
		// capture. disk_encryption_type ALL_INTERNAL_VOLUMES is example-backed, though the spec enum says
		// ALL_INTERNAL_VALUES; the spec is internally inconsistent there.
		dev := logDevice{OSPlatform: sess.browser.osPlatform, OSVersion: sess.browser.osVersion,
			Managed: sess.managed, Registered: sess.managed, DiskEncryptionType: "NONE", ScreenLockType: "NONE",
			SecureHardwarePresent: sess.managed}
		if actor != nil {
			dev.Name = ptr(actor.Handle + "-laptop")
			dev.ID = ptr(sdk.OktaID("guo", "device:"+actor.Handle))
		}
		if sess.managed {
			dev.DiskEncryptionType = "ALL_INTERNAL_VOLUMES"
			dev.ScreenLockType = "BIOMETRIC"
		}
		if !sess.foreign && !o.deviceless {
			e.Device = &dev
		}
	default:
		e.Client = logClient{UserAgent: &logUserAgent{OS: "Unknown", Browser: "UNKNOWN"}, Zone: ptr("null"), Device: ptr("Unknown")}
	}
	if o.clientID != nil {
		e.Client.ID = o.clientID
	}
	if actor != nil {
		e.Actor = userActor(*actor)
	} else {
		// Drawn even when o.actor replaces it, so the draws after it do not move.
		e.Actor = logActor{ID: "pfd" + lowerB32(c, 17), Type: "SystemPrincipal", AlternateID: "system@okta.com",
			DisplayName: "Okta System"}
	}
	if o.actor != nil {
		e.Actor = *o.actor
	}
	ac := logAuthContext{AuthenticationStep: o.step, Issuer: o.issuer}
	switch {
	case o.apiOrigin, o.noCredential: // an API token carries no credential
	case o.credential != "":
		ac.CredentialType = ptr(o.credential)
	case actor != nil:
		ac.CredentialType = &password
	}
	if o.credProvider != "" {
		ac.CredentialProvider = ptr(o.credProvider)
	}
	if !o.apiOrigin && o.provider != "" {
		ac.AuthenticationProvider = ptr(o.provider)
	}
	if o.reason != "" {
		e.Outcome.Reason = ptr(o.reason)
	}
	// One session id per sign-in session, doubling as rootSessionId (the spec's example carries the same value
	// in both). A system event belongs to no user session; it carries a fresh request id and null roots.
	ac.ExternalSessionID = "idx" + lowerB32(c, 21)
	if sess != nil {
		ac.ExternalSessionID, ac.RootSessionID = sess.sessionID, &sess.sessionID
	}
	e.AuthenticationContext = ac
	scSess := sess
	if o.apiOrigin {
		scSess = nil // no address for IP intelligence to describe
	}
	e.SecurityContext = securityContextOf(c.World, scSess)
	base := map[string]any{}
	if !o.apiOrigin {
		uri := o.uri
		if uri == "" {
			uri = "/api/v1/authn"
		}
		base = map[string]any{"requestId": req, "requestUri": uri, "threatSuspected": "false", "url": uri}
		if o.noThreat {
			delete(base, "threatSuspected")
		}
	}
	e.DebugContext.DebugData = merge(base, o.extraDebug)
	e.UUID = c.UUID()
	attr := o.attribution
	if attr == nil {
		if actor != nil {
			attr = &sdk.Attribution{Kind: "person", Value: actor.Email(), Confidence: "high"}
		} else {
			attr = &sdk.Attribution{Kind: "okta_system", Value: "okta", Confidence: "high"}
		}
	}
	lab := sdk.NewLabel(e.UUID, Kind, sdk.LabelOpts{
		Scenario: o.scenario, Incident: o.incident, Write: o.write, Attribution: *attr,
		Detections: o.detections, Story: o.story, Person: o.person, Noise: o.noise})
	return sdk.Ev{TS: ts, Source: Kind, Record: e.record(), Label: lab, Account: c.World.OktaOrg, Region: "global"}
}

// Baseline returns one everyday Okta event for an active person.
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev { return baseline(c, ts) }

// Retime moves e to ts; published follows, and so does the challenge time of a factor verification.
func (source) Retime(e *sdk.Ev, ts, delta float64) {
	m := e.Record.(map[string]any)
	m["published"] = sdk.ISOMillis(ts)
	dc, _ := m["debugContext"].(map[string]any)
	dbg, _ := dc["debugData"].(map[string]any)
	if v, ok := dbg["authenticatorMethodChallengeTime"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			dbg["authenticatorMethodChallengeTime"] = sdk.ISOMillis(float64(t.UnixMilli())/1000 + delta)
		}
	}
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
		{Name: mfaFatigueName, Source: Kind, Summary: "An attacker who has a person's password floods them with Okta " +
			"Verify pushes from an unfamiliar network; after a run of denied and unanswered pushes the person approves one " +
			"from their phone at home, the attacker signs in and enrols a factor of their own. The approval carries the " +
			"detection; the pushes, the other verifications and the sign-ins are anchors (anchor_for).",
			Detections: []string{mfaFatigueName}, Attack: "T1621", Class: sdk.ClassAttack,
			Anchors: map[string][]string{mfaFatigueName: {"system.push.send_factor_verify_push",
				"user.authentication.auth_via_mfa", "user.session.start"}},
			MaxSpan: func(w *sdk.World) float64 { return w.Okta.ScenarioSettings().MFAFatigue.MaxSpan() },
			Gen:     scMFAFatigue},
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

func deviceOr(s string) string {
	if s == "" {
		return "Computer"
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

// lowerB32 is B32 in lowercase, the case Okta publishes ids in.
func lowerB32(c *sdk.Ctx, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = "abcdefghijklmnopqrstuvwxyz234567"[c.Intn(32)]
	}
	return string(out)
}
