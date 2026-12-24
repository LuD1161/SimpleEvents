package okta

// Typed System Log records. logEvent and its nested types mirror the LogEvent model of Okta's Management API
// (okta-management-openapi-spec: LogEvent, LogActor, LogClient, LogDevice, LogAuthenticationContext, LogOutcome,
// LogSecurityContext, LogDebugContext, LogTransaction, LogRequest, LogIpAddress, LogTarget) and of okta-sdk-golang,
// field for field and with the same JSON names. ADR-0003 records why they are this package's own structs and not
// the SDK's, and lists where they differ from it.
//
// The json tags name each field's key on the wire and document the shape; the structs are never passed to
// encoding/json themselves. core.Ev.Record must hold plain JSON values (maps, not structs: see
// coretest.CheckPlainJSON), and other packages read records as map[string]any, so record() lowers an event to the
// map the source emits. Every key is always present, as in Okta's own records: a nil pointer is a key whose value
// is JSON null (no device object, no address for a system event), and a field of type null is a key that is always
// null here (authenticationContext.interface). The shape test (record_test.go) checks the tags
// and Go types against what the source emits, and decodes every emitted record through the SDK's LogEvent.

// null is a key whose value is always JSON null.
type null struct{}

// logEvent is one System Log event.
type logEvent struct {
	Actor                 logActor           `json:"actor"`
	Client                logClient          `json:"client"`
	Device                *logDevice         `json:"device"` // nil: not a device enrolled with Okta Verify, or no client
	AuthenticationContext logAuthContext     `json:"authenticationContext"`
	DisplayMessage        string             `json:"displayMessage"`
	EventType             string             `json:"eventType"`
	Outcome               logOutcome         `json:"outcome"`
	Published             string             `json:"published"` // ISO 8601 with milliseconds, as Okta sends it
	SecurityContext       logSecurityContext `json:"securityContext"`
	Severity              string             `json:"severity"`
	DebugContext          logDebugContext    `json:"debugContext"`
	LegacyEventType       *string            `json:"legacyEventType"` // nil: null, as on the push and unanswered-factor records of the capture
	Transaction           logTransaction     `json:"transaction"`
	UUID                  string             `json:"uuid"`
	Version               string             `json:"version"`
	Request               logRequest         `json:"request"`
	Target                []logTarget        `json:"target"`
}

// logActor is who acted: a person, an app, or Okta itself.
type logActor struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	AlternateID string         `json:"alternateId"`
	DisplayName string         `json:"displayName"`
	DetailEntry map[string]any `json:"detailEntry"` // the spec's name (okta-sdk-golang v2 calls it detail); nil is JSON null, an object on a token grant
}

// logUserAgent is client.userAgent. rawUserAgent is null when no client made the event.
type logUserAgent struct {
	RawUserAgent *string `json:"rawUserAgent"`
	OS           string  `json:"os"`
	Browser      string  `json:"browser"`
}

type logGeolocation struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

// logGeo is a geographicalContext.
type logGeo struct {
	City        string         `json:"city"`
	State       string         `json:"state"`
	Country     string         `json:"country"`
	PostalCode  string         `json:"postalCode"`
	Geolocation logGeolocation `json:"geolocation"`
}

// logClient is the client that made the request. UserAgent, Zone and Device are nil (JSON null) on an event no
// client made: an API-token action such as a role grant through the API, as the captured records show.
type logClient struct {
	UserAgent           *logUserAgent `json:"userAgent"`
	Zone                *string       `json:"zone"`
	Device              *string       `json:"device"`
	ID                  *string       `json:"id"` // nil is JSON null; a string (the app's id) on an OAuth token grant
	IPAddress           *string       `json:"ipAddress"`
	GeographicalContext *logGeo       `json:"geographicalContext"`
}

// logDevice is the top-level device object (the spec's LogDevice). Its keys are snake_case, as the spec has them.
type logDevice struct {
	Name                  *string `json:"name"`
	OSPlatform            string  `json:"os_platform"`
	OSVersion             string  `json:"os_version"`
	Managed               bool    `json:"managed"`
	Registered            bool    `json:"registered"`
	DeviceIntegrator      null    `json:"device_integrator"`
	DiskEncryptionType    string  `json:"disk_encryption_type"`
	ScreenLockType        string  `json:"screen_lock_type"`
	Jailbreak             bool    `json:"jailbreak"`
	SecureHardwarePresent bool    `json:"secure_hardware_present"`
	ID                    *string `json:"id"`
}

// logIssuer is authenticationContext.issuer.
type logIssuer struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// logAuthContext is authenticationContext. rootSessionId is in the spec's ListLogs example, not in its schema.
type logAuthContext struct {
	AuthenticationProvider *string    `json:"authenticationProvider"`
	AuthenticationStep     int        `json:"authenticationStep"`
	CredentialProvider     *string    `json:"credentialProvider"` // set on factor verifications (auth_via_mfa), as captured
	CredentialType         *string    `json:"credentialType"`
	ExternalSessionID      string     `json:"externalSessionId"`
	RootSessionID          *string    `json:"rootSessionId"`
	Interface              null       `json:"interface"`
	Issuer                 *logIssuer `json:"issuer"`
}

type logOutcome struct {
	Result string  `json:"result"`
	Reason *string `json:"reason"`
}

// logSecurityContext is what Okta's IP intelligence says about the client address; all null without one.
type logSecurityContext struct {
	AsNumber *int64  `json:"asNumber"`
	AsOrg    *string `json:"asOrg"`
	ISP      *string `json:"isp"`
	Domain   *string `json:"domain"`
	IsProxy  *bool   `json:"isProxy"`
}

// logDebugContext holds debugData, which the spec calls a debugging aid and not a data contract: its keys differ per
// event type, so it stays a map.
type logDebugContext struct {
	DebugData map[string]any `json:"debugData"`
}

type logTransaction struct {
	Type   *string        `json:"type"` // nil is JSON null, as on an API-token event that no browser transaction carried
	ID     string         `json:"id"`
	Detail map[string]any `json:"detail"` // always an empty object here
}

type logIPAddress struct {
	IP                  string `json:"ip"`
	GeographicalContext logGeo `json:"geographicalContext"`
	Version             string `json:"version"`
	Source              null   `json:"source"`
}

type logRequest struct {
	IPChain []logIPAddress `json:"ipChain"` // empty, not null, when no client made the event
}

// logTarget is one entity the event acted on.
type logTarget struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	AlternateID string         `json:"alternateId"`
	DisplayName string         `json:"displayName"`
	DetailEntry map[string]any `json:"detailEntry"` // nil is JSON null
}

func ptr[T any](v T) *T { return &v }

// orNull is *p, or nil (JSON null) when p is nil.
func orNull[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

// mapOrNull is m, or nil (JSON null) when m is nil, so a nil map lowers to a null value and not an empty object.
func mapOrNull(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

func (g *logGeo) record() map[string]any {
	return map[string]any{"city": g.City, "state": g.State, "country": g.Country, "postalCode": g.PostalCode,
		"geolocation": map[string]any{"lat": g.Geolocation.Lat, "lon": g.Geolocation.Lon}}
}

func (t *logTarget) record() map[string]any {
	m := map[string]any{"id": t.ID, "type": t.Type, "alternateId": t.AlternateID, "displayName": t.DisplayName,
		"detailEntry": nil}
	if t.DetailEntry != nil {
		m["detailEntry"] = t.DetailEntry
	}
	return m
}

// record is the event as the source emits it. An event made with an API token rather than a browser (an admin
// granting a role through the API, say) carries no client: its logClient is the zero value, so userAgent, device,
// zone, address, geographicalContext and transaction.type come out null, as the captured role grant records show.
func (e *logEvent) record() map[string]any {
	a := e.Actor
	cl := e.Client
	var geo any
	if cl.GeographicalContext != nil {
		geo = cl.GeographicalContext.record()
	}
	var device any
	if d := e.Device; d != nil {
		device = map[string]any{"name": orNull(d.Name), "os_platform": d.OSPlatform, "os_version": d.OSVersion,
			"managed": d.Managed, "registered": d.Registered, "device_integrator": nil,
			"disk_encryption_type": d.DiskEncryptionType, "screen_lock_type": d.ScreenLockType, "jailbreak": d.Jailbreak,
			"secure_hardware_present": d.SecureHardwarePresent, "id": orNull(d.ID)}
	}
	ac := e.AuthenticationContext
	var issuer any
	if ac.Issuer != nil {
		issuer = map[string]any{"id": ac.Issuer.ID, "type": ac.Issuer.Type}
	}
	sc := e.SecurityContext
	chain := make([]any, len(e.Request.IPChain))
	for i, h := range e.Request.IPChain {
		hg := geo
		if cl.GeographicalContext == nil || h.GeographicalContext != *cl.GeographicalContext {
			hg = h.GeographicalContext.record()
		} // else the client's own address: one map serves both, as one lookup describes both
		chain[i] = map[string]any{"ip": h.IP, "geographicalContext": hg, "version": h.Version, "source": nil}
	}
	targets := make([]any, len(e.Target))
	for i := range e.Target {
		targets[i] = e.Target[i].record()
	}
	var userAgent any
	if ua := cl.UserAgent; ua != nil {
		userAgent = map[string]any{"rawUserAgent": orNull(ua.RawUserAgent), "os": ua.OS, "browser": ua.Browser}
	}
	client := map[string]any{"userAgent": userAgent, "zone": orNull(cl.Zone), "device": orNull(cl.Device),
		"id": orNull(cl.ID), "ipAddress": orNull(cl.IPAddress), "geographicalContext": geo}
	return map[string]any{
		"actor": map[string]any{"id": a.ID, "type": a.Type, "alternateId": a.AlternateID, "displayName": a.DisplayName,
			"detailEntry": mapOrNull(a.DetailEntry)},
		"client": client,
		"device": device,
		"authenticationContext": map[string]any{"authenticationProvider": orNull(ac.AuthenticationProvider),
			"authenticationStep": ac.AuthenticationStep, "credentialProvider": orNull(ac.CredentialProvider), "credentialType": orNull(ac.CredentialType),
			"externalSessionId": ac.ExternalSessionID, "rootSessionId": orNull(ac.RootSessionID), "interface": nil,
			"issuer": issuer},
		"displayMessage": e.DisplayMessage, "eventType": e.EventType,
		"outcome":   map[string]any{"result": e.Outcome.Result, "reason": orNull(e.Outcome.Reason)},
		"published": e.Published,
		"securityContext": map[string]any{"asNumber": orNull(sc.AsNumber), "asOrg": orNull(sc.AsOrg), "isp": orNull(sc.ISP),
			"domain": orNull(sc.Domain), "isProxy": orNull(sc.IsProxy)},
		"severity":        e.Severity,
		"debugContext":    map[string]any{"debugData": e.DebugContext.DebugData},
		"legacyEventType": orNull(e.LegacyEventType),
		"transaction":     map[string]any{"type": orNull(e.Transaction.Type), "id": e.Transaction.ID, "detail": e.Transaction.Detail},
		"uuid":            e.UUID, "version": e.Version,
		"request": map[string]any{"ipChain": chain},
		"target":  targets,
	}
}
