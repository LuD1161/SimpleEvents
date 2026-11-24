// Package workspace is the Google Workspace audit source (Admin SDK Reports API `admin#reports#activity` records).
//
// Shape follows the Reports API activity resource
// (https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list): `id` (time,
// uniqueQualifier, applicationName, customerId), `actor.email`/`actor.profileId`, `ipAddress`, `etag` and an
// `events` list with typed `name`s. Two applications are used: `login` (sign-in events) and `admin` (directory
// and settings changes made in the admin console).
//
// Records are built with the vendor type google.golang.org/api/admin/reports/v1 Activity (and its nested types),
// then marshalled with the type's own JSON marshalling and decoded into a plain map, so field names and wire
// forms (uniqueQualifier is an int64 sent as a string) come from Google's definitions, not from this package.
package workspace

import (
	"crypto/md5" //nolint:gosec // not security relevant: derives a stable synthetic profile id from an email.
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Kind is the event source id carried in records and labels.
const Kind = "google.workspace"

const profileIDBase = uint64(10_000_000_000_000_000_000) // profileIds are large numeric strings

var loginTypes = []string{"google_password", "google_password", "reauth"}

type source struct{}

func init() { core.Default.Register(source{}) }

func (source) Name() string { return "workspace" }
func (source) Kind() string { return Kind }

// Available: the source needs the workspace section of the configuration.
func (source) Available(w *world.World) bool { return w.HasWorkspace }

type actor struct {
	email, ip string
	attr      core.Attribution
}

func (a actor) profileID() string {
	sum := md5.Sum([]byte(a.email)) //nolint:gosec // see import
	n, _ := strconv.ParseUint(hex.EncodeToString(sum[:])[:12], 16, 64)
	return strconv.FormatUint(profileIDBase+n%10_000_000_000, 10)
}

// person is p acting from a fresh address in networks.people: what scenarios use.
func person(c *core.Ctx, p world.Person) actor {
	return personAt(p, c.IPIn(c.World.Net.People))
}

// baselinePerson is p acting from their address of the day (core.HomeIP): everyday traffic.
func baselinePerson(c *core.Ctx, ts float64, p world.Person) actor {
	return personAt(p, core.HomeIP(c, p, ts))
}

func personAt(p world.Person, ip string) actor {
	return actor{email: p.Email(), ip: ip, attr: core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}}
}

func param(name, value string) *reports.ActivityEventsParameters {
	return &reports.ActivityEventsParameters{Name: name, Value: value}
}

type opts struct {
	write      bool
	scenario   string
	incident   string
	detections []string
}

// plain marshals the vendor type with its own marshaller and decodes it into plain JSON values.
func plain(a *reports.Activity) map[string]any {
	b, err := json.Marshal(a)
	if err != nil {
		panic(fmt.Sprintf("workspace: marshal Activity: %v", err)) // cannot happen: the type holds only plain values
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(fmt.Sprintf("workspace: decode Activity: %v", err))
	}
	return m
}

func ev(c *core.Ctx, ts float64, a actor, app string, events []*reports.ActivityEvents, o opts) core.Ev {
	customerID := c.World.WorkspaceCustomerID
	uq := c.RNG.Int64N(1 << 62)
	act := &reports.Activity{
		Kind: "admin#reports#activity",
		Id: &reports.ActivityId{Time: core.ISO(ts, true), UniqueQualifier: uq, ApplicationName: app,
			CustomerId: customerID},
		Actor:     &reports.ActivityActor{Email: a.email, ProfileId: a.profileID()},
		IpAddress: a.ip, Etag: c.Hex(32), Events: events,
	}
	lo := core.LabelOpts{Scenario: o.scenario, Incident: o.incident, Write: o.write, Attribution: a.attr}
	if o.write {
		lo.Detections = o.detections
	}
	return core.Ev{TS: ts, Source: Kind, Record: plain(act), Account: customerID,
		Label: core.NewLabel(customerID+"/"+strconv.FormatInt(uq, 10), Kind, lo)}
}

func loginEvent(c *core.Ctx, ts float64, a actor, name string, o opts) core.Ev {
	evts := []*reports.ActivityEvents{{Type: "login", Name: name, Parameters: []*reports.ActivityEventsParameters{
		param("login_type", core.Pick(c, loginTypes)), param("sso_type", "google_sso"),
	}}}
	return ev(c, ts, a, "login", evts, o)
}

// Baseline is one everyday activity record, shaped by workspace.baseline in the configuration.
func (source) Baseline(c *core.Ctx, ts float64) core.Ev {
	w := c.World
	e := w.WorkspaceBaseline.Events
	if core.Choose(c, e.Logins, e.AdminChanges) == 0 {
		return loginEvent(c, ts, baselinePerson(c, ts, core.PersonAt(c, ts)), "login_success", opts{})
	}
	// Routine admin-console changes made by the security team.
	var sec []world.Person
	for _, p := range w.ActivePeople {
		if p.Team == "security" {
			sec = append(sec, p)
		}
	}
	admin := baselinePerson(c, ts, core.Pick(c, sec))
	var name, etype string
	var p *reports.ActivityEventsParameters
	switch c.Intn(3) {
	case 0:
		name, etype, p = "CHANGE_APPLICATION_SETTING", "APPLICATION_SETTINGS", param("SERVICE_STATUS", "true")
	case 1:
		name, etype, p = "RENAME_USER", "USER_SETTINGS", param("USER_NAME", core.Pick(c, w.ActivePeople).Email())
	default:
		name, etype, p = "CREATE_GROUP", "GROUP_SETTINGS",
			param("GROUP_NAME", "team-"+core.Pick(c, []string{"alerts", "oncall", "reviews"})+"@"+w.Domain)
	}
	return ev(c, ts, admin, "admin", []*reports.ActivityEvents{{Type: etype, Name: name,
		Parameters: []*reports.ActivityEventsParameters{p}}}, opts{write: true})
}

// Retime keeps id.time consistent.
func (source) Retime(e *core.Ev, ts, _ float64) {
	e.Record.(map[string]any)["id"].(map[string]any)["time"] = core.ISO(ts, true)
}

func (source) Scenarios() []core.Scenario {
	return []core.Scenario{
		{Name: "workspace_offboarded_login", Source: Kind,
			Summary: "An offboarded person signs in to Workspace; same detection name as the AWS offboarded scenario, " +
				"so cross-source joins are testable.",
			Detections: []string{"offboarded_still_active"}, Attack: "T1078.004", Gen: offboardedLogin},
		{Name: "workspace_suspicious_login", Source: Kind,
			Summary:    "A failed sign-in followed by a success from a new IP.",
			Detections: []string{"workspace_suspicious_login"}, Attack: "T1078.004", Gen: suspiciousLogin},
	}
}

func offboardedLogin(c *core.Ctx, ts float64, inc string) []core.Ev {
	return []core.Ev{loginEvent(c, ts, person(c, c.World.Offboarded[0]), "login_success", opts{
		write: true, scenario: "workspace_offboarded_login", incident: inc,
		detections: []string{"offboarded_still_active"}})}
}

// suspiciousLogin is a login failure followed by a success from a new IP: credential stuffing that got in.
func suspiciousLogin(c *core.Ctx, ts float64, inc string) []core.Ev {
	a := person(c, core.Pick(c, c.World.ActivePeople))
	first := loginEvent(c, ts, a, "login_failure", opts{write: true, scenario: "workspace_suspicious_login", incident: inc})
	t2 := ts + c.Uniform(20, 90)
	other := a
	other.ip = c.IPIn(c.World.Net.FarAway) // a different network than the rest of this person's logins
	second := loginEvent(c, t2, other, "login_success", opts{write: true, scenario: "workspace_suspicious_login",
		incident: inc, detections: []string{"workspace_suspicious_login"}})
	return []core.Ev{first, second}
}
