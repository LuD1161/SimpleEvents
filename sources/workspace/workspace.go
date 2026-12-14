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
	"math/rand/v2"
	"strconv"
	"strings"

	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Kind is the event source id carried in records and labels.
const Kind = "google.workspace"

const profileIDBase = uint64(10_000_000_000_000_000_000) // profileIds are large numeric strings

type source struct{}

func init() { sdk.Register(source{}) }

func (source) Name() string { return "workspace" }
func (source) Kind() string { return Kind }

// Available: the source needs the workspace section of the configuration.
func (source) Available(w *sdk.World) bool { return w.HasWorkspace }

type actor struct {
	email, ip string
	attr      sdk.Attribution
}

func (a actor) profileID() string {
	sum := md5.Sum([]byte(a.email)) //nolint:gosec // see import
	n, _ := strconv.ParseUint(hex.EncodeToString(sum[:])[:12], 16, 64)
	return strconv.FormatUint(profileIDBase+n%10_000_000_000, 10)
}

// person is p acting from a fresh address in networks.people: what scenarios use.
func person(c *sdk.Ctx, p sdk.Person) actor {
	return personAt(p, c.IPIn(c.World.Net.People))
}

// baselinePerson is p acting from their address of the day (sdk.HomeIP): everyday traffic.
func baselinePerson(c *sdk.Ctx, ts float64, p sdk.Person) actor {
	return personAt(p, sdk.HomeIP(c, p, ts))
}

func personAt(p sdk.Person, ip string) actor {
	return actor{email: p.Email(), ip: ip, attr: sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}}
}

func param(name, value string) *reports.ActivityEventsParameters {
	return &reports.ActivityEventsParameters{Name: name, Value: value}
}

type opts struct {
	suspicious bool // login_success only: Google flagged the sign-in as suspicious
	attack     bool // a planted attack's sign-in: a password sign-in
	flagReauth bool // a routine sign-in: workspace.baseline.flagged_reauth applies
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

func ev(c *sdk.Ctx, ts float64, a actor, app string, events []*reports.ActivityEvents, o opts) sdk.Ev {
	customerID := c.World.WorkspaceCustomerID
	uq := c.RNG.Int64N(1 << 62)
	act := &reports.Activity{
		Kind: "admin#reports#activity",
		Id: &reports.ActivityId{Time: sdk.ISOMillis(ts), UniqueQualifier: uq, ApplicationName: app,
			CustomerId: customerID},
		Actor:     &reports.ActivityActor{Email: a.email, ProfileId: a.profileID()},
		IpAddress: a.ip, Etag: c.Hex(32), Events: events,
	}
	lo := sdk.LabelOpts{Scenario: o.scenario, Incident: o.incident, Write: o.write, Attribution: a.attr}
	if o.write {
		lo.Detections = o.detections
	}
	return sdk.Ev{TS: ts, Source: Kind, Record: plain(act), Account: customerID,
		Label: sdk.NewLabel(customerID+"/"+strconv.FormatInt(uq, 10), Kind, lo)}
}

// loginEvent builds a login application record with the parameters the Reports API documents for it
// (developers.google.com/workspace/admin/reports/v1/appendix/activity/login): login_type and
// login_challenge_method on both events, and is_suspicious on login_success only. Google sets is_suspicious when a
// sign-in has unusual characteristics such as an unfamiliar IP address.
func loginEvent(c *sdk.Ctx, ts float64, a actor, name string, o opts) sdk.Ev {
	t := c.World.WorkspaceBaseline.LoginTypes
	lt := "google_password"
	if sdk.Choose(c, t.GooglePassword, t.Reauth) == 1 {
		lt = "reauth"
	}
	if o.attack {
		lt = "google_password" // a stolen password, not a re-authentication of an existing session
	}
	if o.flagReauth && lt == "reauth" && c.Float() < c.World.WorkspaceBaseline.FlaggedReauth {
		o.suspicious = true // Google flags some benign re-authentications too
	}
	methods := []string{"password"}
	if name == "login_success" && lt == "google_password" && !o.attack {
		if m := secondStep(c, a.email); m != "" {
			methods = append(methods, m)
		}
	}
	ps := []*reports.ActivityEventsParameters{
		param("login_type", lt),
		{Name: "login_challenge_method", MultiValue: methods},
	}
	if name == "login_success" {
		// is_suspicious always carries its boolValue, false included, as the login activity reference's sample
		// response shows ({"name": "is_suspicious", "boolValue": false}). The vendor type omits a false bool
		// unless it is forced.
		ps = append(ps, &reports.ActivityEventsParameters{Name: "is_suspicious", BoolValue: o.suspicious,
			ForceSendFields: []string{"BoolValue"}})
	}
	evts := []*reports.ActivityEvents{{Type: "login", Name: name, Parameters: ps}}
	return ev(c, ts, a, "login", evts, o)
}

// secondStep is the 2-Step Verification method of the person with this address, or "" when they are not enrolled
// (workspace.baseline.two_step). Both are fixed per person for the run. A planted attack's sign-in has none: a
// stolen password gets in only where there is no second step.
func secondStep(c *sdk.Ctx, email string) string {
	t := c.World.WorkspaceBaseline.TwoStep
	h := c.Stable("workspace-2sv", email)
	if float64(h%1_000_000)/1_000_000 >= t.Enrolled {
		return ""
	}
	return cfg.TwoStepMethodNames[cfg.ChooseWeighted(float64((h>>20)%1_000_000)/1_000_000, t.Methods.List()...)]
}

// Baseline is one everyday activity record: a planned admin change or lookalike when one is due
// (workspace.events, workspace.lookalikes), otherwise a successful sign-in shaped by workspace.baseline.
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	if e, ok := queue(c).Next(c, ts); ok {
		return e
	}
	return loginEvent(c, ts, baselinePerson(c, ts, sdk.PersonAt(c, ts)), "login_success", opts{flagReauth: true})
}

func queue(c *sdk.Ctx) *cadence.Queue {
	return cadence.For(c, "workspace.cadence", func() *cadence.Queue {
		return cadence.NewQueue("workspace", c.World.Workspace.Schedule, c.World, plan)
	})
}

func plan(w *sdk.World) []cadence.Spec {
	ad := w.Workspace.Events.Admin
	admin := func(name string) func(*rand.Rand, float64, int) *cadence.Seq {
		return func(*rand.Rand, float64, int) *cadence.Seq { return &cadence.Seq{Next: adminChange(name)} }
	}
	m := w.Workspace.Lookalikes.MistypedPassword
	return []cadence.Spec{
		{Kind: "events.admin.change_application_setting", Rate: ad.ChangeApplicationSetting.Rate, Make: admin("CHANGE_APPLICATION_SETTING")},
		{Kind: "events.admin.rename_user", Rate: ad.RenameUser.Rate, Make: admin("RENAME_USER")},
		{Kind: "events.admin.create_group", Rate: ad.CreateGroup.Rate, Make: admin("CREATE_GROUP")},
		{Kind: "lookalikes.mistyped_password", Rate: m.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("mistyped_password", mistypedPassword(cadence.IntIn(r, m.Failures)))}
		}},
	}
}

// appSetting is one admin console setting a routine CHANGE_APPLICATION_SETTING toggles (synthetic values).
type appSetting struct{ app, setting string }

var appSettings = []appSetting{
	{"Drive and Docs", "Allow users to publish files on the web"},
	{"Calendar", "External sharing options for primary calendars"},
	{"Gmail", "Enable automatic forwarding"},
}

// adminChange is a routine admin console change by an admin (workspace.admin_teams). Each event carries the
// parameter names the Reports API documents for it
// (developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings, admin-group-settings,
// admin-application-settings):
//   - RENAME_USER (USER_SETTINGS): USER_EMAIL and NEW_VALUE ("{USER_EMAIL} renamed to {NEW_VALUE}"). A rename
//     changes the primary address; the old one stays as an alias, so later sign-ins under it remain consistent.
//   - CREATE_GROUP (GROUP_SETTINGS): GROUP_EMAIL.
//   - CHANGE_APPLICATION_SETTING (APPLICATION_SETTINGS): APPLICATION_NAME, SETTING_NAME, OLD_VALUE, NEW_VALUE and
//     ORG_UNIT_NAME ("For {APPLICATION_NAME}, {SETTING_NAME} changed from {OLD_VALUE} to {NEW_VALUE}"). The
//     optional APPLICATION_EDITION and GROUP_EMAIL (a group-scoped setting) are left out.
func adminChange(name string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		w := c.World
		pool := w.TeamMembers(w.Workspace.AdminTeams)
		admin := baselinePerson(c, ts, sdk.PickFree(c, pool, ts, 0))
		var etype string
		var ps []*reports.ActivityEventsParameters
		switch name {
		case "CHANGE_APPLICATION_SETTING":
			s := sdk.Pick(c, appSettings)
			v := sdk.Pick(c, [][2]string{{"true", "false"}, {"false", "true"}}) // turned off or on
			old, nv := v[0], v[1]
			etype = "APPLICATION_SETTINGS"
			ps = []*reports.ActivityEventsParameters{param("APPLICATION_NAME", s.app), param("SETTING_NAME", s.setting),
				param("OLD_VALUE", old), param("NEW_VALUE", nv), param("ORG_UNIT_NAME", w.Domain)}
		case "RENAME_USER":
			p := sdk.PickPresent(c, w.ActivePeople, ts)
			etype = "USER_SETTINGS"
			ps = []*reports.ActivityEventsParameters{param("USER_EMAIL", p.Email()),
				param("NEW_VALUE", renamedHandle(p.Handle)+"@"+p.Domain)}
		default:
			etype = "GROUP_SETTINGS"
			ps = []*reports.ActivityEventsParameters{param("GROUP_EMAIL",
				"team-"+sdk.Pick(c, []string{"alerts", "oncall", "reviews"})+"@"+w.Domain)}
		}
		return ev(c, ts, admin, "admin", []*reports.ActivityEvents{{Type: etype, Name: name, Parameters: ps}},
			opts{write: true}), 0, true
	}
}

// renamedHandle is a plausible new username for a rename: "first.last" becomes "f.last"; a handle without a dot
// (or whose first part is one letter) gets a "2" suffix.
func renamedHandle(h string) string {
	if i := strings.IndexByte(h, '.'); i > 1 && i < len(h)-1 {
		return h[:1] + h[i:]
	}
	return h + "2"
}

// mistypedPassword is the lookalike of workspace_suspicious_login (workspace.lookalikes.mistyped_password):
// mistyped passwords, then a success seconds later from the same usual address. The attack succeeds from a new
// address. It follows the clock, not -n, and carries no detections.
func mistypedPassword(fails int) cadence.Next {
	var a actor
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		g := c.World.Workspace.Lookalikes.MistypedPassword.GapSeconds
		if step == 0 {
			a = baselinePerson(c, ts, sdk.PersonFor(c, ts, float64(fails)*g.Max))
		}
		step++
		if step <= fails {
			return loginEvent(c, ts, a, "login_failure", opts{}), cadence.Gap(c, g), false
		}
		return loginEvent(c, ts, a, "login_success", opts{}), 0, true
	}
}

// Retime keeps id.time consistent.
func (source) Retime(e *sdk.Ev, ts, _ float64) {
	e.Record.(map[string]any)["id"].(map[string]any)["time"] = sdk.ISOMillis(ts)
}

func (source) Scenarios() []sdk.Scenario {
	return append([]sdk.Scenario{
		{Name: "workspace_offboarded_login", Source: Kind,
			Summary: "An offboarded person signs in to Workspace; same detection name as the AWS offboarded scenario, " +
				"so cross-source joins are testable.",
			Detections: []string{"offboarded_still_active"}, Attack: "T1078.004", GenAt: offboardedLogin, Class: sdk.ClassAttack},
		{Name: "workspace_suspicious_login", Source: Kind,
			Summary:    "A failed sign-in followed by a success from a new IP.",
			Detections: []string{"workspace_suspicious_login"}, Attack: "T1078.004", GenAt: suspiciousLogin, Class: sdk.ClassAttack},
	}, changeScenarios()...)
}

func offboardedLogin(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	return []sdk.Ev{loginEvent(c, ts, person(c, c.World.Offboarded[0]), "login_success", opts{attack: true,
		write: true, scenario: "workspace_offboarded_login", incident: inc,
		detections: []string{"offboarded_still_active"}})}
}

// suspiciousLogin is a login failure followed by a success from a new IP: credential stuffing that got in.
func suspiciousLogin(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	a := person(c, sdk.PickPresent(c, c.World.ActivePeople, ts))
	first := loginEvent(c, ts, a, "login_failure", opts{attack: true, write: true, scenario: "workspace_suspicious_login", incident: inc})
	t2 := ts + c.Uniform(20, 90)
	other := a
	// A different network than the rest of this person's logins, picked by attackers.sign_in_networks.
	block, _ := c.World.ByName(cfg.NetworkNames[cfg.ChooseWeighted(c.Float(), c.World.Attackers.SignInNetworks.List()...)])
	other.ip = c.IPIn(block)
	second := loginEvent(c, t2, other, "login_success", opts{attack: true, suspicious: true, write: true, scenario: "workspace_suspicious_login",
		incident: inc, detections: []string{"workspace_suspicious_login"}})
	return []sdk.Ev{first, second}
}
