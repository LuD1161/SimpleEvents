package workspace

import (
	"fmt"
	"strings"

	reports "google.golang.org/api/admin/reports/v1"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenario files rendered into Reports API activities. The file plumbing (sources/aws/file.go) binds a file's
// entities and draws its times; it hands each Workspace event here as an sdk.FileCall, in plain values, and this file
// renders it with the builders the Go scenarios and change stories use.

var fileUserActions = map[string]string{"CREATE_USER": "create", "SUSPEND_USER": "disable", "UNSUSPEND_USER": "enable",
	"DELETE_USER": "delete", "RENAME_USER": "rename"}

func init() {
	sdk.RegisterFileRenderer(sdk.FileRenderer{Provider: "workspace", Kind: Kind, Render: FileRecord,
		Renders: func(a string) bool { app, name, _ := strings.Cut(a, "."); return fileRenders(app, name) },
		Account: func(w *sdk.World) string { return w.WorkspaceCustomerID },
		Unseen:  "nothing in the Reports API: the outcome rows say a suspended or deleted account's refused sign-in is not logged"})
}

// fileRenders reports whether FileRecord renders app's event name: every action of the Workspace schema.
func fileRenders(app, name string) bool {
	switch app {
	case "login":
		return name == "login_success" || name == "login_failure"
	case "admin":
		_, ok := fileUserActions[name]
		return ok || name == "CREATE_GROUP" || name == "CHANGE_APPLICATION_SETTING"
	}
	return false
}

// FileRecord renders one Workspace event of a scenario file. A change to a user carries its timeline row in
// Ev.Changes, as UserChange's records do.
func FileRecord(c *sdk.Ctx, ts float64, f sdk.FileCall) (sdk.Ev, error) {
	app, name, _ := strings.Cut(f.Action, ".")
	if !fileRenders(app, name) {
		return sdk.Ev{}, fmt.Errorf("workspace: no file renderer for %s", f.Action)
	}
	o := opts{scenario: f.Scenario, incident: f.Incident, detections: f.Detections}
	if app == "login" {
		if f.User == nil {
			return sdk.Ev{}, fmt.Errorf("workspace: %s names no user", name)
		}
		// a planted sign-in carries its detections as the offboarded-login scenario's does
		o.write, o.attack = len(f.Detections) > 0, len(f.Detections) > 0
		return loginEvent(c, ts, person(c, *f.User), name, o), nil
	}
	var admin sdk.Person
	if f.Actor != nil {
		admin = *f.Actor
	} else {
		admins := c.World.TeamMembers(c.World.Workspace.AdminTeams)
		if len(admins) == 0 {
			admins = c.World.ActivePeople
		}
		admin = sdk.PickFree(c, admins, ts, 0)
	}
	o.write = true
	var etype string
	var ps []*reports.ActivityEventsParameters
	action, isUser := fileUserActions[name]
	switch {
	case isUser:
		if f.User == nil {
			return sdk.Ev{}, fmt.Errorf("workspace: %s names no user", name)
		}
		etype, ps = "USER_SETTINGS", []*reports.ActivityEventsParameters{param("USER_EMAIL", f.User.Email())}
		if name == "RENAME_USER" {
			ps = append(ps, param("NEW_VALUE", renamedHandle(f.User.Handle)+"@"+f.User.Domain))
		}
	case name == "CREATE_GROUP":
		etype, ps = "GROUP_SETTINGS", []*reports.ActivityEventsParameters{param("GROUP_EMAIL", f.Names["group"]+"@"+c.World.Domain)}
	default:
		v := sdk.Pick(c, [][2]string{{"true", "false"}, {"false", "true"}}) // turned off or on, as adminChange draws it
		old, nv := v[0], v[1]
		etype = "APPLICATION_SETTINGS"
		ps = []*reports.ActivityEventsParameters{param("APPLICATION_NAME", f.Values["application"]), param("SETTING_NAME", f.Values["setting"]),
			param("OLD_VALUE", old), param("NEW_VALUE", nv), param("ORG_UNIT_NAME", c.World.Domain)}
	}
	e := ev(c, ts, person(c, admin), "admin", []*reports.ActivityEvents{{Type: etype, Name: name, Parameters: ps}}, o)
	if isUser {
		key := sdk.PersonKey(f.User.Email())
		path := "status"
		if action == "rename" {
			path = "primaryEmail"
		}
		e.Changes = []sdk.Change{{Subject: f.User.Email(), Entity: key, Action: action, SourceAction: name,
			Paths: []sdk.ChangePath{{Path: path, Known: true}}, ActorRaw: admin.Email(), ActorEntity: sdk.PersonKey(admin.Email())}}
	}
	return e, nil
}
