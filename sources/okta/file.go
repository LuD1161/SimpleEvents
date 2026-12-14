package okta

import (
	"fmt"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Scenario files rendered into System Log records. The file plumbing (sources/aws/file.go) binds a file's entities
// and draws its times; it hands each Okta event here as an sdk.FileCall, in plain values, and this file renders it
// through the same builders the Go scenarios and stories use, so a file's records have their shapes.

func init() {
	sdk.RegisterFileRenderer(sdk.FileRenderer{Provider: "okta", Kind: Kind, Renders: func(a string) bool { return fileTypes[a] },
		Render: FileRecord, Account: func(w *sdk.World) string { return w.OktaOrg },
		Unseen: "nothing in the Okta System Log: the outcome rows say a dead account's refused sign-in is not logged",
		Leaves: map[string]bool{"user.lifecycle.deactivate": true},
		OwnLeave: func(p *sdk.Planner, m sdk.Person, at float64, accept func() bool) error {
			_, err := OwnDeactivation(p, []sdk.Person{m}, at, func(sdk.Person) bool { return accept() })
			return err
		}})
}

// fileTypes are the event types FileRecord renders: every action of the Okta schema.
var fileTypes = map[string]bool{
	"user.session.start": true, "user.session.end": true, "user.authentication.sso": true, "policy.evaluate_sign_on": true,
	"user.mfa.factor.reset_all": true, "user.mfa.factor.activate": true, "user.lifecycle.create": true,
	"user.lifecycle.activate": true, "user.lifecycle.deactivate": true, "user.lifecycle.delete.initiated": true,
	"user.account.privilege.grant": true, "user.account.privilege.revoke": true, "group.user_membership.add": true,
	"application.user_membership.remove": true, "app.oauth2.token.grant.access_token": true,
	"app.oauth2.token.grant.refresh_token": true,
}

// appOf is the application named n: a configured one, else one with an id derived from its name.
func appOf(n string) [2]string {
	if a, ok := apps[n]; ok {
		return a
	}
	if n == "" {
		return awsApp
	}
	return [2]string{sdk.OktaID("0oa", "app:"+n), n}
}

// FileRecord renders one Okta event of a scenario file. A change to a user carries its timeline row in Ev.Changes,
// as the change stories' records do.
func FileRecord(c *sdk.Ctx, ts float64, f sdk.FileCall) (sdk.Ev, error) {
	group, app, role := f.Names["group"], f.Names["app"], f.Values["role"]
	if !fileTypes[f.Action] {
		return sdk.Ev{}, fmt.Errorf("okta: no file renderer for %s", f.Action)
	}
	if f.User == nil && f.Action != "app.oauth2.token.grant.access_token" && f.Action != "app.oauth2.token.grant.refresh_token" {
		return sdk.Ev{}, fmt.Errorf("okta: %s names no user", f.Action)
	}
	o := opts{scenario: f.Scenario, incident: f.Incident, detections: f.Detections}
	var a Account
	if f.User != nil {
		a = AccountOf(*f.User)
	}
	status := sdk.ChangePath{Path: "status", Known: true}
	// change is the event built by admin on account a, with its timeline row.
	change := func(e sdk.Ev, action string, paths ...sdk.ChangePath) sdk.Ev {
		actorRaw, actorKey := "system@okta.com", ""
		if f.Actor != nil {
			actorRaw, actorKey = f.Actor.OktaID(), sdk.PersonKey(f.Actor.Email())
		}
		e.Changes = a.change(action, f.Action, actorRaw, paths...)
		e.Changes[0].ActorEntity = actorKey
		return e
	}
	admin := func(message, legacy, uri string, targets []map[string]any) sdk.Ev {
		o.write, o.deviceless, o.uri, o.provider = true, true, uri, "OKTA_AUTHENTICATION_PROVIDER"
		return ev(c, ts, f.Actor, f.Action, message, legacy, targets, o)
	}
	switch f.Action {
	case "user.session.start":
		if f.Failed {
			o.result, o.reason, o.severity = "FAILURE", "INVALID_CREDENTIALS", "WARN"
		}
		return sessionStart(c, ts, *f.User, o), nil
	case "user.session.end":
		o.provider = "OKTA_AUTHENTICATION_PROVIDER"
		return ev(c, ts, f.User, f.Action, "User logout from Okta", "core.user_auth.logout_success", nil, o), nil
	case "user.authentication.sso":
		return sso(c, ts, *f.User, appOf(app), o), nil
	case "policy.evaluate_sign_on":
		return signOnPolicy(c, ts, *f.User, o, false), nil
	case "user.mfa.factor.activate":
		o.write, o.provider = true, "OKTA_AUTHENTICATION_PROVIDER"
		return ev(c, ts, f.User, f.Action, "User set up factor", "core.user.factor.activate", []map[string]any{a.target()}, o), nil
	case "app.oauth2.token.grant.access_token", "app.oauth2.token.grant.refresh_token":
		p := f.User
		if p == nil {
			p = f.Actor
		}
		if p == nil {
			return sdk.Ev{}, fmt.Errorf("okta: %s names no user", f.Action)
		}
		kind := f.Action[len("app.oauth2.token.grant."):]
		return oauthToken(c, ts, *p, appOf(app), kind, o), nil
	case "user.mfa.factor.reset_all":
		return change(admin("Reset all factors for user", "core.user.factor.reset_all", "/api/v1/users/"+a.ID+"/lifecycle/reset_factors",
			[]map[string]any{a.target()}), "update", sdk.ChangePath{Path: "factors", Known: true}), nil
	case "user.lifecycle.create":
		return change(admin("Create Okta user", "core.user.config.user_creation.success", "/api/v1/users",
			[]map[string]any{a.target()}), "create", status), nil
	case "user.lifecycle.activate":
		return change(admin("Activate Okta user", "core.user.config.user_activated", "/api/v1/users/"+a.ID+"/lifecycle/activate",
			[]map[string]any{a.target()}), "enable", status), nil
	case "user.lifecycle.deactivate":
		o.provider = "OKTA_AUTHENTICATION_PROVIDER"
		return change(deactivate(c, ts, f.Actor, a.target(), o), "disable", status), nil
	case "user.lifecycle.delete.initiated":
		return change(admin("Delete Okta user", "core.user.config.user_deleted", "/api/v1/users/"+a.ID,
			[]map[string]any{a.target()}), "delete", status), nil
	case "user.account.privilege.grant", "user.account.privilege.revoke":
		role := role
		if role == "" {
			role = "SUPER_ADMIN"
		}
		if f.Action == "user.account.privilege.grant" && role == "SUPER_ADMIN" && f.Actor != nil && !f.Created {
			return change(grantAdmin(c, ts, *f.User, *f.Actor, o), "grant", sdk.ChangePath{Path: "roles/" + role, Known: true, Op: "add"}), nil
		}
		t := map[string]any{"id": role, "type": "ROLE", "alternateId": "unknown", "displayName": role, "detailEntry": nil}
		msg, legacy, op, action := "Grant user privilege", "core.user.admin_privilege.granted", "add", "grant"
		if f.Action == "user.account.privilege.revoke" {
			msg, legacy, op, action = "Revoke user privilege", "core.user.admin_privilege.revoked", "remove", "revoke"
		}
		return change(admin(msg, legacy, "/api/v1/users/"+a.ID+"/roles", []map[string]any{a.target(), t}), action,
			sdk.ChangePath{Path: "roles/" + role, Known: true, Op: op}), nil
	case "group.user_membership.add":
		g := groupTarget(group)
		id := g["id"].(string)
		return change(admin("Add user to group membership", "core.user_group_member.user_add", "/api/v1/groups/"+id+"/users/"+a.ID,
			[]map[string]any{a.target(), g}), "add_member", sdk.ChangePath{Path: "groups/" + id, Known: true, Op: "add"}), nil
	}
	// application.user_membership.remove
	inst := appOf(app)
	o.write, o.provider, o.uri = true, "OKTA_AUTHENTICATION_PROVIDER", "/api/v1/apps/"+inst[0]+"/users/"+a.ID
	return change(ev(c, ts, f.Actor, f.Action, "Remove user from application membership", "app.user_management.deactivate_user",
		[]map[string]any{appTarget(inst), a.target()}, o), "remove_member", sdk.ChangePath{Path: "apps/" + inst[0], Known: true, Op: "remove"}), nil
}
