package workspace

// The google.workspace section of docs/events.md. It registers through sdk.RegisterEventCatalog;
// nothing else in the documentation generator names the source.

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:       "google.workspace",
		Title:      "Google Workspace (Admin SDK Reports)",
		VendorRefs: "[Login activity](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login) · [Admin user settings](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings) · [Admin application settings](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-application-settings) · [Admin group settings](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-group-settings)",
		Notes:      "Event names and parameters follow the Admin SDK Reports activity lists; the documented `login_failure_type` reasons are carried in a deprecated parameter that our records omit.",
		EventName:  workspaceEventID,
		Rows:       workspaceEventRows,
	})
}

// workspaceEventID extracts the google.workspace event discriminator from a record.
func workspaceEventID(rec map[string]any) (string, bool) {
	idb, _ := rec["id"].(map[string]any)
	app, _ := idb["applicationName"].(string)
	var name string
	if evs, ok := rec["events"].([]any); ok && len(evs) > 0 {
		if e, ok := evs[0].(map[string]any); ok {
			name, _ = e["name"].(string)
		}
	}
	return app + "/" + name, name != ""
}

// workspaceEventRows documents every google.workspace event. The id is "applicationName/eventName".
var workspaceEventRows = []sdk.EventRow{
	{ID: "login/login_success", Doc: sdk.EventDoc{
		When:       "A person signs in to their Google account (baseline; console sign-ins precede admin actions).",
		UI:         "Google sign-in page (or SSO redirect).",
		Transitive: "The browser session opens. Workspace records carry no session id, so tying later admin events to this sign-in is actor-plus-time inference, not a recorded link (inferred).",
	}},
	{ID: "login/login_failure", Doc: sdk.EventDoc{
		When:       "A failed sign-in. The documented failure reasons live in the deprecated `login_failure_type` parameter (invalid password, disabled account, no permission, unknown); our record carries only `login_type` and `sso_type`, no reason.",
		UI:         "Google sign-in page.",
		Transitive: "None; a run of failures before a success is the credential-stuffing shape the scenarios encode (our detection framing).",
	}},
	{ID: "admin/CHANGE_APPLICATION_SETTING", Doc: sdk.EventDoc{
		When:       "Baseline admin ops change Workspace service settings.",
		UI:         "Admin console → Apps → Google Workspace → the service → its settings page (documented in the Admin SDK's application-settings activity list).",
		Transitive: "The setting takes effect for the org (scope per setting; for example mail routing or sharing).",
	}},
	{ID: "admin/CREATE_GROUP", Doc: sdk.EventDoc{
		When:       "Baseline admin ops create a group.",
		UI:         "Admin console → Directory → Groups → Create group (documented in the Admin SDK's group-settings activity list).",
		Transitive: "The group is immediately usable for sharing and ACLs; group-based sharing events are not modelled.",
	}},
	{ID: "admin/CREATE_USER", Doc: sdk.EventDoc{
		When:       "The change stories `change.recycled_email`, `change.recycled_unseen_offboarding` and `change.person_connected_later`: an admin creates a person's account (in the first two, a new hire under an earlier holder's address).",
		UI:         "Admin console → Directory → Users → Add new user (documented in the Admin SDK's user-settings activity list).",
		Transitive: "The address belongs to this account from now on. Workspace names the user only by email, so a recycled address looks like the same user; it is not.",
	}},
	{ID: "admin/SUSPEND_USER", Doc: sdk.EventDoc{
		When:       "The change stories `change.recycled_email` (an admin suspends a leaver) and `change.recycled_unseen_offboarding` (a suspension that is later lifted).",
		UI:         "Admin console → Directory → Users → user → Suspend user.",
		Transitive: "The user cannot sign in; their data stays.",
	}},
	{ID: "admin/UNSUSPEND_USER", Doc: sdk.EventDoc{
		When:       "The change story `change.recycled_unseen_offboarding`: an admin lifts a suspension.",
		UI:         "Admin console → Directory → Users → suspended user → Reactivate.",
		Transitive: "The same person can sign in again; nothing about the account's identity changes.",
	}},
	{ID: "admin/DELETE_USER", Doc: sdk.EventDoc{
		When:       "The change story `change.recycled_email`: an admin deletes the suspended leaver, which frees the address.",
		UI:         "Admin console → Directory → Users → user → Delete user.",
		Transitive: "The account is gone; the address can be given to someone else.",
	}},
	{ID: "admin/RENAME_USER", Doc: sdk.EventDoc{
		When:       "Baseline admin ops rename a user.",
		UI:         "Admin console → Directory → Users → user → Rename user (documented in the Admin SDK's user-settings activity list).",
		Transitive: "Later events carry the new name; attribution by email is unaffected.",
	}},
}
