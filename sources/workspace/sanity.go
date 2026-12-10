package workspace

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	citeWSLogin    = "https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login"
	citeWSUser     = "https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-user-settings"
	citeWSGroup    = "https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-group-settings"
	citeWSApp      = "https://developers.google.com/workspace/admin/reports/v1/appendix/activity/admin-application-settings"
	citeWSActivity = "https://developers.google.com/workspace/admin/reports/v1/reference/activities"
	// citeWSAdminGuide: the admin activity guide's sample response, "time": "2011-06-17T15:39:18.460Z".
	citeWSAdminGuide = "https://developers.google.com/workspace/admin/reports/v1/guides/manage-audit-admin"
)

// wsEvent is the documented type and parameter names of one Reports API event.
type wsEvent struct {
	typ    string
	params []string
}

var wsLoginEvents = map[string]wsEvent{
	"login_success": {"login", []string{"login_type", "login_challenge_method", "is_suspicious"}},
	"login_failure": {"login", []string{"login_type", "login_challenge_method", "login_failure_type"}},
}

var wsAdminEvents = map[string]wsEvent{
	"RENAME_USER":    {"USER_SETTINGS", []string{"USER_EMAIL", "NEW_VALUE"}},
	"CREATE_USER":    {"USER_SETTINGS", []string{"USER_EMAIL"}},
	"SUSPEND_USER":   {"USER_SETTINGS", []string{"USER_EMAIL"}},
	"UNSUSPEND_USER": {"USER_SETTINGS", []string{"USER_EMAIL"}},
	"DELETE_USER":    {"USER_SETTINGS", []string{"USER_EMAIL"}},
	"CREATE_GROUP":   {"GROUP_SETTINGS", []string{"GROUP_EMAIL"}},
	"CHANGE_APPLICATION_SETTING": {"APPLICATION_SETTINGS", []string{"APPLICATION_EDITION", "APPLICATION_NAME", "GROUP_EMAIL",
		"NEW_VALUE", "OLD_VALUE", "ORG_UNIT_NAME", "SETTING_NAME"}},
}

// wsBoolParams are boolean parameters; the API leaves out a false boolValue, so the name may stand alone.
var wsBoolParams = map[string]bool{"is_suspicious": true}

var wsValueKeys = []string{"value", "intValue", "boolValue", "multiValue", "multiIntValue", "messageValue", "multiMessageValue"}

// wsParams checks the events of application app against the documented table.
func wsParams(app string, table map[string]wsEvent) func(x *sanity.Env, r *sanity.Rec) []string {
	return func(x *sanity.Env, r *sanity.Rec) []string {
		if sanity.Str(r.M, "id.applicationName") != app {
			return nil
		}
		var out []string
		for i, ev := range sanity.Arr(r.M, "events") {
			name := sanity.Str(ev, "name")
			doc, ok := table[name]
			if !ok {
				out = append(out, fmt.Sprintf("events[%d]: %s event %q is not documented for this source", i, app, name))
				continue
			}
			if t := sanity.Str(ev, "type"); t != doc.typ {
				out = append(out, fmt.Sprintf("events[%d]: %s has type %q, want %q", i, name, t, doc.typ))
			}
			for _, p := range sanity.Arr(ev, "parameters") {
				pn := sanity.Str(p, "name")
				if !strings.Contains(","+strings.Join(doc.params, ",")+",", ","+pn+",") {
					out = append(out, fmt.Sprintf("events[%d]: %s has parameter %q; documented: %s", i, name, pn, strings.Join(doc.params, ", ")))
				}
			}
		}
		return out
	}
}

// WorkspaceRules are the Admin SDK Reports API value rules.
func init() { sanity.Register(Kind, WorkspaceRules) }

func WorkspaceRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "workspace.login_parameters", Source: Kind, Citation: citeWSLogin,
			Description: "login events have type login and only the documented parameters: login_success has login_type, login_challenge_method, is_suspicious; login_failure has login_type, login_challenge_method, login_failure_type (is_suspicious only on login_success).",
			Event:       wsParams("login", wsLoginEvents),
		},
		{
			ID: "workspace.admin_parameters", Source: Kind, Citation: citeWSUser + " " + citeWSGroup + " " + citeWSApp,
			Description: "admin events have their documented type and parameter names: RENAME_USER (USER_SETTINGS) has USER_EMAIL and NEW_VALUE, CREATE_USER, SUSPEND_USER, UNSUSPEND_USER and DELETE_USER (USER_SETTINGS) have USER_EMAIL, CREATE_GROUP (GROUP_SETTINGS) has GROUP_EMAIL, CHANGE_APPLICATION_SETTING (APPLICATION_SETTINGS) has APPLICATION_EDITION, APPLICATION_NAME, GROUP_EMAIL, NEW_VALUE, OLD_VALUE, ORG_UNIT_NAME, SETTING_NAME.",
			Event:       wsParams("admin", wsAdminEvents),
		},
		{
			ID: "workspace.parameter_value", Source: Kind, Citation: citeWSActivity,
			Description: "Every parameter carries exactly one value field (value, intValue, boolValue, multiValue, ...), except a boolean parameter whose false value the API leaves out.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				for i, ev := range sanity.Arr(r.M, "events") {
					for _, p := range sanity.Arr(ev, "parameters") {
						n := 0
						for _, k := range wsValueKeys {
							if sanity.Has(p, k) {
								n++
							}
						}
						pn := sanity.Str(p, "name")
						if n > 1 || (n == 0 && !wsBoolParams[pn]) {
							out = append(out, fmt.Sprintf("events[%d] parameter %q has %d value fields", i, pn, n))
						}
					}
				}
				return out
			},
		},
		{
			ID: "workspace.customer_id", Source: Kind, Citation: citeWSActivity,
			Description: "id.customerId is the configured customer, the same on every record of the run.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if c := sanity.Str(r.M, "id.customerId"); c != x.World.WorkspaceCustomerID {
					return []string{fmt.Sprintf("id.customerId %q, configured %q", c, x.World.WorkspaceCustomerID)}
				}
				return nil
			},
			Run: func(x *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				seen := map[string]bool{}
				for _, r := range rs {
					seen[sanity.Str(r.M, "id.customerId")] = true
				}
				if len(seen) <= 1 {
					return nil
				}
				var ids []string
				for k := range seen {
					ids = append(ids, k)
				}
				sort.Strings(ids)
				return []sanity.Violation{{Rule: "workspace.customer_id", Source: Kind, Message: fmt.Sprintf("%d customer ids in one run: %v", len(ids), ids)}}
			},
		},
		{
			ID: "workspace.unique_qualifier", Source: Kind, Citation: citeWSActivity,
			Description: "id.uniqueQualifier is an int64 (the API encodes int64 as a decimal string), unique per time and application in the run.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var s string
				switch v := sanity.Get(r.M, "id.uniqueQualifier").(type) {
				case string:
					s = v
				default:
					s = fmt.Sprint(v)
				}
				if _, err := strconv.ParseInt(s, 10, 64); err != nil {
					return []string{fmt.Sprintf("id.uniqueQualifier %q is not an int64", s)}
				}
				return nil
			},
			Run: func(x *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				return sanity.UniqueBy("workspace.unique_qualifier", rs, func(r *sanity.Rec) string {
					return fmt.Sprint(sanity.Str(r.M, "id.applicationName"), "/", sanity.Str(r.M, "id.time"), "/", sanity.Get(r.M, "id.uniqueQualifier"))
				})
			},
		},
		{
			ID: "workspace.time", Source: Kind, Citation: citeWSActivity + " " + citeWSAdminGuide,
			Description: "id.time is RFC 3339 UTC with milliseconds (the documented sample: 2011-06-17T15:39:18.460Z) and the event's own time.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				t, err := sanity.RFC3339UTC(sanity.Str(r.M, "id.time"), 3)
				if err != nil {
					return []string{"id.time: " + err.Error()}
				}
				if !sanity.Near(t, r.Ev.TS, 0.001) {
					return []string{fmt.Sprintf("id.time %s is not the event time %.6f", sanity.Str(r.M, "id.time"), r.Ev.TS)}
				}
				return nil
			},
		},
		{
			ID: "workspace.login_success_parameters", Source: Kind, Citation: citeWSLogin,
			Description: "A login_success carries is_suspicious with its boolValue, false included (the reference's sample response has {\"name\": \"is_suspicious\", \"boolValue\": false}), and login_challenge_method is a multiValue starting with password, any further entry a documented second step.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				for _, e := range sanity.Arr(r.M, "events") {
					ev, _ := e.(map[string]any)
					if sanity.Str(ev, "name") != "login_success" {
						continue
					}
					sawBool := false
					for _, p := range sanity.Arr(ev, "parameters") {
						pm, _ := p.(map[string]any)
						switch sanity.Str(pm, "name") {
						case "is_suspicious":
							_, sawBool = pm["boolValue"].(bool)
						case "login_challenge_method":
							ms := sanity.Arr(pm, "multiValue")
							if len(ms) == 0 || ms[0] != "password" {
								out = append(out, fmt.Sprintf("login_challenge_method %v does not start with password", ms))
							}
							for _, m := range ms[min(1, len(ms)):] {
								if !wsSecondSteps[fmt.Sprint(m)] {
									out = append(out, fmt.Sprintf("login_challenge_method %v is not a documented second step", m))
								}
							}
						}
					}
					if !sawBool {
						out = append(out, "login_success without an is_suspicious boolValue")
					}
				}
				return out
			},
		},
	}
}

// wsSecondSteps are the 2-Step Verification methods the generator may list after password (login activity
// reference, login_challenge_method).
var wsSecondSteps = map[string]bool{"google_prompt": true, "google_authenticator": true, "security_key": true,
	"idv_preregistered_phone": true, "backup_code": true, "passkey": true}
