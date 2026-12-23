package okta

// The okta.system_log section of docs/events.md. It registers through sdk.RegisterEventCatalog;
// nothing else in the documentation generator names the source.

import (
	"github.com/LuD1161/SimpleEvents/sdk"
)

func init() {
	sdk.RegisterEventCatalog(sdk.EventCatalog{
		Kind:       "okta.system_log",
		Title:      "Okta System Log",
		VendorRefs: "[Okta event types reference](https://developer.okta.com/docs/reference/api/event-types/)",
		Notes:      "Event-type descriptions follow Okta's event types reference. Okta documents no ordering between the events of one sign-in transaction, so rows that depend on ordering are marked inferred.",
		EventName:  oktaEventID,
		Rows:       oktaEventRows,
	})
}

// oktaEventID extracts the okta.system_log event discriminator from a record.
func oktaEventID(rec map[string]any) (string, bool) {
	id, _ := rec["eventType"].(string)
	return id, id != ""
}

// oktaEventRows documents every okta.system_log event. The id is eventType.
var oktaEventRows = []sdk.EventRow{
	{ID: "user.session.start", Doc: sdk.EventDoc{
		When:       "A person signs in to Okta (baseline daily traffic, including failures from mistyped passwords and sign-ins through the corporate VPN, a proxy-flagged mobile carrier or a hotel on a business trip; the first and last events of the MFA-reset and suspicious-session scenarios; the failed and the final sign-ins of the MFA-fatigue scenario). A baseline sign-in follows its factor checks (user.authentication.auth_via_mfa) and shares their debugData.authnRequestId; a denied push ends in a failed one (legacyEventType core.user_auth.login_failed, as captured). Also unlabelled failed attempts on employees' addresses from hosting and unfamiliar networks by a script (credential stuffing noise), with no device and no attribution.",
		UI:         "Okta sign-in page (browser).",
		Transitive: "Despite the name, SUCCESS does not by itself prove a usable session, because it can precede more authentication or a later policy denial, and `INVALID_CREDENTIALS` does not necessarily mean a wrong password (documented). That the sign-on-policy evaluation and SSO steps of the same sign-in reference this session's `externalSessionId`/`rootSessionId` is inferred: Okta documents no event ordering.",
	}},
	{ID: "user.authentication.auth_via_mfa", Doc: sdk.EventDoc{
		When:       "Each factor of a baseline sign-in (`okta.baseline.mfa`): the password (PASSWORD_AS_FACTOR; FAILURE INVALID_CREDENTIALS when mistyped, then typed again), then an Okta Verify push (OKTA_VERIFY_PUSH: approved, denied with FAILURE INVALID_CREDENTIALS, or UNANSWERED) or a passkey (FIDO_WEBAUTHN). In `okta_mfa_fatigue`, the attacker's password checks and the person's denials, unanswered pushes and final approval.",
		UI:         "Okta-hosted sign-in page; a push answer comes from the Okta Verify app on the person's phone (client.device Mobile), not from the signing-in browser.",
		Transitive: "debugData.factor names the factor and debugData.authnRequestId ties the records of one sign-in attempt together, as in the captured records (sources/okta/testdata/real). A push answer reports the phone's address, which differs from the sign-in's when someone else is signing in. A denied push is followed by a failed `user.session.start`.",
	}},
	{ID: "system.push.send_factor_verify_push", Doc: sdk.EventDoc{
		When:       "Okta sends an Okta Verify push for a sign-in, before the person answers it (baseline sign-ins with a push; every attempt of `okta_mfa_fatigue`).",
		UI:         "None: Okta itself, on the signing-in browser's request (the actor is the person signing in).",
		Transitive: "Many pushes to one person within minutes, mostly denied or unanswered, is the MFA fatigue pattern. Shapes follow the captured records in sources/okta/testdata/real.",
	}},
	{ID: "user.authentication.sso", Doc: sdk.EventDoc{
		When:       "A person opens an application through Okta (baseline).",
		UI:         "The Okta dashboard's app tile.",
		Transitive: "The outcome is always SUCCESS and that does not confirm the app accepted the user; an OIDC record can also reflect an ID-token refresh rather than a new interactive sign-in (both documented).",
	}},
	{ID: "app.oauth2.token.grant.access_token", Doc: tokenDoc},
	{ID: "app.oauth2.token.grant.refresh_token", Doc: tokenDoc},
	{ID: "policy.evaluate_sign_on", Doc: sdk.EventDoc{
		When:       "Okta evaluates its sign-on policies to decide whether the user meets the assurance criteria (baseline; the middle event of the suspicious-session scenario).",
		UI:         "None: Okta itself, riding the signing-in user's session.",
		Transitive: "Documented outcomes: ALLOW (access granted), CHALLENGE (more verification needed), DENY. In the impossible-travel scenario it reports the same new-geo/new-device facts and proxy flag as the sign-in it evaluates, and allows it; baseline evaluations come from home and report neither.",
	}},
	{ID: "user.session.end", Doc: sdk.EventDoc{
		When:       "A person logs out (baseline).",
		UI:         "Okta dashboard → Sign out.",
		Transitive: "The session is invalid afterwards; later events need a new `user.session.start`.",
	}},
	{ID: "user.lifecycle.deactivate", Doc: sdk.EventDoc{
		When:       "The `okta_user_deactivated` scenario (and `story_offboarded_still_active`): an admin deactivates an offboarded person. Also in the baseline: the end-to-end test suite's API service app deactivates a temporary test account (`okta.lookalikes.test_account_cleanup`).",
		UI:         "Admin console → Directory → People → user → Deactivate.",
		Transitive: "The user loses sign-in immediately; the app-membership removal follows (next event), and already-issued AWS credentials keep working until expiry, and that gap is the story.",
	}},
	{ID: "group.user_membership.add", Doc: sdk.EventDoc{
		When:       "The change stories: `change.okta_group_rule` (a group rule run adds people to a group, one entry per person, actor Okta itself, debugData.triggeredByGroupRuleId naming the rule) and the joiners of `change.recycled_email` and `change.person_connected_later` (an admin adds the new account to a group).",
		UI:         "Admin console → Directory → Groups → group → Assign people; or a group rule (Directory → Groups → Rules) when its condition matches.",
		Transitive: "The person gets the group's app assignments. A rule run is many entries, one per person, that share the rule id; it is not one event with many targets (Okta Support, \"How to search System Log for actions created by group rules\").",
	}},
	{ID: "user.lifecycle.create", Doc: sdk.EventDoc{
		When:       "The change stories `change.recycled_email` and `change.person_connected_later`: an admin creates a person's Okta account.",
		UI:         "Admin console → Directory → People → Add person.",
		Transitive: "The account exists but cannot sign in until it is activated (user.lifecycle.activate).",
	}},
	{ID: "user.lifecycle.activate", Doc: sdk.EventDoc{
		When:       "Right after `user.lifecycle.create` in the change stories.",
		UI:         "Admin console → Directory → People → person → Activate.",
		Transitive: "The person can sign in and receives the apps of their groups.",
	}},
	{ID: "user.lifecycle.delete.initiated", Doc: sdk.EventDoc{
		When:       "The change story `change.recycled_email`: after deactivating a leaver, an admin deletes the account, which frees the address for a new account.",
		UI:         "Admin console → Directory → People → deactivated person → Delete.",
		Transitive: "The account and its id are gone; a later account with the same login is a new user with a new id.",
	}},
	{ID: "application.user_membership.remove", Doc: sdk.EventDoc{
		When:       "In `okta_user_deactivated` (and the offboarding story) it fires as a side-effect of `user.lifecycle.deactivate`, not as a separate admin action; as a direct action it is the removal of the app assignment.",
		UI:         "Direct path: Admin console → Applications → AWS IAM Identity Center → Assignments → Remove. In the story: the deactivation itself, unassigning apps.",
		Transitive: "No new AWS credentials flow to that person through the app; existing ones are the story's risk.",
	}},
	{ID: "user.mfa.factor.reset_all", Doc: sdk.EventDoc{
		When:       "The `okta_mfa_factor_reset` scenario: an admin resets a person's factors. Also in the baseline as a helpdesk reset for a ticket (`okta.lookalikes.helpdesk_mfa_reset`).",
		UI:         "Admin console → Directory → People → user → More actions → Reset Multifactor → Reset all.",
		Transitive: "All existing factors stop working; the user must re-enroll, which is the next event.",
	}},
	{ID: "user.mfa.factor.activate", Doc: sdk.EventDoc{
		When:       "After a factor reset the person enrolls a new factor: from an unfamiliar network on an unmanaged device in the MFA-reset scenario, from their usual address and managed laptop after a baseline helpdesk reset.",
		UI:         "Okta Verify enrollment prompt after sign-in.",
		Transitive: "The new factor gates future sign-ins.",
	}},
	{ID: "user.account.privilege.grant", Doc: sdk.EventDoc{
		When:       "The `okta_admin_role_granted` scenario and `story_okta_admin_then_aws_admin`: Super Administrator granted to a non-admin. Also in the baseline: an admin grants Read-only Administrator for a task (`okta.lookalikes.temporary_admin_grant`).",
		UI:         "Admin console → Directory → People → user → Admin roles tab → edit assignments.",
		Transitive: "The grantee can call admin APIs immediately; in the story they use it to escalate inside AWS.",
	}},
	{ID: "user.account.privilege.revoke", Doc: sdk.EventDoc{
		When:       "Baseline: the admin revokes the Read-only Administrator role of `okta.lookalikes.temporary_admin_grant` hours after granting it.",
		UI:         "Admin console → Directory → People → user → Admin roles tab → edit assignments → remove.",
		Transitive: "The person loses the admin console at once.",
	}},
}

// tokenDoc is the row of every OAuth token grant.
var tokenDoc = sdk.EventDoc{
	When:       "An application refreshes or mints tokens against Okta's authorization server (baseline; CLI/API traffic, no browser).",
	UI:         "None: API call from the app or CLI.",
	Transitive: "The access token is usable against the app's API until expiry; refresh tokens rotate.",
}
