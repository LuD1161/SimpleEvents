package okta

import (
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// Lookalikes that give an attack's event type a benign twin in the baseline (okta.lookalikes), so a rule on the
// event type alone pays for it. Each differs from the planted attack in one field docs/scoring.md "Lookalikes" names.
// Rates and gaps are configuration; the records are built here.

// readOnlyAdmin is the role the temporary grant gives: Okta's standard Read-only Administrator.
var readOnlyAdmin = map[string]any{"id": "READ_ONLY_ADMIN", "type": "ROLE", "alternateId": "unknown",
	"displayName": "Read-only Administrator", "detailEntry": nil}

// temporaryAdminGrant is the lookalike of okta_admin_role_granted: an admin gives a person the Read-only
// Administrator role for an audit or a support task and revokes it hours later. The attack grants Super
// Administrator and never revokes it.
func temporaryAdminGrant() cadence.Next {
	var p, admin sdk.Person
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		h := c.World.Okta.Lookalikes.TemporaryAdmin.RevokeAfterHours
		step++
		uri := func() string { return "/api/v1/users/" + p.OktaID() + "/roles" }
		if step == 1 {
			p, admin = nonAdminFree(c, ts, 0), sdk.PickFree(c, admins(c.World), ts, 0)
			return ev(c, ts, &admin, "user.account.privilege.grant", "Grant user privilege", "core.user.admin_privilege.granted",
				[]map[string]any{userTarget(p), readOnlyAdmin}, opts{write: true, provider: "OKTA_AUTHENTICATION_PROVIDER", uri: uri(),
					extraDebug: map[string]any{"privilegeGranted": "Read only admin"}}), 3600 * c.Uniform(h.Min, h.Max), false
		}
		admin = sdk.PickFree(c, admins(c.World), ts, 0) // hours later: whichever admin is around
		return ev(c, ts, &admin, "user.account.privilege.revoke", "Revoke user privilege", "core.user.admin_privilege.revoked",
			[]map[string]any{userTarget(p), readOnlyAdmin}, opts{write: true, provider: "OKTA_AUTHENTICATION_PROVIDER", uri: uri(),
				extraDebug: map[string]any{"privilegeRevoked": "Read only admin"}}), 0, true
	}
}

// testAccountLogin reports whether login is a test account of okta.lookalikes.test_account_cleanup.
func testAccountLogin(w *sdk.World, login string) bool {
	local, _, _ := strings.Cut(login, "@")
	return strings.HasPrefix(local, w.Okta.Lookalikes.TestAccounts.LoginPrefix)
}

// testAccountID is the Okta user id of a test account: stable per login, never a person's.
func testAccountID(login string) string { return sdk.OktaID("00u", "test-account:"+login) }

// deactivate is one user.lifecycle.deactivate entry, the one builder behind the planted deactivations (scenario and
// offboarding story) and the test-account cleanup lookalike, so their shapes cannot drift apart. The entry carries
// no device object: LogDevice describes "a device enrolled with passwordless authentication using Okta Verify",
// and the spec's only example with one is a sign-in (user.session.start), while a deactivation is an
// administrative API call. target is the deactivated user's LogTarget.
func deactivate(c *sdk.Ctx, ts float64, actor *sdk.Person, target map[string]any, o opts) sdk.Ev {
	o.write, o.deviceless = true, true
	o.uri = "/api/v1/users/" + target["id"].(string) + "/lifecycle/deactivate"
	return ev(c, ts, actor, "user.lifecycle.deactivate", "Deactivate Okta user", "core.user.config.user_deactivated",
		[]map[string]any{target}, o)
}

// testAccountCleanup is the lookalike of okta_user_deactivated: the end-to-end test suite's API service app
// deactivates a temporary account it created for a sign-in test. The target is no configured person (the attack
// deactivates an offboarded person) and the actor is the app, not an admin.
func testAccountCleanup() cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		t := c.World.Okta.Lookalikes.TestAccounts
		hex := c.Hex(6)
		login := t.LoginPrefix + hex + "@e2e." + c.World.Domain // test accounts live on their own subdomain
		id := testAccountID(login)
		target := map[string]any{"id": id, "type": "User", "alternateId": login, "displayName": "QA E2E " + hex, "detailEntry": nil}
		// The suite runs on the company's own runners, which reach Okta through the corporate VPN; a script has no
		// device object.
		block, _ := c.World.ByName("vpn")
		sess := session{ip: c.IPIn(block), city: c.World.ActivePeople[0].Home, browser: scriptUA, sessionID: "idx" + lowerB32(c, 21),
			owner: "vpn", network: sdk.KindVPN, foreign: true}
		e := deactivate(c, ts, nil, target, opts{write: true, provider: "OKTA_AUTHENTICATION_PROVIDER", sess: &sess, credential: nil,
			attribution: &sdk.Attribution{Kind: "service", Value: t.App, Confidence: "high"}})
		appID := sdk.OktaID("0oa", "app:"+t.App)
		e.Record.(map[string]any)["actor"] = map[string]any{"id": appID, "type": "PublicClientApp", "alternateId": appID,
			"displayName": t.App, "detailEntry": nil}
		return e, 0, true
	}
}
