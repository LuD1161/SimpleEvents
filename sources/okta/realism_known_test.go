package okta

// realismKnown are the differences between the generated records and the captured ones that are known today, one
// entry per event type and check (see realism_test.go): {eventType, check, path, what real records show, what the
// source emits}. The generator is not changed to match yet; each entry is a gap to close, and closing one means
// removing its entry. Grouped by event type, the most security-relevant first.
//
// Shared by most types: real records carry keys the published LogEvent schema and okta-sdk-golang do not model
// (gatewayContext, securityContext.ipDetails/tlsFingerprint, request.ipChain[].ipDetails, debugData.dtHash), and
// lack debugData.threatSuspected, which the source sets on every type but the factor and push records. Admin
// actions in the capture were made with an API token, so they report client.device Unknown, browser UNKNOWN,
// null credentialType and authenticationProvider, and transaction.detail.requestApiTokenId/rootApiTokenId; the
// source models them as an admin at a browser with a PASSWORD session.
var realismKnown = []knownDiff{
	// Sign-in. Real records target the authenticator enrollment and the Okta app, carry the risk and behaviour
	// evaluation in securityContext (risk, userBehaviors) and a device object whose fields are null apart from
	// device_integrator; the source sends no targets and a fully populated device. (The debugData keys and the
	// login_failed legacyEventType of a failed sign-in match the capture.)
	{realismDiff{"user.session.start", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.session.start", "kind", "device", "object", "null | object"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.device_integrator", "string", "null"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.disk_encryption_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.id", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.jailbreak", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.managed", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.name", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.os_platform", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.os_version", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.registered", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.screen_lock_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.session.start", "kind", "device.secure_hardware_present", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.session.start", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.start", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.start", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.start", "missing", "securityContext.risk", "object", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"user.session.start", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.start", "missing", "securityContext.userBehaviors", "array", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"user.session.start", "missing", "target[AppInstance]", "object", "absent"}, "targets-differ"},
	{realismDiff{"user.session.start", "missing", "target[AuthenticatorEnrollment]", "object", "absent"}, "targets-differ"},
	{realismDiff{"user.session.start", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.session.start", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.session.start", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX | UNKNOWN"}, "browser-enum-superset"},
	{realismDiff{"user.session.start", "value", "targetTypes", "AuthenticatorEnrollment,AppInstance", ""}, "targets-differ"},

	// Factor verification (user.authentication.auth_via_mfa) and the push sent before an Okta Verify answer
	// (system.push.send_factor_verify_push): the keys, targets, outcomes, reasons, legacy types and
	// authenticationContext match the capture. Left on purpose, each a difference every sign-in event shares:
	//   - device: the records made from the sign-in browser carry the session's device object, as user.session.start
	//     does here, not the capture's all-null one; a push answered on the phone carries none (device null), since
	//     the session's laptop object would describe the wrong device. Changing the device object is one change for
	//     every sign-in event, not for these two types alone.
	//   - gatewayContext, securityContext.ipDetails/tlsFingerprint and request.ipChain[].ipDetails are outside the
	//     published LogEvent schema and okta-sdk-golang (the strict conformance check rejects them), and
	//     securityContext.risk/userBehaviors are not modelled by the source yet (see user.session.start).
	//   - client.userAgent.browser: the source's Windows users sign in with Firefox; the capture used Chrome only.
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device", "object", "null | object"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.device_integrator", "string", "null"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.disk_encryption_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.id", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.jailbreak", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.managed", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.name", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.os_platform", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.os_version", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.registered", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.screen_lock_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "kind", "device.secure_hardware_present", "null", "bool"}, "device-object-populated"},
	{realismDiff{"user.authentication.auth_via_mfa", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.auth_via_mfa", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.auth_via_mfa", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.auth_via_mfa", "missing", "securityContext.risk", "object", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"user.authentication.auth_via_mfa", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.auth_via_mfa", "missing", "securityContext.userBehaviors", "array", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"user.authentication.auth_via_mfa", "value", "client.userAgent.browser", "CHROME | UNKNOWN", "CHROME | FIREFOX | UNKNOWN"}, "browser-enum-superset"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.device_integrator", "string", "null"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.disk_encryption_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.id", "null", "string"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.jailbreak", "null", "bool"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.managed", "null", "bool"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.name", "null", "string"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.os_platform", "null", "string"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.os_version", "null", "string"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.registered", "null", "bool"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.screen_lock_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "kind", "device.secure_hardware_present", "null", "bool"}, "device-object-populated"},
	{realismDiff{"system.push.send_factor_verify_push", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"system.push.send_factor_verify_push", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"system.push.send_factor_verify_push", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"system.push.send_factor_verify_push", "missing", "securityContext.risk", "object", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"system.push.send_factor_verify_push", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"system.push.send_factor_verify_push", "missing", "securityContext.userBehaviors", "array", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"system.push.send_factor_verify_push", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX"}, "browser-enum-superset"},

	// Sign-on policy evaluation. Real records target the app, the policy rules evaluated and the user, carry
	// outcome.reason ("Sign-on policy evaluation resulted in ...") and a null legacyEventType, and list the
	// authenticators used in debugData (authMethodFirstType ..., challengeAuthenticatorsList). The source targets a
	// PolicyEntity and PolicyRule, sends a null reason and legacyEventType app.auth.policy.
	{realismDiff{"policy.evaluate_sign_on", "extra", "debugContext.debugData.behaviors", "absent", "string"}, "debug-data-source-only"},
	{realismDiff{"policy.evaluate_sign_on", "extra", "debugContext.debugData.risk", "absent", "string"}, "debug-data-source-only"},
	{realismDiff{"policy.evaluate_sign_on", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"policy.evaluate_sign_on", "extra", "target[PolicyEntity]", "absent", "object"}, "targets-differ"},
	{realismDiff{"policy.evaluate_sign_on", "extra", "target[PolicyRule]", "absent", "object"}, "targets-differ"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "client.id", "null | string", "null"}, "client-id-differ"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.device_integrator", "string", "null"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.disk_encryption_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.id", "null", "string"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.jailbreak", "null", "bool"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.managed", "null", "bool"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.name", "null", "string"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.os_platform", "null", "string"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.os_version", "null", "string"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.registered", "null", "bool"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.screen_lock_type", "null", "string"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "kind", "device.secure_hardware_present", "null", "bool"}, "device-object-populated"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authMethodFirstEnrollment", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authMethodFirstType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authMethodFirstVerificationTime", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authMethodSecondEnrollment", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authMethodSecondType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authMethodSecondVerificationTime", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.authnRequestId", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.challengeAuthenticatorsList", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.deviceFingerprint", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.logOnlySecurityData", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.oktaUserAgentExtended", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.origin", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "debugContext.debugData.redirectUri", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "securityContext.risk", "object", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "securityContext.userBehaviors", "array", "absent"}, "security-context-risk-unmodeled"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "target[AppInstance]", "object", "absent"}, "targets-differ"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "target[Rule]", "object", "absent"}, "targets-differ"},
	{realismDiff{"policy.evaluate_sign_on", "missing", "target[User]", "object", "absent"}, "targets-differ"},
	{realismDiff{"policy.evaluate_sign_on", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"policy.evaluate_sign_on", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX"}, "browser-enum-superset"},
	{realismDiff{"policy.evaluate_sign_on", "value", "legacyEventType", "null", "app.auth.policy"}, "string-value-diff"},
	{realismDiff{"policy.evaluate_sign_on", "value", "outcome.reason", "Sign-on policy evaluation resulted in AUTHENTICATED | Sign-on policy evaluation resulted in CHALLENGE", "null"}, "string-value-diff"},
	{realismDiff{"policy.evaluate_sign_on", "value", "targetTypes", "AppInstance,Rule,Rule | AppInstance,Rule,Rule,Rule,Rule,User", "PolicyEntity,PolicyRule"}, "targets-differ"},

	// Admin role granted. The API-driven grant now matches: made with an API token it has no client (null userAgent,
	// address, device, zone, transaction.type) and a null security context. The interactive admin-console grant
	// (okta_admin_role_granted) and file replay still carry a browser client, so the client/security kinds and
	// values below are a null-or-populated union; the capture sample, which holds only API-driven grants, shows the
	// null side alone. The browser grant still adds a request ipChain and requestId/requestUri/url debugData.
	{realismDiff{"user.account.privilege.grant", "extra", "debugContext.debugData.requestId", "absent", "string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "extra", "debugContext.debugData.requestUri", "absent", "string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.account.privilege.grant", "extra", "debugContext.debugData.url", "absent", "string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "extra", "request.ipChain[]", "absent", "object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "client.geographicalContext", "null", "null | object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "client.ipAddress", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "client.userAgent", "null", "null | object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "device", "null", "null | object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "securityContext.asNumber", "null", "null | number"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "securityContext.asOrg", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "securityContext.domain", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "securityContext.isProxy", "null", "bool | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "kind", "securityContext.isp", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.account.privilege.grant", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "value", "authenticationContext.credentialType", "null", "PASSWORD | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "value", "client.device", "null", "Computer | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "value", "client.userAgent.browser", "null", "FIREFOX | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.grant", "value", "transaction.type", "null", "WEB | null"}, "api-origin-client-null"},

	// Admin role revoked: as the grant, with a ROLE_UNASSIGNED_ALL_PRIVILEGES_REVOKED target. The API-driven revoke
	// now matches the capture's null client and null security context; file replay still carries a browser client
	// (but no enrolled device, so the top-level device is null on both sides and needs no entry), giving the
	// null-or-populated union below. The browser revoke still adds a request ipChain and requestId/requestUri/url.
	{realismDiff{"user.account.privilege.revoke", "extra", "debugContext.debugData.requestId", "absent", "string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "extra", "debugContext.debugData.requestUri", "absent", "string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.account.privilege.revoke", "extra", "debugContext.debugData.url", "absent", "string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "extra", "request.ipChain[]", "absent", "object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "client.geographicalContext", "null", "null | object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "client.ipAddress", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "client.userAgent", "null", "null | object"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "securityContext.asNumber", "null", "null | number"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "securityContext.asOrg", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "securityContext.domain", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "securityContext.isProxy", "null", "bool | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "kind", "securityContext.isp", "null", "null | string"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.account.privilege.revoke", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "value", "authenticationContext.credentialType", "null", "PASSWORD | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "value", "client.device", "null", "Computer | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "value", "client.userAgent.browser", "null", "FIREFOX | null"}, "api-origin-client-null"},
	{realismDiff{"user.account.privilege.revoke", "value", "transaction.type", "null", "WEB | null"}, "api-origin-client-null"},

	// Admin resets all factors: differs only in the shared API-token fields.
	{realismDiff{"user.mfa.factor.reset_all", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.mfa.factor.reset_all", "kind", "device", "null", "null | object"}, "device-object-populated"},
	{realismDiff{"user.mfa.factor.reset_all", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.reset_all", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.reset_all", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.reset_all", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.reset_all", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.reset_all", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.reset_all", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.reset_all", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.reset_all", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.reset_all", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX"}, "api-token-admin-session"},

	// Factor enrolment. Real records carry outcome.reason "User set up <FACTOR> factor" and displayMessage
	// "Activate factor for user"; the source sends a null reason and other messages.
	{realismDiff{"user.mfa.factor.activate", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.mfa.factor.activate", "extra", "target[AuthenticatorEnrollment]", "absent", "object"}, "targets-differ"},
	{realismDiff{"user.mfa.factor.activate", "kind", "device", "null", "object"}, "device-object-populated"},
	{realismDiff{"user.mfa.factor.activate", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.activate", "missing", "debugContext.debugData.traceId", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.mfa.factor.activate", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.activate", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.activate", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.activate", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.mfa.factor.activate", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.activate", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.activate", "value", "authenticationContext.authenticationProvider", "null", "FACTOR_PROVIDER | OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.activate", "value", "authenticationContext.credentialType", "null", "OTP | PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.activate", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.activate", "value", "client.userAgent.browser", "UNKNOWN", "CHROME | FIREFOX"}, "api-token-admin-session"},
	{realismDiff{"user.mfa.factor.activate", "value", "displayMessage", "Activate factor for user", "Activate factor | User set up factor"}, "string-value-diff"},
	{realismDiff{"user.mfa.factor.activate", "value", "outcome.reason", "User set up EMAIL_FACTOR factor", "null"}, "string-value-diff"},
	{realismDiff{"user.mfa.factor.activate", "value", "targetTypes", "User", "User | User,AuthenticatorEnrollment"}, "targets-differ"},

	// OAuth access token grant. The real actor is the OAuth client (PublicClientApp, client.id set), not the
	// person, the targets are the user and the token, displayMessage and legacyEventType differ, and debugData
	// carries grantType and scopes.
	{realismDiff{"app.oauth2.token.grant.access_token", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"app.oauth2.token.grant.access_token", "kind", "target[access_token].alternateId", "null", "string"}, "targets-differ"},
	{realismDiff{"app.oauth2.token.grant.access_token", "kind", "authenticationContext.issuer", "null", "object"}, "auth-issuer-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.clientAuthType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.grantType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.grantedScopes", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.origin", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.requestedScopes", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "debugContext.debugData.responseTime", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.access_token", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.access_token", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX"}, "browser-enum-superset"},

	// OAuth refresh token grant: as the access-token grant above.
	{realismDiff{"app.oauth2.token.grant.refresh_token", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "kind", "target[refresh_token].alternateId", "null", "string"}, "targets-differ"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "kind", "authenticationContext.issuer", "null", "object"}, "auth-issuer-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.clientAuthType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.grantType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.grantedScopes", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.origin", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.requestedScopes", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "debugContext.debugData.responseTime", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"app.oauth2.token.grant.refresh_token", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX"}, "browser-enum-superset"},

	// App SSO. Real records target AppInstance then AppUser (no User target) with a populated detailEntry, and
	// carry client.id and SSO debugData (signOnMode, initiationType, redirectUri, traceId).
	{realismDiff{"user.authentication.sso", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.authentication.sso", "extra", "target[User]", "absent", "object"}, "targets-differ"},
	{realismDiff{"user.authentication.sso", "kind", "client.id", "string", "null"}, "client-id-differ"},
	{realismDiff{"user.authentication.sso", "kind", "device", "null", "object"}, "device-object-populated"},
	{realismDiff{"user.authentication.sso", "kind", "target[AppInstance].detailEntry", "object", "null"}, "targets-differ"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.authnRequestId", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.initiationType", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.origin", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.redirectUri", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.signOnMode", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.authentication.sso", "missing", "debugContext.debugData.traceId", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"user.authentication.sso", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.sso", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.sso", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.sso", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.authentication.sso", "missing", "target[AppUser]", "object", "absent"}, "targets-differ"},
	{realismDiff{"user.authentication.sso", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.authentication.sso", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.authentication.sso", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX"}, "browser-enum-superset"},
	{realismDiff{"user.authentication.sso", "value", "targetTypes", "AppInstance,AppUser", "User,AppInstance"}, "targets-differ"},

	// Deactivation: real displayMessage capitalises "User".
	{realismDiff{"user.lifecycle.deactivate", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.deactivate", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.deactivate", "value", "actor.type", "User", "PublicClientApp | User"}, "actor-type-superset"},
	{realismDiff{"user.lifecycle.deactivate", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.deactivate", "value", "authenticationContext.credentialType", "null", "PASSWORD | null"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.deactivate", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.deactivate", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX | UNKNOWN"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.deactivate", "value", "displayMessage", "Deactivate Okta User", "Deactivate Okta user"}, "string-value-diff"},

	// App unassignment: real targets add an AppUser, displayMessage and legacyEventType differ, and debugData
	// names the app (appname).
	{realismDiff{"application.user_membership.remove", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"application.user_membership.remove", "kind", "device", "null", "object"}, "device-object-populated"},
	{realismDiff{"application.user_membership.remove", "missing", "debugContext.debugData.appname", "string", "absent"}, "debug-data-unmodeled"},
	{realismDiff{"application.user_membership.remove", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"application.user_membership.remove", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"application.user_membership.remove", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"application.user_membership.remove", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"application.user_membership.remove", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"application.user_membership.remove", "missing", "target[AppUser]", "object", "absent"}, "targets-differ"},
	{realismDiff{"application.user_membership.remove", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"application.user_membership.remove", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"application.user_membership.remove", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"application.user_membership.remove", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"application.user_membership.remove", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"application.user_membership.remove", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX"}, "api-token-admin-session"},
	{realismDiff{"application.user_membership.remove", "value", "displayMessage", "Remove user's application membership", "Remove user from application membership"}, "string-value-diff"},
	{realismDiff{"application.user_membership.remove", "value", "legacyEventType", "app.generic.provision.deactivate_user_from_app", "app.user_management.deactivate_user"}, "string-value-diff"},
	{realismDiff{"application.user_membership.remove", "value", "targetTypes", "AppUser,AppInstance,User", "AppInstance,User"}, "targets-differ"},

	// Group membership add: the source also emits group-rule runs (actor SystemPrincipal, triggeredByGroupRuleId),
	// which the capture does not contain.
	{realismDiff{"group.user_membership.add", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"group.user_membership.add", "extra", "debugContext.debugData.triggeredByGroupRuleId", "absent", "string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "authenticationContext.rootSessionId", "string", "null | string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "client.geographicalContext", "object", "null | object"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "client.ipAddress", "string", "null | string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "client.userAgent.rawUserAgent", "string", "null | string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "securityContext.asNumber", "number", "null | number"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "securityContext.asOrg", "string", "null | string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "securityContext.domain", "string", "null | string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "securityContext.isProxy", "bool", "bool | null"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "kind", "securityContext.isp", "string", "null | string"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"group.user_membership.add", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"group.user_membership.add", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"group.user_membership.add", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"group.user_membership.add", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"group.user_membership.add", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"group.user_membership.add", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"group.user_membership.add", "value", "actor.type", "User", "SystemPrincipal | User"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER | null"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "value", "authenticationContext.credentialType", "null", "PASSWORD | null"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "value", "client.device", "Unknown", "Computer | Unknown"}, "group-rule-runs-source-only"},
	{realismDiff{"group.user_membership.add", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX | UNKNOWN"}, "group-rule-runs-source-only"},

	// Creation: real displayMessage "Create okta user" (lower-case okta).
	{realismDiff{"user.lifecycle.create", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.lifecycle.create", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.create", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.create", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.create", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.create", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.create", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.create", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.create", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.create", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.create", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.create", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.create", "value", "displayMessage", "Create okta user", "Create Okta user"}, "string-value-diff"},

	// Activation: only the shared API-token fields.
	{realismDiff{"user.lifecycle.activate", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.lifecycle.activate", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.activate", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.activate", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.activate", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.activate", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.activate", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.activate", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.activate", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.activate", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.activate", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.activate", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX"}, "api-token-admin-session"},

	// Deletion: real displayMessage "Delete Okta user initiated" and legacyEventType
	// core.user.config.user_status.delete.initiated.
	{realismDiff{"user.lifecycle.delete.initiated", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "transaction.detail.requestApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.delete.initiated", "missing", "transaction.detail.rootApiTokenId", "string", "absent"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.delete.initiated", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.delete.initiated", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.delete.initiated", "value", "client.device", "Unknown", "Computer"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.delete.initiated", "value", "client.userAgent.browser", "UNKNOWN", "FIREFOX"}, "api-token-admin-session"},
	{realismDiff{"user.lifecycle.delete.initiated", "value", "displayMessage", "Delete Okta user initiated", "Delete Okta user"}, "string-value-diff"},
	{realismDiff{"user.lifecycle.delete.initiated", "value", "legacyEventType", "core.user.config.user_status.delete.initiated", "core.user.config.user_deleted"}, "string-value-diff"},

	// Sign-out: real records target the user; the source sends no target.
	{realismDiff{"user.session.end", "extra", "debugContext.debugData.threatSuspected", "absent", "string"}, "threat-suspected-source-only"},
	{realismDiff{"user.session.end", "kind", "device", "null", "object"}, "device-object-populated"},
	{realismDiff{"user.session.end", "missing", "debugContext.debugData.dtHash", "string", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.end", "missing", "gatewayContext", "null", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.end", "missing", "request.ipChain[].ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.end", "missing", "securityContext.ipDetails", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.end", "missing", "securityContext.tlsFingerprint", "object", "absent"}, "schema-unmodeled-keys"},
	{realismDiff{"user.session.end", "missing", "target[User]", "object", "absent"}, "targets-differ"},
	{realismDiff{"user.session.end", "value", "authenticationContext.authenticationProvider", "null", "OKTA_AUTHENTICATION_PROVIDER"}, "api-token-admin-session"},
	{realismDiff{"user.session.end", "value", "authenticationContext.credentialType", "null", "PASSWORD"}, "api-token-admin-session"},
	{realismDiff{"user.session.end", "value", "client.userAgent.browser", "CHROME", "CHROME | FIREFOX"}, "browser-enum-superset"},
	{realismDiff{"user.session.end", "value", "targetTypes", "User", ""}, "targets-differ"},
}

// knownReason explains why a known realism gap is accepted, and by when it must be re-confirmed.
// Every realismKnown entry references one, so a growing allowlist cannot hide unreviewed gaps:
// adding a gap means naming a reason and a review date, and TestRealismKnownHygiene fails once
// that date has passed. The review date is read against time.Now at test time; this is deliberate
// and affects only this test, never generated records or their determinism.
type knownReason struct {
	Count     int    // number of realismKnown rows that must reference this reason (the reviewed size)
	FirstSeen string // YYYY-MM-DD: when the gap was first catalogued
	Review    string // YYYY-MM-DD: re-confirm the gap still holds by this date
	Text      string // why the gap is understood and accepted for now
}

// knownDiff is one realismKnown entry: a difference (realismDiff) plus the reason it is accepted.
type knownDiff struct {
	realismDiff
	Reason string // key into reasonCatalog
}

// reasonCatalog holds one entry per distinct reason a gap is accepted. A key with no referencing
// entry, or a malformed/expired date, fails TestRealismKnownHygiene.
var reasonCatalog = map[string]knownReason{
	"actor-type-superset":             {Count: 1, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The source can act as an OAuth client app (actor.type PublicClientApp) as well as a user; the capture holds only user-driven records for this type."},
	"api-origin-client-null":          {Count: 35, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The admin role grant/revoke made with an API token has no client (null userAgent/address/geo/device/zone, null security context, null transaction.type) and no ipChain/requestId/requestUri/url. The source now emits that API-origin variant; the interactive console grant and file replay still carry a browser client, so these rows are the null-or-populated union the API-only capture sample does not show. See WS-37 (API-origin client variant)."},
	"api-token-admin-session":         {Count: 50, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "Admin actions in the capture were performed with an API token (Unknown device, UNKNOWN browser, null credentialType/authenticationProvider, transaction.detail.*ApiTokenId); the source models them as an admin at a browser with a PASSWORD session."},
	"auth-issuer-unmodeled":           {Count: 2, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "authenticationContext.issuer is populated in the capture but not modelled by the source."},
	"browser-enum-superset":           {Count: 8, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The source's client.userAgent.browser enumeration is wider than the single-browser capture (the capture used Chrome only; the source's Windows users sign in with Firefox)."},
	"client-id-differ":                {Count: 2, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "client.id (the acting app) differs from the capture for this event type; the source does not yet populate it to match."},
	"debug-data-source-only":          {Count: 2, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The source emits debugContext.debugData keys (e.g. behaviors, risk) that the captured records for this type do not carry."},
	"debug-data-unmodeled":            {Count: 33, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "Event-specific debugContext.debugData keys the captured records carry (SSO, sign-on-policy or token-grant detail) that the source does not model yet."},
	"device-object-populated":         {Count: 51, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The source attaches a populated device object where the captured record's device is null or has only device_integrator set."},
	"group-rule-runs-source-only":     {Count: 15, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The source also emits group-rule runs for group membership adds (actor SystemPrincipal, triggeredByGroupRuleId, null client) which the capture does not contain."},
	"schema-unmodeled-keys":           {Count: 78, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "Real records carry keys outside the published Okta LogEvent schema and okta-sdk-golang (gatewayContext, securityContext.ipDetails/tlsFingerprint, request.ipChain[].ipDetails, debugData.dtHash); the strict conformance check rejects them, so the source cannot emit them."},
	"security-context-risk-unmodeled": {Count: 8, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "Okta's risk and behaviour evaluation (securityContext.risk, securityContext.userBehaviors) is not modelled by the source yet."},
	"string-value-diff":               {Count: 10, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "A human-readable string field (displayMessage, legacyEventType or outcome.reason) differs in wording or casing from the capture; cosmetic, not yet matched."},
	"targets-differ":                  {Count: 21, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The generated target set for this event type differs from the capture's (missing, extra or reordered target objects and targetTypes)."},
	"threat-suspected-source-only":    {Count: 16, FirstSeen: "2026-12-23", Review: "2027-03-24", Text: "The source sets debugContext.debugData.threatSuspected on event types whose captured records carry no such key."},
}
