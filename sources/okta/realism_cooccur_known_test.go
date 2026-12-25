package okta

import "github.com/LuD1161/SimpleEvents/sdk/sdktest"

// cooccurKnownEntry is one accepted per-record combination and the reason (a key of cooccurReasons) it is
// accepted for now.
type cooccurKnownEntry struct {
	sdktest.Cooccur
	Reason string
}

// cooccurReasons explain why the combinations in cooccurKnown are accepted today. Each is a gap to close, and
// closing one means removing its entries.
var cooccurReasons = map[string]string{
	"debug-data-key-sometimes-omitted":  "Every captured record carries this debugData key; some generated records of this type leave it out.",
	"device-fields-dropped-when-null":   "Every captured record carries the device object with all its keys (most of them null); the source sends device as null on some records, so those records lack every device key.",
	"geo-dropped-on-some-admin-records": "Every captured record carries the client geographical context and the request IP chain; some generated records of this type leave them out.",
}

// cooccurKnown are the per-record combinations the source emits that no captured record shows, known today (see
// realism_cooccur_test.go): {type, check, A, B}.
var cooccurKnown = []cooccurKnownEntry{
	{co("group.user_membership.add", "client.geographicalContext.city"), "geo-dropped-on-some-admin-records"},
	{co("group.user_membership.add", "client.geographicalContext.country"), "geo-dropped-on-some-admin-records"},
	{co("group.user_membership.add", "client.geographicalContext.geolocation"), "geo-dropped-on-some-admin-records"},
	{co("group.user_membership.add", "client.geographicalContext.postalCode"), "geo-dropped-on-some-admin-records"},
	{co("group.user_membership.add", "client.geographicalContext.state"), "geo-dropped-on-some-admin-records"},
	{co("group.user_membership.add", "request.ipChain[]"), "geo-dropped-on-some-admin-records"},
	{co("user.account.privilege.revoke", "debugContext.debugData.privilegeRevoked"), "debug-data-key-sometimes-omitted"},
	{co("user.authentication.auth_via_mfa", "device.device_integrator"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.disk_encryption_type"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.id"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.jailbreak"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.managed"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.name"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.os_platform"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.os_version"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.registered"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.screen_lock_type"), "device-fields-dropped-when-null"},
	{co("user.authentication.auth_via_mfa", "device.secure_hardware_present"), "device-fields-dropped-when-null"},
	{co("user.session.start", "debugContext.debugData.deviceFingerprint"), "debug-data-key-sometimes-omitted"},
	{co("user.session.start", "debugContext.debugData.oktaUserAgentExtended"), "debug-data-key-sometimes-omitted"},
	{co("user.session.start", "device.device_integrator"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.disk_encryption_type"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.id"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.jailbreak"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.managed"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.name"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.os_platform"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.os_version"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.registered"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.screen_lock_type"), "device-fields-dropped-when-null"},
	{co("user.session.start", "device.secure_hardware_present"), "device-fields-dropped-when-null"},
}

// co is a Cooccur written as its fields, for the rows above.
func co(typ, b string) sdktest.Cooccur {
	return sdktest.Cooccur{Type: typ, Check: "required", A: "", B: b}
}
