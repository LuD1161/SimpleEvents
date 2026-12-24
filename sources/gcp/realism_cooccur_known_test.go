package gcp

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
	"field-sometimes-omitted":       "Every captured record of this method carries this field; some generated records leave it out.",
	"success-without-response-type": "The captured records pair these two values only on other outcomes; a generated record combines them, a success that names no response type.",
}

// cooccurKnown are the per-record combinations the source emits that no captured record shows, known today (see
// realism_cooccur_test.go): {type, check, A, B}.
var cooccurKnown = []cooccurKnownEntry{
	{co("GetIamPolicy", "required", "", "protoPayload.authorizationInfo[].granted"), "field-sometimes-omitted"},
	{co("SetIamPolicy", "combo", "protoPayload.response.@type=null", "protoPayload.status.code=null"), "success-without-response-type"},
	{co("SetIamPolicy", "combo", "protoPayload.response.@type=null", "severity=NOTICE"), "success-without-response-type"},
	{co("SetIamPolicy", "required", "", "protoPayload.request.policy"), "field-sometimes-omitted"},
	{co("storage.objects.list", "required", "", "protoPayload.authorizationInfo"), "field-sometimes-omitted"},
	{co("storage.objects.list", "required", "", "protoPayload.metadata"), "field-sometimes-omitted"},
	{co("storage.objects.list", "required", "", "resource.labels.bucket_name"), "field-sometimes-omitted"},
	{co("storage.objects.list", "required", "", "resource.labels.location"), "field-sometimes-omitted"},
	{co("v1.compute.firewalls.insert", "combo", "protoPayload.authorizationInfo[].granted=true", "protoPayload.response.@type=null"), "success-without-response-type"},
	{co("v1.compute.networks.insert", "combo", "protoPayload.authorizationInfo[].granted=true", "protoPayload.response.@type=null"), "success-without-response-type"},
}

// co is a Cooccur written as its fields, for the rows above.
func co(typ, check, a, b string) sdktest.Cooccur {
	return sdktest.Cooccur{Type: typ, Check: check, A: a, B: b}
}
