package aws

import (
	"encoding/base64"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
)

// Per-service record details CloudTrail adds around a call. Everything here is mechanics (what AWS writes for a
// given call), not a rate or a mix. Shapes are checked against corpus/aws_cloudtrail_shapes.json (published
// records) and corpus/real_test_account_shapes.json (the maintainer's test-account capture, shapes only):
//   - S3 additionalEventData: SignatureVersion, CipherSuite, bytesTransferredIn/Out, AuthenticationMethod and
//     x-amz-id-2 on every S3 call in both; startTime, endTime and httpStatusCode in the test-account capture.
//   - STS additionalEventData: ExtendedRequestId and RequestDetails (awsServingRegion, endpointType) on
//     AssumeRole, AssumeRoleWithWebIdentity and GetCallerIdentity in the test-account capture.
//   - EC2 write responses carry requestId, the record's own requestID (the published AuthorizeSecurityGroupIngress
//     shape; EC2 API responses all return requestId,
//     https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html). The
//     maintainer's test-account capture shows EC2 also logging it inside the API's envelope instead
//     (<Operation>Response: {..., requestId, xmlns}): a record of an API run has the form its capture shows.
//   - S3 records the user agent of an SDK or CLI call in square brackets, as in the examples at
//     https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html.

// stsDetailed are the STS calls whose records carry ExtendedRequestId and RequestDetails.
var stsDetailed = map[string]bool{"GetCallerIdentity": true, "AssumeRole": true, "AssumeRoleWithWebIdentity": true}

// b64 is n random bytes, base64-encoded: the form of S3's x-amz-id-2 and STS's ExtendedRequestId.
func b64(c *sdk.Ctx, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(c.Intn(256))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// s3Status is the HTTP status S3 answered with.
func s3Status(name string, err *ErrInfo) int {
	switch {
	case err == nil && strings.HasPrefix(name, "Delete"):
		return 204
	case err == nil:
		return 200
	case err.Code == "AccessDenied":
		return 403
	case strings.HasPrefix(err.Code, "NoSuch"):
		return 404
	}
	return 400
}

// s3EventData is S3's additionalEventData for a call at ts. The transfer sizes are 0 where the call has no body
// in that direction; they are not a modelled rate, only plausible sizes.
func s3EventData(c *sdk.Ctx, ts float64, k *Call, cipher string) map[string]any {
	end := int64(ts * 1000)
	start := end - int64(c.Range(1, 250))
	in, out := 0, 0
	if !k.ReadOnly && k.Err == nil && len(k.Params) > 2 { // a request with a body (policy, tags, configuration)
		in = c.Range(80, 1200)
	}
	if k.ReadOnly && k.Err == nil {
		out = c.Range(200, 4000)
	}
	return map[string]any{"SignatureVersion": "SigV4", "CipherSuite": cipher, "bytesTransferredIn": in,
		"bytesTransferredOut": out, "AuthenticationMethod": "AuthHeader", "x-amz-id-2": b64(c, 56),
		"startTime": start, "endTime": end, "httpStatusCode": s3Status(k.Name, k.Err)}
}

// stsEventData is STS's additionalEventData; the regional endpoint serves the call (apiHost).
func stsEventData(c *sdk.Ctx, region string) map[string]any {
	return map[string]any{"ExtendedRequestId": b64(c, 38),
		"RequestDetails": map[string]any{"awsServingRegion": region, "endpointType": "regional"}}
}

// addShape adds the per-service details to rec, the record of call k by a at ts.
func addShape(c *sdk.Ctx, ts float64, a *Actor, k *Call, rec map[string]any) {
	if _, set := rec["additionalEventData"]; !set {
		switch {
		case k.Source == "s3.amazonaws.com" && rec["eventType"] == "AwsApiCall":
			cipher := "TLS_AES_128_GCM_SHA256"
			if t, ok := rec["tlsDetails"].(map[string]any); ok {
				cipher, _ = t["cipherSuite"].(string)
			}
			rec["additionalEventData"] = s3EventData(c, ts, k, cipher)
		case k.Source == "sts.amazonaws.com" && stsDetailed[k.Name]:
			rec["additionalEventData"] = stsEventData(c, k.Region)
		}
	}
	if k.Source == "ec2.amazonaws.com" && k.Keyset == nil && !k.ReadOnly && k.Err == nil && rec["eventType"] == "AwsApiCall" {
		if resp, ok := rec["responseElements"].(map[string]any); ok {
			resp = cloneMap(resp)
			if inner, wrapped := resp[k.Name+"Response"].(map[string]any); wrapped {
				// Newer EC2 actions log their response inside <Action>Response, which carries the requestId.
				inner = cloneMap(inner)
				inner["requestId"] = rec["requestID"]
				resp[k.Name+"Response"] = inner
			} else {
				resp["requestId"] = rec["requestID"]
			}
			rec["responseElements"] = resp
		}
	}
	if k.Source == "s3.amazonaws.com" && a.Kind != "service" && !a.Console {
		if ua, _ := rec["userAgent"].(string); ua != "" && !strings.HasPrefix(ua, "[") {
			rec["userAgent"] = "[" + ua + "]"
		}
	}
}
