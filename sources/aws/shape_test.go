package aws

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestShapeValues checks the per-service details record adds, by value: S3 additionalEventData and bracketed
// user agents, STS ExtendedRequestId and RequestDetails, and EC2 write responses that repeat the requestID.
func TestShapeValues(t *testing.T) {
	seen := map[string]int{}
	for _, e := range run(t, 8000, 1, 1) {
		if e.Label.Lookalike == "api_run" {
			continue // an API run keeps the values its capture logged (presigned and anonymous S3 calls, EC2's own response shapes): apirun_test checks them
		}
		r := rec(e)
		src, name := r["eventSource"], r["eventName"].(string)
		ad, _ := r["additionalEventData"].(map[string]any)
		ident, _ := r["userIdentity"].(map[string]any)
		switch {
		case src == "s3.amazonaws.com" && r["eventType"] == "AwsApiCall":
			seen["s3"]++
			if ad["SignatureVersion"] != "SigV4" || ad["AuthenticationMethod"] != "AuthHeader" {
				t.Fatalf("S3 %s additionalEventData %v", name, ad)
			}
			if id, _ := ad["x-amz-id-2"].(string); len(id) == 0 {
				t.Fatalf("S3 %s without x-amz-id-2", name)
			} else if _, err := base64.StdEncoding.DecodeString(id); err != nil {
				t.Fatalf("x-amz-id-2 %q is not base64", id)
			}
			if s, e := ad["startTime"].(int64), ad["endTime"].(int64); s >= e {
				t.Fatalf("S3 %s startTime %d not before endTime %d", name, s, e)
			}
			status := ad["httpStatusCode"].(int)
			if (r["errorCode"] == nil) != (status < 300) {
				t.Fatalf("S3 %s httpStatusCode %d with errorCode %v", name, status, r["errorCode"])
			}
			ua := r["userAgent"].(string)
			if _, inv := ident["invokedBy"]; !inv && r["sessionCredentialFromConsole"] == nil && !strings.HasPrefix(ua, "[") {
				t.Fatalf("S3 %s client user agent %q not bracketed", name, ua)
			}
		case src == "sts.amazonaws.com" && stsDetailed[name]:
			seen["sts"]++
			rd, _ := ad["RequestDetails"].(map[string]any)
			if ad["ExtendedRequestId"] == "" || rd["awsServingRegion"] != r["awsRegion"] || rd["endpointType"] != "regional" {
				t.Fatalf("STS %s additionalEventData %v", name, ad)
			}
		case src == "ec2.amazonaws.com" && r["readOnly"] == false && r["errorCode"] == nil && r["eventType"] == "AwsApiCall":
			if resp, ok := r["responseElements"].(map[string]any); ok {
				seen["ec2"]++
				if inner, wrapped := resp[name+"Response"].(map[string]any); wrapped {
					resp = inner // newer actions carry the requestId inside <Action>Response
				}
				if resp["requestId"] != r["requestID"] {
					t.Fatalf("EC2 %s responseElements.requestId %v, record requestID %v", name, resp["requestId"], r["requestID"])
				}
			}
		}
	}
	for _, k := range []string{"s3", "sts", "ec2"} {
		if seen[k] == 0 {
			t.Errorf("no %s record checked", k)
		}
	}
}
