package aws

import (
	"crypto/sha256"
	"encoding/hex"
)

// allUsersURI is the S3 group grantee that means anyone on the internet; logDeliveryURI is the group S3 server
// access logging writes as (https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html).
const (
	allUsersURI    = "http://acs.amazonaws.com/groups/global/AllUsers"
	logDeliveryURI = "http://acs.amazonaws.com/groups/s3/LogDelivery"
)

// publicReadACL returns PutBucketAcl request parameters that make a bucket publicly readable: the owner keeps
// FULL_CONTROL and the AllUsers group gains READ, written as CloudTrail records an AccessControlPolicy body (the
// canned "acl" field stays empty, as it does when a policy body is sent). The owner's canonical id is derived from
// the account id rather than drawn from the RNG, so adding it leaves every other event unchanged.
func publicReadACL(account, bucket string) map[string]any {
	return aclParams(account, bucket, map[string]any{"Grantee": groupGrantee(allUsersURI), "Permission": "READ"})
}

// logDeliveryGrant returns PutBucketAcl request parameters that let S3 server access logging write to a bucket:
// the owner keeps FULL_CONTROL and the LogDelivery group gains WRITE and READ_ACP, the grants the legacy
// log-delivery-write canned ACL gives.
func logDeliveryGrant(account, bucket string) map[string]any {
	return aclParams(account, bucket, map[string]any{"Grantee": groupGrantee(logDeliveryURI), "Permission": "WRITE"},
		map[string]any{"Grantee": groupGrantee(logDeliveryURI), "Permission": "READ_ACP"})
}

const xsi = "http://www.w3.org/2001/XMLSchema-instance"

func groupGrantee(uri string) map[string]any {
	return map[string]any{"xmlns:xsi": xsi, "xsi:type": "Group", "URI": uri}
}

// aclParams is a PutBucketAcl request body: the owner's FULL_CONTROL, then grants.
func aclParams(account, bucket string, grants ...any) map[string]any {
	sum := sha256.Sum256([]byte("canonical-user:" + account))
	owner := hex.EncodeToString(sum[:])
	all := append([]any{map[string]any{
		"Grantee":    map[string]any{"xmlns:xsi": xsi, "xsi:type": "CanonicalUser", "ID": owner},
		"Permission": "FULL_CONTROL",
	}}, grants...)
	return map[string]any{
		"bucketName": bucket,
		"Host":       bucket + ".s3.amazonaws.com",
		"acl":        "",
		"AccessControlPolicy": map[string]any{
			"xmlns":             "http://s3.amazonaws.com/doc/2006-03-01/",
			"Owner":             map[string]any{"ID": owner},
			"AccessControlList": map[string]any{"Grant": all},
		},
	}
}
