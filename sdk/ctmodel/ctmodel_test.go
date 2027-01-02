package ctmodel

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func compact(t *testing.T, v any) string {
	t.Helper()
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

func mustRequest(t *testing.T, svc, op string, v map[string]any) string {
	t.Helper()
	got, err := Request(svc, op, v)
	if err != nil {
		t.Fatal(err)
	}
	return compact(t, got)
}

func mustResponse(t *testing.T, svc, op string, v map[string]any) string {
	t.Helper()
	got, err := Response(svc, op, v)
	if err != nil {
		t.Fatal(err)
	}
	return compact(t, got)
}

// Each case is one protocol's rule set, on a call whose CloudTrail shape the captured coverage runs record.
func TestRequestPerProtocol(t *testing.T) {
	cases := []struct {
		name, svc, op string
		in            map[string]any
		want          string
	}{
		{"awsJson1_1: lowerCamel, map keys kept, sensitive redacted", "kms", "Encrypt",
			map[string]any{"KeyId": "alias/app", "EncryptionContext": map[string]string{"Dept": "a"}, "Plaintext": "aGk="},
			`{"encryptionContext":{"Dept":"a"},"keyId":"alias/app","plaintext":"HIDDEN_DUE_TO_SECURITY_REASONS"}`},
		{"awsJson1_0 (SQS), CloudTrail names accepted as input", "sqs.amazonaws.com", "SendMessage",
			map[string]any{"queueUrl": "https://sqs.example.com/q", "MessageBody": "x", "DelaySeconds": 1},
			`{"delaySeconds":1,"messageBody":"x","queueUrl":"https://sqs.example.com/q"}`},
		{"awsQuery: lists are plain arrays, not member.N", "iam", "CreateUser",
			map[string]any{"UserName": "dev", "Tags": []any{map[string]any{"Key": "team", "Value": "a"}}},
			`{"tags":[{"key":"team","value":"a"}],"userName":"dev"}`},
		{"restJson1: nested structure with a sensitive map", "lambda", "CreateFunction",
			map[string]any{"FunctionName": "f", "Role": "arn", "Environment": map[string]any{"Variables": map[string]any{"A": "b"}}},
			`{"environment":{"variables":"HIDDEN_DUE_TO_SECURITY_REASONS"},"functionName":"f","role":"arn"}`},
		{"ec2Query original: locationNames, items lists", "ec2", "AuthorizeSecurityGroupIngress",
			map[string]any{"GroupId": "sg-1", "IpPermissions": []any{map[string]any{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
				"IpRanges": []any{map[string]any{"CidrIp": "10.0.0.0/8"}}}}},
			`{"groupId":"sg-1","ipPermissions":{"items":[{"fromPort":22,"ipProtocol":"tcp","ipRanges":{"items":[{"cidrIp":"10.0.0.0/8"}]},"toPort":22}]}}`},
		{"ec2Query original: the original API's list names, scalar items, empty set", "ec2", "DescribeInstances",
			map[string]any{"InstanceIds": []string{"i-1", "i-2"}, "Filters": []any{}},
			`{"filterSet":{},"instancesSet":{"items":[{"instanceId":"i-1"},{"instanceId":"i-2"}]}}`},
		{"ec2Query original: Set rule and a TagSpecification's plain tags", "ec2", "CreateVpc",
			map[string]any{"CidrBlock": "10.0.0.0/16", "TagSpecifications": []any{map[string]any{"ResourceType": "vpc", "Tags": []any{map[string]any{"Key": "k", "Value": "v"}}}}},
			`{"cidrBlock":"10.0.0.0/16","tagSpecificationSet":{"items":[{"resourceType":"vpc","tags":[{"key":"k","value":"v"}]}]}}`},
		{"ec2Query newer: <Op>Request wrapper, tags, one element as the object", "ec2", "CreateLaunchTemplate",
			map[string]any{"LaunchTemplateName": "lt", "LaunchTemplateData": map[string]any{"ImageId": "ami-1", "UserData": "eA=="},
				"TagSpecifications": []any{map[string]any{"ResourceType": "launch-template", "Tags": []any{map[string]any{"Key": "k", "Value": "v"}, map[string]any{"Key": "Name", "Value": "n"}}}}},
			`{"CreateLaunchTemplateRequest":{"LaunchTemplateData":{"ImageId":"ami-1","UserData":"<sensitiveDataRemoved>"},"LaunchTemplateName":"lt","TagSpecification":{"ResourceType":"launch-template","Tag":[{"Key":"k","Value":"v","tag":1},{"Key":"Name","Value":"n","tag":2}],"tag":1}}}`},
		{"ec2Query newer: scalar list elements", "ec2", "DescribeAddressTransfers",
			map[string]any{"AllocationIds": []string{"eipalloc-1"}},
			`{"DescribeAddressTransfersRequest":{"AllocationId":{"content":"eipalloc-1","tag":1}}}`},
		{"restXml: bucketName, Host, sub-resource, XML payload with xmlns", "s3", "PutBucketTagging",
			map[string]any{"Bucket": "b", "Host": "b.s3.amazonaws.com", "Tagging": map[string]any{"TagSet": []any{map[string]any{"Key": "k", "Value": "v"}}}},
			`{"Host":"b.s3.amazonaws.com","Tagging":{"TagSet":{"Tag":{"Key":"k","Value":"v"}},"xmlns":"http://s3.amazonaws.com/doc/2006-03-01/"},"bucketName":"b","tagging":""}`},
		{"restXml: header member by its wire name", "s3", "PutBucketAcl",
			map[string]any{"Bucket": "b", "ACL": "public-read"},
			`{"acl":"","bucketName":"b","x-amz-acl":"public-read"}`},
		{"restXml: S3 grant headers nest under accessControlList", "s3", "PutBucketAcl",
			map[string]any{"Bucket": "b", "Host": "b.s3.amazonaws.com", "GrantFullControl": "id=abc", "GrantWrite": "uri=http://acs.amazonaws.com/groups/global/AllUsers"},
			`{"Host":"b.s3.amazonaws.com","accessControlList":{"x-amz-grant-full-control":"id=abc","x-amz-grant-write":"uri=http://acs.amazonaws.com/groups/global/AllUsers"},"acl":"","bucketName":"b"}`},
		{"restXml: S3 grant headers by wire name", "s3", "PutBucketAcl",
			map[string]any{"Bucket": "b", "x-amz-grant-read": "uri=http://acs.amazonaws.com/groups/global/AuthenticatedUsers"},
			`{"accessControlList":{"x-amz-grant-read":"uri=http://acs.amazonaws.com/groups/global/AuthenticatedUsers"},"acl":"","bucketName":"b"}`},
		{"restXml: fixed query value, query member", "s3", "ListObjectsV2",
			map[string]any{"Bucket": "b", "Prefix": "logs/"},
			`{"bucketName":"b","list-type":"2","prefix":"logs/"}`},
		{"restXml: the policy document as bucketPolicy", "s3", "PutBucketPolicy",
			map[string]any{"Bucket": "b", "Policy": "{}"},
			`{"bucketName":"b","bucketPolicy":"{}","policy":""}`},
		{"restXml: an eventName S3 logs for a newer operation", "s3", "PutBucketPublicAccessBlock",
			map[string]any{"Bucket": "b", "PublicAccessBlockConfiguration": map[string]any{"BlockPublicAcls": true}},
			`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"xmlns":"http://s3.amazonaws.com/doc/2006-03-01/"},"bucketName":"b","publicAccessBlock":""}`},
		{"restXml: flattened list", "s3", "PutBucketLifecycle",
			map[string]any{"Bucket": "b", "LifecycleConfiguration": map[string]any{"Rules": []any{map[string]any{"ID": "a", "Status": "Enabled"}, map[string]any{"ID": "b", "Status": "Disabled"}}}},
			`{"LifecycleConfiguration":{"Rule":[{"ID":"a","Status":"Enabled"},{"ID":"b","Status":"Disabled"}],"xmlns":"http://s3.amazonaws.com/doc/2006-03-01/"},"bucketName":"b","lifecycle":""}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := mustRequest(t, c.svc, c.op, c.in); got != c.want {
				t.Errorf("\n got  %s\n want %s", got, c.want)
			}
		})
	}
}

func TestResponsePerProtocol(t *testing.T) {
	cases := []struct {
		name, svc, op string
		in            map[string]any
		want          string
	}{
		{"json", "kms", "CreateKey", map[string]any{"KeyMetadata": map[string]any{"KeyId": "k", "Enabled": true, "KeyUsage": "ENCRYPT_DECRYPT"}},
			`{"keyMetadata":{"enabled":true,"keyId":"k","keyUsage":"ENCRYPT_DECRYPT"}}`},
		{"query keeps the result's structure", "iam", "CreateUser", map[string]any{"User": map[string]any{"UserName": "dev", "Path": "/"}},
			`{"user":{"path":"/","userName":"dev"}}`},
		{"RDS logs its single result unwrapped", "rds", "CreateDBInstance", map[string]any{"DBInstanceIdentifier": "db1", "Engine": "postgres"},
			`{"dBInstanceIdentifier":"db1","engine":"postgres"}`},
		{"ec2 original: locationNames, items, requestId, _return", "ec2", "CreateSecurityGroup",
			map[string]any{"GroupId": "sg-1", "Tags": []any{map[string]any{"Key": "k", "Value": "v"}}, "requestId": "r", "_return": true},
			`{"_return":true,"groupId":"sg-1","requestId":"r","tagSet":{"items":[{"key":"k","value":"v"}]}}`},
		{"ec2 original: Return logged as _return", "ec2", "DeleteSecurityGroup", map[string]any{"Return": true},
			`{"_return":true}`},
		{"ec2 newer: <Op>Response wrapper with xmlns, item lists", "ec2", "CreateFlowLogs",
			map[string]any{"FlowLogIds": []string{"fl-1", "fl-2"}, "requestId": "r"},
			`{"CreateFlowLogsResponse":{"flowLogIdSet":{"item":["fl-1","fl-2"]},"requestId":"r","xmlns":"http://ec2.amazonaws.com/doc/2016-11-15/"}}`},
		{"ec2 newer: empty response list is an empty string, single element an object, enum in wire case", "ec2", "CreateVpcEndpoint",
			map[string]any{"VpcEndpoint": map[string]any{"RouteTableIds": []string{}, "State": "pending", "SubnetIds": []string{"subnet-1"}}},
			`{"CreateVpcEndpointResponse":{"vpcEndpoint":{"routeTableIdSet":"","state":"pending","subnetIdSet":{"item":"subnet-1"}},"xmlns":"http://ec2.amazonaws.com/doc/2016-11-15/"}}`},
		{"ec2 sensitive", "ec2", "CreateKeyPair", map[string]any{"KeyName": "k", "KeyMaterial": "x"},
			`{"keyMaterial":"<sensitiveDataRemoved>","keyName":"k"}`},
		{"rest-xml header output", "s3", "PutObject", map[string]any{"VersionId": "v1"}, `{"x-amz-version-id":"v1"}`},
		{"no output shape", "sqs", "DeleteQueue", nil, `{}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := mustResponse(t, c.svc, c.op, c.in); got != c.want {
				t.Errorf("\n got  %s\n want %s", got, c.want)
			}
		})
	}
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name, svc, op string
		out           bool
		in            map[string]any
		want          string
	}{
		{"unknown service", "nope", "X", false, nil, "no model"},
		{"unknown operation", "kms", "Nope", false, nil, "no operation"},
		{"unknown member", "kms", "Encrypt", false, map[string]any{"KeyID": "k"}, "KeyID: unknown key"},
		{"unknown nested member", "iam", "CreateUser", false, map[string]any{"Tags": []any{map[string]any{"Name": "x"}}}, "tags[0].Name: unknown key"},
		{"unknown S3 member", "s3", "PutBucketAcl", false, map[string]any{"bucket": "b"}, "unknown key"},
		{"member given twice", "kms", "Encrypt", false, map[string]any{"KeyId": "a", "keyId": "b"}, "given twice"},
		{"structure wants an object", "lambda", "CreateFunction", false, map[string]any{"Environment": "x"}, "want an object"},
		{"list wants a list", "iam", "CreateUser", false, map[string]any{"Tags": "x"}, "want a list"},
		{"map wants an object", "kms", "Encrypt", false, map[string]any{"EncryptionContext": []string{"x"}}, "want an object for map"},
		{"string", "kms", "Encrypt", false, map[string]any{"KeyId": 1}, "want a string"},
		{"boolean", "ec2", "CreateVpc", false, map[string]any{"DryRun": "yes"}, "want a boolean"},
		{"number", "sqs", "SendMessage", false, map[string]any{"DelaySeconds": "1"}, "want a integer"},
		{"timestamp", "cloudtrail", "LookupEvents", false, map[string]any{"StartTime": true}, "want a timestamp"},
		{"enum", "kms", "CreateKey", false, map[string]any{"KeyUsage": "SIGN"}, "is not a value of"},
		{"ec2 enum rejects a value that is not an enum value in any case", "ec2", "CreateVpcEndpoint", true,
			map[string]any{"VpcEndpoint": map[string]any{"State": "Nope"}}, "is not a value of"},
		{"no input members", "s3", "ListBuckets", false, map[string]any{"X": 1}, "unknown key"},
		{"no output members", "sqs", "DeleteQueue", true, map[string]any{"X": 1}, "unknown key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var err error
			if c.out {
				_, err = Response(c.svc, c.op, c.in)
			} else {
				_, err = Request(c.svc, c.op, c.in)
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
	if _, err := Response("nope", "X", nil); err == nil {
		t.Error("Response: unknown service")
	}
	m, _ := Load("kms")
	if _, err := m.Response("Nope", nil); err == nil {
		t.Error("Response: unknown operation")
	}
	// Timestamps take strings or numbers.
	if _, err := Request("cloudtrail", "LookupEvents", map[string]any{"StartTime": "2026-12-01T00:00:00Z", "EndTime": 1.79e9}); err != nil {
		t.Error(err)
	}
}

func TestListingAndLookup(t *testing.T) {
	svcs := Services()
	if len(svcs) != 25 || svcs[0] != "apigateway" {
		t.Errorf("services %v", svcs)
	}
	for _, s := range svcs {
		m, err := Load(s)
		if err != nil {
			t.Fatal(err)
		}
		if m.Botocore == "" || len(m.SHA256) != 64 || m.Protocol == "" || len(m.Operations) == 0 {
			t.Errorf("%s: incomplete model header", s)
		}
		for name, op := range m.Operations {
			for _, sh := range []string{op.Input, op.Output} {
				if _, ok := m.Shapes[sh]; sh != "" && !ok {
					t.Errorf("%s %s: shape %s missing", s, name, sh)
				}
			}
		}
		if bySource, _ := Load(m.Source); bySource != m && s != "elb" {
			t.Errorf("%s: not found by eventSource %s", s, m.Source)
		}
	}
	if m, _ := Load("elasticloadbalancing.amazonaws.com"); m.Service != "elbv2" {
		t.Errorf("shared eventSource resolves to %s", m.Service)
	}
	ops, err := Operations("sqs")
	if err != nil || len(ops) != 23 || ops[0] != "AddPermission" {
		t.Errorf("sqs operations %v %v", ops, err)
	}
	if _, err := Operations("nope"); err == nil {
		t.Error("unknown service")
	}
	if op, ok := mustLoad(t, "s3").OperationFor("PutBucketLifecycle"); !ok || op != "PutBucketLifecycleConfiguration" {
		t.Errorf("alias %s %v", op, ok)
	}
	if _, ok := mustLoad(t, "s3").OperationFor("Nope"); ok {
		t.Error("unknown event name")
	}
}

func mustLoad(t *testing.T, s string) *Model {
	t.Helper()
	m, err := Load(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMembers(t *testing.T) {
	ms, err := Members("iam", "CreateUser", false)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, m := range ms {
		paths = append(paths, m.Path)
	}
	want := []string{"path", "permissionsBoundary", "tags", "tags[]", "tags[].key", "tags[].value", "userName"}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("paths %v", paths)
	}
	if !ms[6].Required || ms[6].Name != "UserName" || ms[6].Type != "string" {
		t.Errorf("userName %+v", ms[6])
	}
	find := func(svc, op string, out bool, path string) MemberInfo {
		t.Helper()
		ms, err := Members(svc, op, out)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			if m.Path == path {
				return m
			}
		}
		t.Fatalf("%s %s: no %s in %v", svc, op, path, ms)
		return MemberInfo{}
	}
	if m := find("kms", "Encrypt", false, "plaintext"); !m.Sensitive {
		t.Error("plaintext not sensitive")
	}
	if m := find("kms", "Encrypt", false, "encryptionContext{}"); m.Type != "string" {
		t.Errorf("map value %+v", m)
	}
	if m := find("kms", "CreateKey", false, "keyUsage"); len(m.Enum) == 0 {
		t.Error("no enum")
	}
	find("ec2", "CreateLaunchTemplate", false, "CreateLaunchTemplateRequest.TagSpecification[].Tag[].Key")
	find("ec2", "CreateVpc", false, "tagSpecificationSet[].tags[].key")
	find("ec2", "DeleteSecurityGroup", true, "_return")
	find("rds", "CreateDBInstance", true, "dBInstanceIdentifier")
	find("s3", "PutBucketTagging", false, "Tagging.TagSet[].Key")
	find("s3", "PutBucketTagging", false, "bucketName")
	// A shape that contains itself is listed once per path.
	if ms, err := Members("wafv2", "CreateWebACL", false); err != nil || len(ms) == 0 {
		t.Errorf("recursive %d %v", len(ms), err)
	}
	if ms, err := Members("s3", "ListBuckets", false); err != nil || len(ms) == 0 {
		t.Errorf("ListBuckets input %v %v", ms, err)
	}
	if ms, err := Members("sqs", "DeleteQueue", true); err != nil || ms != nil {
		t.Errorf("no output %v %v", ms, err)
	}
	if _, err := Members("nope", "X", false); err == nil {
		t.Error("unknown service")
	}
	if _, err := Members("kms", "Nope", false); err == nil {
		t.Error("unknown operation")
	}
}

func TestCheck(t *testing.T) {
	cases := []struct {
		name, svc, op string
		out           bool
		rec           map[string]any
		want          string
	}{
		{"json clean", "kms", "Encrypt", false, map[string]any{"keyId": "k", "encryptionContext": map[string]any{"A": "b"}}, ``},
		{"json case and unknown", "kms", "Encrypt", false, map[string]any{"KeyId": "k", "foo": 1}, `KeyId (case: want keyId)|foo (unknown)`},
		{"json nested list", "iam", "CreateUser", false, map[string]any{"tags": []any{map[string]any{"Key": "a"}}}, `tags[].Key (case: want key)`},
		{"no input shape", "s3", "ListBuckets", false, map[string]any{"Host": "s3.amazonaws.com"}, ``},
		{"no output shape", "sqs", "DeleteQueue", true, map[string]any{"x": 1}, `x (unknown)`},
		{"rds unwrapped", "rds", "CreateDBInstance", true, map[string]any{"dBInstanceIdentifier": "d", "bogus": 1}, `bogus (unknown)`},
		{"ec2 original", "ec2", "DescribeInstances", false,
			map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"instanceId": "i", "x": 1}}}, "filterSet": map[string]any{"extra": 1}},
			`filterSet.extra (unknown)|instancesSet[].x (unknown)`},
		{"ec2 plain array where items are logged", "ec2", "DescribeInstances", false, map[string]any{"instancesSet": []any{"i"}}, `instancesSet (unknown)`},
		{"ec2 response", "ec2", "CreateSecurityGroup", true, map[string]any{"groupId": "g", "requestId": "r", "_return": true, "tagSet": map[string]any{"items": []any{map[string]any{"key": "k"}}}}, ``},
		{"ec2 wrapped", "ec2", "CreateLaunchTemplate", false,
			map[string]any{"CreateLaunchTemplateRequest": map[string]any{"LaunchTemplateName": "n", "TagSpecification": map[string]any{"ResourceType": "x", "tag": 1, "Tag": []any{map[string]any{"Key": "k", "tag": 1}}}}},
			``},
		{"ec2 wrapped scalar", "ec2", "DescribeAddressTransfers", false,
			map[string]any{"DescribeAddressTransfersRequest": map[string]any{"AllocationId": map[string]any{"content": "a", "tag": 1, "odd": 1}}},
			`DescribeAddressTransfersRequest.AllocationId[].odd (unknown)`},
		{"ec2 wrapped refused", "ec2", "DescribeFlowLogs", false, map[string]any{"DescribeFlowLogsRequest": ""}, ``},
		{"ec2 wrapper missing", "ec2", "DescribeFlowLogs", false, map[string]any{"maxResults": 5}, `DescribeFlowLogsRequest (missing)|maxResults (unknown)`},
		{"ec2 wrapped response", "ec2", "CreateFlowLogs", true,
			map[string]any{"CreateFlowLogsResponse": map[string]any{"requestId": "r", "xmlns": "x", "flowLogIdSet": map[string]any{"item": "a", "items": 1}}},
			`CreateFlowLogsResponse.flowLogIdSet.items (unknown)`},
		{"ec2 scalar item key", "ec2", "DescribeInstances", false,
			map[string]any{"instancesSet": map[string]any{"items": []any{map[string]any{"InstanceId": "i"}}}},
			`instancesSet[].InstanceId (case: want instanceId)`},
		{"s3", "s3", "PutBucketAcl", false,
			map[string]any{"bucketName": "b", "Host": "h", "acl": "", "AccessControlPolicy": map[string]any{"xmlns": "x", "AccessControlList": map[string]any{"Grant": map[string]any{"Grantee": map[string]any{"xmlns:xsi": "y", "xsi:type": "CanonicalUser", "ID": "i"}, "Permission": "READ"}}}, "BucketName": 1},
			`BucketName (case: want bucketName)`},
		{"s3 grant headers under accessControlList", "s3", "PutBucketAcl", false,
			map[string]any{"bucketName": "b", "Host": "h", "acl": "", "accessControlList": map[string]any{"x-amz-grant-full-control": "id=abc", "x-amz-grant-write": "uri=http://acs.amazonaws.com/groups/global/AllUsers"}},
			``},
		{"s3 grant header in the wrong place or name", "s3", "PutBucketAcl", false,
			map[string]any{"bucketName": "b", "accessControlList": map[string]any{"x-amz-grant-full-control": "id=abc", "x-amz-grant-nope": "id=x"}, "x-amz-grant-write": "uri=u"},
			`accessControlList.x-amz-grant-nope (unknown)|x-amz-grant-write (unknown)`},
		{"s3 flattened and wrong list element", "s3", "PutBucketLifecycle", false,
			map[string]any{"bucketName": "b", "LifecycleConfiguration": map[string]any{"Rule": []any{map[string]any{"ID": "a", "Nope": 1}}}, "lifecycle": ""},
			`LifecycleConfiguration.Rule[].Nope (unknown)`},
		{"s3 xml list", "s3", "PutBucketTagging", false,
			map[string]any{"bucketName": "b", "Tagging": map[string]any{"TagSet": map[string]any{"Tag": map[string]any{"Key": "k"}, "Other": 1}}},
			`Tagging.TagSet.Other (unknown)`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fn := CheckRequest
			if c.out {
				fn = CheckResponse
			}
			got, err := fn(c.svc, c.op, c.rec)
			if err != nil {
				t.Fatal(err)
			}
			var parts []string
			for _, m := range got {
				parts = append(parts, m.String())
			}
			if s := strings.Join(parts, "|"); s != c.want {
				t.Errorf("\n got  %s\n want %s", s, c.want)
			}
		})
	}
	if _, err := CheckRequest("nope", "X", nil); err == nil {
		t.Error("unknown service")
	}
	if _, err := CheckResponse("kms", "Nope", nil); err == nil {
		t.Error("unknown operation")
	}
}

// Every request the model can describe round-trips: what Request builds, Check accepts.
func TestRequestThenCheck(t *testing.T) {
	for _, c := range []struct {
		svc, op string
		in      map[string]any
	}{
		{"ec2", "CreateLaunchTemplate", map[string]any{"LaunchTemplateName": "lt", "TagSpecifications": []any{map[string]any{"ResourceType": "launch-template", "Tags": []any{map[string]any{"Key": "k", "Value": "v"}}}}}},
		{"ec2", "DescribeInstances", map[string]any{"InstanceIds": []string{"i-1"}, "Filters": []any{map[string]any{"Name": "n", "Values": []string{"a", "b"}}}}},
		{"s3", "PutBucketTagging", map[string]any{"Bucket": "b", "Host": "h", "Tagging": map[string]any{"TagSet": []any{map[string]any{"Key": "k", "Value": "v"}}}}},
		{"s3", "PutBucketAcl", map[string]any{"Bucket": "b", "Host": "h", "GrantFullControl": "id=abc", "GrantRead": "uri=http://acs.amazonaws.com/groups/global/AuthenticatedUsers"}},
		{"wafv2", "CreateIPSet", map[string]any{"Name": "n", "Scope": "REGIONAL", "IPAddressVersion": "IPV4", "Addresses": []string{"192.0.2.0/24"}}},
		{"elbv2", "CreateLoadBalancer", map[string]any{"Name": "lb", "Subnets": []string{"subnet-1"}}},
		{"cloudfront", "CreateDistribution", map[string]any{"DistributionConfig": map[string]any{"CallerReference": "r", "Comment": "c", "Enabled": true,
			"Origins": map[string]any{"Quantity": 1, "Items": []any{map[string]any{"Id": "o", "DomainName": "origin.example.com"}}}}}},
	} {
		got, err := Request(c.svc, c.op, c.in)
		if err != nil {
			t.Fatal(err)
		}
		mism, err := CheckRequest(c.svc, c.op, got)
		if err != nil || len(mism) > 0 {
			t.Errorf("%s %s: %v %v in %s", c.svc, c.op, mism, err, compact(t, got))
		}
	}
}

func TestEC2Wrapped(t *testing.T) {
	m := mustLoad(t, "ec2")
	for op, want := range map[string]bool{"RunInstances": false, "CreateLaunchTemplate": true, "DescribeHosts": true, "CreateVpnConnectionRoute": false, "Nope": false} {
		if got := m.EC2Wrapped(op); got != want {
			t.Errorf("%s: %v", op, got)
		}
	}
	if subresources("/{Bucket}") != nil || subresources("/{Bucket}?") != nil {
		t.Error("no sub-resource")
	}
	if lowerFirst("") != "" || upperFirst("") != "" {
		t.Error("empty")
	}
	if m.redacted() != RedactedEC2 || mustLoad(t, "kms").redacted() != Redacted {
		t.Error("redaction marker")
	}
}
