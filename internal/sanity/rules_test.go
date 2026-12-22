package sanity_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
	"github.com/LuD1161/SimpleEvents/internal/sanity"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Every rule is proven able to fail: for each one a real generated record (or that record corrected where the
// generator has a known finding) passes, and crafted bad variants of it are rejected.

var (
	poolOnce sync.Once
	pool     []core.Ev
	poolPlan engine.Plan
)

// samples generates a small run with every source and every scenario once, to draw real records from.
func samples(t *testing.T) []core.Ev {
	t.Helper()
	poolOnce.Do(func() {
		w := world.Default()
		reg := core.Default.For(w)
		mix := []core.Weighted{{Name: "aws", Weight: 0.5}, {Name: "gcp", Weight: 0.25}, {Name: "okta", Weight: 0.25},
			{Name: "github", Weight: 0.1}, {Name: "workspace", Weight: 0.1}}
		names := map[string]bool{"aws": true, "gcp": true, "okta": true, "github": true, "workspace": true}
		poolPlan = engine.Plan{Count: 20000, Start: runEnd - 7*runDay, End: runEnd, Mix: mix, Scenarios: reg.Selectable(names), PerScenario: 1}
		it, err := engine.Generate(reg, core.NewCtxWorld(7, w), poolPlan)
		if err != nil {
			panic(err)
		}
		for _, e := range it {
			if !e.Label.Duplicate && !e.NoEvent {
				pool = append(pool, *e)
			}
		}
	})
	return pool
}

// pick returns a copy of the first sample of source whose decoded record satisfies f, and that record.
func pick(t *testing.T, source string, f func(m map[string]any) bool) (core.Ev, map[string]any) {
	t.Helper()
	for _, e := range samples(t) {
		if e.Source != source {
			continue
		}
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		if f == nil || f(r.M) {
			return e, r.M
		}
	}
	t.Fatalf("no %s sample matches", source)
	return core.Ev{}, nil
}

// clone deep-copies a decoded record.
func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		panic(err)
	}
	return out
}

// set writes v at a dotted path, creating objects on the way; a numeric segment indexes an array. A nil v with
// del true removes the key.
func setp(m map[string]any, path string, v any, del bool) {
	parts := strings.Split(path, ".")
	var cur any = m
	for i, k := range parts {
		last := i == len(parts)-1
		switch c := cur.(type) {
		case map[string]any:
			if last {
				if del {
					delete(c, k)
				} else {
					c[k] = v
				}
				return
			}
			if _, ok := c[k]; !ok || c[k] == nil {
				c[k] = map[string]any{}
			}
			cur = c[k]
		case []any:
			n, _ := strconv.Atoi(k)
			if last {
				c[n] = v
				return
			}
			cur = c[n]
		}
	}
}

func set(path string, v any) func(m map[string]any) {
	return func(m map[string]any) { setp(m, path, v, false) }
}
func del(path string) func(m map[string]any) {
	return func(m map[string]any) { setp(m, path, nil, true) }
}

func both(fs ...func(m map[string]any)) func(m map[string]any) {
	return func(m map[string]any) {
		for _, f := range fs {
			f(m)
		}
	}
}

func eq(path, want string) func(m map[string]any) bool {
	return func(m map[string]any) bool { return strVal(m, path) == want }
}

func strVal(m any, path string) string {
	cur := m
	for _, k := range strings.Split(path, ".") {
		switch c := cur.(type) {
		case map[string]any:
			cur = c[k]
		case []any:
			n, _ := strconv.Atoi(k)
			if n >= len(c) {
				return ""
			}
			cur = c[n]
		default:
			return ""
		}
	}
	s, _ := cur.(string)
	return s
}

func and(fs ...func(m map[string]any) bool) func(m map[string]any) bool {
	return func(m map[string]any) bool {
		for _, f := range fs {
			if !f(m) {
				return false
			}
		}
		return true
	}
}

func rule(t *testing.T, id string) sanity.Rule {
	t.Helper()
	for _, r := range sanity.All() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no rule %s", id)
	return sanity.Rule{}
}

func run(t *testing.T, id string, evs ...core.Ev) []sanity.Violation {
	t.Helper()
	return sanity.Check(evs, sanity.Options{Rules: []sanity.Rule{rule(t, id)}, Start: poolPlan.Start, End: poolPlan.End})
}

func withRecord(e core.Ev, m map[string]any) core.Ev {
	e.Record = m
	return e
}

type ruleCase struct {
	rule   string
	source string
	pick   func(m map[string]any) bool
	good   func(m map[string]any)   // optional correction of a known generator finding
	bad    []func(m map[string]any) // each must be rejected
	badEv  []func(e *core.Ev)       // mutations of the event itself
	badRun bool                     // the same record twice must be rejected (uniqueness)
}

const (
	awsK = "aws.cloudtrail"
	gcpK = "gcp.audit"
	okK  = "okta.system_log"
	ghK  = "github.audit"
	wsK  = "google.workspace"
)

var cases = []ruleCase{
	// AWS CloudTrail
	{rule: "aws.arn_syntax", source: awsK, pick: eq("userIdentity.type", "AssumedRole"), bad: []func(map[string]any){
		set("userIdentity.sessionContext.sessionIssuer.arn", "arn:aws:iam:us-east-1:111111111111:role/app"),
		set("userIdentity.arn", "arn:aws:sts::111111111111:assumed-role/app"),
		set("requestParameters.policyArn", "arn:aws:iam::aws:role/AdministratorAccess"),
		set("resources", []any{map[string]any{"ARN": "arn:aws:s3:us-east-1:111111111111:bucket"}}),
		set("resources", []any{map[string]any{"ARN": "arn:aws:lambda:::function:x"}}),
		set("resources", []any{map[string]any{"ARN": "arn:aws:ec2:us-east-1:111111111111:security-group/web"}}),
		set("resources", []any{map[string]any{"ARN": "arn:aws:ssm:us-east-1:111111111111:parameter//app"}}),
		set("resources", []any{map[string]any{"ARN": "not-an-arn"}}),
	}},
	{rule: "aws.arn_account", source: awsK, pick: func(m map[string]any) bool { r, _ := m["resources"].([]any); return len(r) > 0 },
		bad: []func(map[string]any){
			set("resources.0.accountId", "999999999999"),
			set("resources.0.ARN", "arn:aws:iam::333333333333:role/x"),
		}},
	// AWS Organizations on a call it refuses a member account: the management account (a documentation example
	// account in a run) hidden in resources[].accountId.
	{rule: "aws.arn_account", source: awsK, pick: func(m map[string]any) bool { r, _ := m["resources"].([]any); return len(r) > 0 },
		good: both(set("eventSource", "organizations.amazonaws.com"), set("resources", []any{map[string]any{
			"ARN": "arn:aws:organizations::123456789012:account/o-exampleorgid/111111111111", "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS",
			"type": "AWS::Organizations::Account"}})),
		bad: []func(map[string]any){
			// Another service's record gets neither exception.
			both(set("eventSource", "iam.amazonaws.com"), set("resources", []any{map[string]any{"ARN": "arn:aws:iam::111111111111:role/x", "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS"}})),
			both(set("eventSource", "iam.amazonaws.com"), set("resources", []any{map[string]any{"ARN": "arn:aws:iam::123456789012:role/x", "accountId": "123456789012"}})),
			set("resources", []any{map[string]any{"ARN": "arn:aws:organizations::123456789012:organization/o-exampleorgid", "accountId": "111111111111"}}),
			set("resources", []any{map[string]any{"ARN": "arn:aws:organizations::333333333333:organization/o-exampleorgid", "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS"}}),
		}},
	// IAM Identity Center names another account's identity store in resources[] (an example account of the
	// documentation in an API run) and hides its owner when it denies the call.
	{rule: "aws.arn_account", source: awsK, pick: func(m map[string]any) bool { r, _ := m["resources"].([]any); return len(r) > 0 },
		good: both(set("eventSource", "identitystore.amazonaws.com"), set("resources", []any{map[string]any{"ARN": "arn:aws:identitystore::123456789012:identitystore/d-0123456789", "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS"}})),
		bad: []func(map[string]any){
			set("resources.0.ARN", "arn:aws:identitystore::999999999999:identitystore/d-0123456789"),
			set("resources.0.accountId", "111111111111"),
		}},
	{rule: "aws.identity_account", source: awsK, pick: func(m map[string]any) bool {
		return eq("userIdentity.type", "AssumedRole")(m) && eq("userIdentity.accountId", "111111111111")(m)
	}, bad: []func(map[string]any){
		set("recipientAccountId", "999999999999"),
		set("userIdentity.accountId", "222222222222"),
	}},
	{rule: "aws.region", source: awsK, pick: eq("eventSource", "ec2.amazonaws.com"), bad: []func(map[string]any){
		set("awsRegion", "us-east-7"), set("awsRegion", "ap-south-2"),
	}},
	{rule: "aws.global_service_region", source: awsK, pick: eq("eventSource", "iam.amazonaws.com"), bad: []func(map[string]any){
		set("awsRegion", "eu-west-1"),
		both(set("eventSource", "organizations.amazonaws.com"), set("awsRegion", "us-west-2")),
		both(set("eventSource", "sts.amazonaws.com"), set("tlsDetails.clientProvidedHostHeader", "sts.amazonaws.com"), set("awsRegion", "us-west-2")),
		both(set("eventSource", "sts.amazonaws.com"), set("tlsDetails.clientProvidedHostHeader", "sts.eu-west-1.amazonaws.com"), set("awsRegion", "us-east-1")),
	}},
	{rule: "aws.access_key_prefix", source: awsK, pick: eq("userIdentity.type", "AssumedRole"), bad: []func(map[string]any){
		set("userIdentity.accessKeyId", "AKIAEXAMPLEABCDEFGHI"),
		set("userIdentity.accessKeyId", "ASIA1234"),
		both(set("userIdentity.type", "IAMUser"), del("userIdentity.sessionContext"), set("userIdentity.accessKeyId", "ASIAEXAMPLEABCDEFGHI")),
	}},
	{rule: "aws.user_identity_type", source: awsK, pick: eq("userIdentity.type", "AssumedRole"), bad: []func(map[string]any){
		set("userIdentity.sessionContext.sessionIssuer.type", "IAMUser"),
		set("userIdentity.principalId", "AROAEXAMPLEOTHER:someone"),
		set("userIdentity.sessionContext.sessionIssuer.arn", "arn:aws:iam::111111111111:role/other-role"),
		set("userIdentity.arn", "arn:aws:iam::111111111111:user/x"),
		both(set("userIdentity.type", "Root")),
		both(set("userIdentity.type", "IAMUser")),
		both(set("userIdentity.type", "AWSService")),
		both(set("userIdentity.type", "FederatedUser")),
		set("userIdentity.type", "Robot"),
	}},
	{rule: "aws.event_id_uuid", source: awsK, badRun: true, bad: []func(map[string]any){
		set("eventID", "not-a-uuid"), set("eventID", "875F755E-6169-4C45-A05B-8215F6D53645"),
	}},
	{rule: "aws.request_id_format", source: awsK, pick: eq("eventSource", "s3.amazonaws.com"),
		good: set("requestID", "47B8E8D397DCE7A6"),
		bad:  []func(map[string]any){set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1"), set("requestID", "47b8e8d397dce7a6")}},
	{rule: "aws.request_id_format", source: awsK, pick: eq("eventSource", "ec2.amazonaws.com"),
		bad: []func(map[string]any){set("requestID", "47B8E8D397DCE7A6")}},
	// Secrets Manager composes requestIDs: a service event's names the secret, a batch call's children carry the
	// call's own and the secret.
	{rule: "aws.request_id_format", source: awsK, pick: and(eq("eventSource", "ec2.amazonaws.com"), func(m map[string]any) bool { return strVal(m, "requestID") != "" }),
		good: both(set("eventSource", "secretsmanager.amazonaws.com"), set("eventType", "AwsServiceEvent"),
			set("requestID", "Rotation-arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf-1f2e3d4c-5b6a-7890-abcd-ef1234567890")),
		bad: []func(map[string]any){
			set("requestID", "Rotation-arn:aws:iam::111111111111:role/app"),
			set("requestID", "SecretDeleteMessage:arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf"),
			both(set("eventSource", "kms.amazonaws.com"), set("requestID", "Rotation-arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf-1f2e3d4c-5b6a-7890-abcd-ef1234567890")),
			both(set("eventType", "AwsApiCall"), set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1:app:1")),
		}},
	// The scope alone as an identity: an instance agent's OpenDataChannel, under the credentials issued to the
	// instance, with no session.
	{rule: "aws.user_identity_type", source: awsK, pick: eq("userIdentity.type", "AssumedRole"),
		good: both(del("userIdentity.arn"), del("userIdentity.principalId"), del("userIdentity.sessionContext"), del("userIdentity.accessKeyId"),
			set("userIdentity.inScopeOf", map[string]any{})),
		bad: []func(map[string]any){
			set("userIdentity.arn", "arn:aws:sts::111111111111:assumed-role/app/session"),
			set("userIdentity.principalId", "AROAEXAMPLE:s"),
			set("userIdentity.inScopeOf", map[string]any{"credentialsIssuedTo": "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef0"}),
			del("userIdentity.inScopeOf"),
		}},
	{rule: "aws.read_only", source: awsK, pick: eq("eventName", "DescribeInstances"), bad: []func(map[string]any){
		set("readOnly", false), set("readOnly", "true"),
		both(set("eventName", "AssumeRole"), set("readOnly", false)),
		both(set("eventSource", "kms.amazonaws.com"), set("eventName", "Decrypt"), set("readOnly", false)),
		both(set("eventName", "PutBucketPolicy"), set("readOnly", true)),
		both(set("eventName", "ValidateResourcePolicy"), set("readOnly", false)),
		both(set("eventName", "RotateSecret"), set("readOnly", true)),
	}},
	// SSM's coverage run: a data channel opened, a session resumed and a parameter labelled are writes, and the patch
	// snapshot of an instance is logged readOnly false.
	{rule: "aws.read_only", source: awsK, pick: eq("eventName", "DescribeInstances"),
		good: both(set("eventSource", "ssm.amazonaws.com"), set("eventName", "GetDeployablePatchSnapshotForInstance"), set("readOnly", false)),
		bad: []func(map[string]any){
			set("readOnly", true),
			both(set("eventName", "OpenDataChannel"), set("readOnly", true)),
			both(set("eventName", "ResumeSession"), set("readOnly", true)),
			both(set("eventName", "LabelParameterVersion"), set("readOnly", true)),
		}},
	// ECR's coverage run: an account setting written is logged read-only, a pull-through cache rule validated is
	// not, as the capture logs them.
	{rule: "aws.read_only", source: awsK, pick: eq("eventName", "DescribeInstances"),
		good: both(set("eventSource", "ecr.amazonaws.com"), set("eventName", "PutAccountSetting"), set("readOnly", true)),
		bad: []func(map[string]any){
			set("readOnly", false),
			both(set("eventName", "ValidatePullThroughCacheRule"), set("readOnly", true)),
		}},
	// CloudWatch Logs' coverage run: a query started or stopped and a live tail are reads of log data.
	{rule: "aws.read_only", source: awsK, pick: eq("eventName", "DescribeInstances"),
		good: both(set("eventSource", "logs.amazonaws.com"), set("eventName", "StartQuery"), set("readOnly", true)),
		bad: []func(map[string]any){
			both(set("eventSource", "logs.amazonaws.com"), set("eventName", "StartLiveTail"), set("readOnly", false)),
			both(set("eventSource", "logs.amazonaws.com"), set("eventName", "StopQuery"), set("readOnly", false)),
		}},
	// EC2's monitoring of an instance, a reboot and a diagnostic interrupt are writes, as the coverage capture
	// logs them: the rule reads their names now.
	{rule: "aws.read_only", source: awsK, pick: eq("eventName", "DescribeInstances"),
		good: both(set("eventName", "MonitorInstances"), set("readOnly", false)),
		bad: []func(map[string]any){
			set("readOnly", true),
			both(set("eventName", "UnmonitorInstances"), set("readOnly", true)),
			both(set("eventName", "RebootInstances"), set("readOnly", true)),
			both(set("eventName", "SendDiagnosticInterrupt"), set("readOnly", true)),
		}},
	{rule: "aws.error_fields", source: awsK, pick: eq("errorCode", "AccessDenied"), bad: []func(map[string]any){
		set("responseElements", map[string]any{"x": "y"}), del("errorCode"), del("errorMessage"),
	}},
	// SSM logs some failures with the code alone; a denial still has IAM's text.
	{rule: "aws.error_fields", source: awsK, pick: eq("errorCode", "AccessDenied"),
		good: both(set("eventSource", "ssm.amazonaws.com"), set("errorCode", "ParameterNotFound"), set("errorMessage", nil), set("responseElements", nil)),
		bad: []func(map[string]any){
			set("eventSource", "s3.amazonaws.com"),
			set("errorCode", "AccessDenied"),
		}},
	// CloudWatch logs a missing alarm or mute rule with the code alone; a denial still has IAM's text.
	{rule: "aws.error_fields", source: awsK, pick: eq("errorCode", "AccessDenied"),
		good: both(set("eventSource", "monitoring.amazonaws.com"), set("errorCode", "ResourceNotFound"), set("errorMessage", nil), set("responseElements", nil)),
		bad: []func(map[string]any){
			set("errorCode", "AccessDenied"),
		}},
	// A Secrets Manager failure names the secret in responseElements; its RotationFailed event has the message alone.
	{rule: "aws.error_fields", source: awsK, pick: eq("errorCode", "AccessDenied"),
		good: both(set("eventSource", "secretsmanager.amazonaws.com"), set("errorCode", "ResourceExistsException"),
			set("responseElements", map[string]any{"arn": "arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf"})),
		bad: []func(map[string]any){
			set("errorCode", "AccessDenied"),
			set("eventSource", "s3.amazonaws.com"),
			set("errorMessage", nil),
		}},
	{rule: "aws.error_fields", source: awsK, pick: eq("errorCode", "AccessDenied"),
		good: both(set("eventSource", "secretsmanager.amazonaws.com"), set("eventType", "AwsServiceEvent"), del("errorCode")),
		bad: []func(map[string]any){
			set("eventType", "AwsApiCall"),
			set("eventSource", "kms.amazonaws.com"),
			both(set("errorCode", "ResourceNotFoundException"), set("errorMessage", nil)),
		}},
	{rule: "aws.read_response_null", source: awsK, pick: and(eq("eventName", "DescribeInstances")), bad: []func(map[string]any){
		set("responseElements", map[string]any{"reservationSet": map[string]any{}}),
	}},
	// The identity store logs what its reads found.
	{rule: "aws.read_response_null", source: awsK, pick: and(eq("eventName", "DescribeInstances")),
		good: both(set("eventSource", "identitystore.amazonaws.com"), set("responseElements", map[string]any{"groupId": "x"})),
		bad: []func(map[string]any){
			set("eventSource", "sso.amazonaws.com"),
		}},
	{rule: "aws.event_time", source: awsK, bad: []func(map[string]any){
		set("eventTime", "2026-10-25 00:00:00"), set("eventTime", "2026-10-25T00:00:00.000Z"), set("eventTime", "2001-01-01T00:00:00Z"),
	}},
	{rule: "aws.source_ip", source: awsK, pick: eq("userIdentity.type", "AWSService"), bad: []func(map[string]any){
		set("sourceIPAddress", "somewhere"), set("sourceIPAddress", "203.0.113.5"),
	}},
	{rule: "aws.user_agent_service", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventSource", "ec2.amazonaws.com")(m) && strings.Contains(strVal(m, "userAgent"), " api/ec2#")
	}, bad: []func(map[string]any){
		set("eventSource", "kms.amazonaws.com"),
		set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 api/ec2#1.182.0 exec-env/AWS_ECS_FARGATE"),
		set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 exec-env/AWS_Lambda_provided.al2023 api/ec2#1.182.0"),
		set("userAgent", "aws-cli/2.17.50 ua/2.0 md/command#iam.list-roles"),
	}},
	{rule: "aws.error_code_family", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventSource", "ec2.amazonaws.com")(m) && strVal(m, "errorCode") != ""
	}, bad: []func(map[string]any){
		set("errorCode", "AccessDenied"), both(set("eventSource", "kms.amazonaws.com"), set("errorCode", "Client.UnauthorizedOperation")),
	}},
	{rule: "aws.get_caller_identity_allowed", source: awsK, pick: eq("eventName", "GetCallerIdentity"), bad: []func(map[string]any){
		both(set("errorCode", "AccessDenied"), set("errorMessage", "denied")),
	}},
	{rule: "aws.permission_set_grants", source: awsK, pick: func(m map[string]any) bool {
		return strings.HasPrefix(strVal(m, "userIdentity.sessionContext.sessionIssuer.userName"), "AWSReservedSSO_ReadOnlyAccess_") &&
			strVal(m, "errorCode") == "" && eq("eventType", "AwsApiCall")(m)
	}, bad: []func(map[string]any){
		both(set("eventSource", "kms.amazonaws.com"), set("eventName", "Decrypt")),
		both(set("eventSource", "secretsmanager.amazonaws.com"), set("eventName", "GetSecretValue")),
		set("readOnly", false),
		both(set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_PowerUserAccess_1b2c3d4e5f6a7b8c"),
			set("eventSource", "iam.amazonaws.com"), set("eventName", "GetRole")),
	}},
	{rule: "aws.iam_host", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventSource", "iam.amazonaws.com")(m) && strVal(m, "tlsDetails.clientProvidedHostHeader") != ""
	}, bad: []func(map[string]any){set("tlsDetails.clientProvidedHostHeader", "iam.us-east-1.amazonaws.com")}},
	{rule: "aws.create_user_response", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventName", "CreateUser")(m) && strVal(m, "errorCode") == ""
	}, bad: []func(map[string]any){
		del("responseElements.user.createDate"), del("responseElements.user.path"), del("responseElements.user.userId"),
		set("responseElements.user.userName", "someone-else"),
	}},
	{rule: "aws.create_access_key_response", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventName", "CreateAccessKey")(m) && strVal(m, "errorCode") == "" && strVal(m, "requestParameters.userName") != ""
	}, bad: []func(map[string]any){
		del("responseElements.accessKey.createDate"), del("responseElements.accessKey.status"),
		set("responseElements.accessKey.secretAccessKey", "x"),
	}},
	{rule: "aws.iam_rejects_session_token", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventSource", "iam.amazonaws.com")(m) && strVal(m, "errorCode") == "" && strVal(m, "userIdentity.type") == "IAMUser"
	}, bad: []func(map[string]any){set("userIdentity.accessKeyId", "ASIAEXAMPLEABCDEFGHI")}},
	{rule: "aws.list_buckets_host", source: awsK, pick: eq("eventName", "ListBuckets"), bad: []func(map[string]any){
		set("requestParameters", nil),
	}},
	{rule: "aws.sg_ingress_rule_set", source: awsK, pick: func(m map[string]any) bool {
		return eq("eventName", "AuthorizeSecurityGroupIngress")(m) && strVal(m, "errorCode") == ""
	}, bad: []func(map[string]any){del("responseElements.securityGroupRuleSet")}},
	// GCP
	{rule: "gcp.sa_key_create", source: gcpK, pick: eq("protoPayload.methodName", "google.iam.admin.v1.CreateServiceAccountKey"), bad: []func(map[string]any){
		set("protoPayload.resourceName", "projects/example-prod-111111/serviceAccounts/etl@example-prod-111111.iam.gserviceaccount.com"),
		del("protoPayload.request.@type"), del("protoPayload.response.@type"),
		set("protoPayload.request.name", "projects/example-prod-111111/serviceAccounts/etl"),
	}},
	{rule: "gcp.resource_ids", source: gcpK, pick: eq("resource.type", "service_account"), bad: []func(map[string]any){
		set("resource.labels.unique_id", "abcdef0123456789abcde"), set("resource.labels.unique_id", ""),
	}},
	{rule: "gcp.resource_ids", source: gcpK, pick: eq("resource.type", "gce_firewall_rule"), bad: []func(map[string]any){
		set("resource.labels.firewall_rule_id", "a1b2c3d4e5f60718"),
	}},
	{rule: "gcp.subnetwork_log_config", source: gcpK, pick: eq("protoPayload.methodName", "v1.compute.subnetworks.patch"), bad: []func(map[string]any){
		del("protoPayload.request.fingerprint"), del("protoPayload.request.logConfig"), set("protoPayload.request.logConfig.enable", "off"),
	}},
	{rule: "gcp.network_peering", source: gcpK, pick: eq("protoPayload.methodName", "v1.compute.networks.addPeering"), bad: []func(map[string]any){
		set("protoPayload.request.name", ""), del("protoPayload.request.networkPeering.exchangeSubnetRoutes"),
	}},
	{rule: "gcp.resource_ids", source: gcpK, pick: eq("resource.type", "gce_subnetwork"), bad: []func(map[string]any){
		set("resource.labels.subnetwork_id", "x1"), set("resource.labels.location", "us-east1"),
	}},
	{rule: "gcp.gcloud_command", source: gcpK, pick: func(m map[string]any) bool {
		return strings.Contains(strVal(m, "protoPayload.requestMetadata.callerSuppliedUserAgent"), " command/gcloud.") &&
			!eq("protoPayload.methodName", "v1.compute.instances.list")(m)
	}, bad: []func(map[string]any){
		set("protoPayload.requestMetadata.callerSuppliedUserAgent", "google-cloud-sdk gcloud/498.0.0 command/gcloud.compute.instances.list invocation-id/0 environment/None"),
	}},
	// GCP (existing)
	{rule: "gcp.resource_name_method", source: gcpK, pick: eq("protoPayload.methodName", "storage.objects.get"), bad: []func(map[string]any){
		set("protoPayload.resourceName", "projects/_/buckets/example-prod-tmp"),
		set("resource.type", "project"),
		set("protoPayload.methodName", "v1.compute.firewalls.patch"),
		set("protoPayload.methodName", "made.up.Method"),
	}},
	{rule: "gcp.resource_name_method", source: gcpK, pick: eq("protoPayload.methodName", "storage.objects.list"),
		bad: []func(map[string]any){set("protoPayload.resourceName", "projects/_/buckets/example-prod-tmp/objects/a.csv")}},
	{rule: "gcp.resource_name_method", source: gcpK, pick: eq("protoPayload.methodName", "v1.compute.instances.list"), bad: []func(map[string]any){
		set("protoPayload.resourceName", "projects/example-prod-111111/zones/us-central1-b/instances/x"),
	}},
	{rule: "gcp.project_consistency", source: gcpK, pick: func(m map[string]any) bool {
		return strings.HasPrefix(strVal(m, "protoPayload.authenticationInfo.principalEmail"), "service-") &&
			strings.HasPrefix(strVal(m, "protoPayload.resourceName"), "projects/example")
	}, bad: []func(map[string]any){
		set("resource.labels.project_id", "example-other-333333"),
		set("logName", "projects/example-other-333333/logs/cloudaudit.googleapis.com%2Fdata_access"),
		set("protoPayload.authenticationInfo.principalEmail", "service-999999999999@gcp-sa-logging.iam.gserviceaccount.com"),
		set("protoPayload.authenticationInfo.principalEmail", "deployer@example-other-333333.iam.gserviceaccount.com"),
	}},
	{rule: "gcp.project_consistency", source: gcpK, pick: eq("resource.type", "project"), bad: []func(map[string]any){
		set("protoPayload.resourceName", "projects/example-other-333333"),
	}},
	{rule: "gcp.principal_email", source: gcpK, bad: []func(map[string]any){
		set("protoPayload.authenticationInfo.principalEmail", "not-an-email"),
		set("protoPayload.authenticationInfo.principalEmail", "robot@whatever.gserviceaccount.com"),
	}},
	{rule: "gcp.insert_id_unique", source: gcpK, badRun: true, bad: []func(map[string]any){del("insertId")}},
	{rule: "gcp.log_name_type", source: gcpK, pick: eq("protoPayload.methodName", "storage.objects.get"), bad: []func(map[string]any){
		set("logName", "projects/example-prod-111111/logs/cloudaudit.googleapis.com%2Factivity"),
		set("logName", "projects/example-prod-111111/logs/syslog"),
	}},
	{rule: "gcp.timestamp", source: gcpK, bad: []func(map[string]any){
		set("timestamp", "2026-10-25T01:00:00+01:00"), set("receiveTimestamp", "2001-01-01T00:00:00Z"), set("timestamp", "2001-01-01T00:00:00Z"),
	}},
	{rule: "gcp.system_event", source: gcpK, pick: eq("protoPayload.methodName", "compute.instances.migrateOnHostMaintenance"), bad: []func(map[string]any){
		set("protoPayload.authenticationInfo.principalEmail", "someone@example.com"), set("severity", "NOTICE"),
		set("logName", "projects/example-prod-111111/logs/cloudaudit.googleapis.com%2Factivity"),
		set("protoPayload.methodName", "v1.compute.instances.setLabels"),
	}},
	{rule: "gcp.policy_denied", source: gcpK, pick: eq("protoPayload.metadata.@type", "type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata"), bad: []func(map[string]any){
		set("severity", "WARNING"), set("protoPayload.metadata.violationReason", "SOMETHING_ELSE"),
		set("protoPayload.status.details.0.violations.0.description", "other"), set("protoPayload.status.code", json.Number("9")),
		set("protoPayload.resourceName", "projects/example-prod-111111"), set("protoPayload.metadata.@type", "type.googleapis.com/x"),
		set("protoPayload.metadata.ingressViolations.0.servicePerimeter", "accessPolicies/1/servicePerimeters/other"),
	}},
	{rule: "gcp.policy_denied", source: gcpK, pick: eq("protoPayload.metadata.@type", "type.googleapis.com/google.cloud.audit.OrgPolicyDryRunAuditMetadata"), bad: []func(map[string]any){
		set("severity", "ERROR"), set("protoPayload.metadata.dryRunResult", "ALLOWED"), set("resource.type", "project"),
	}},
	{rule: "gcp.stream_severity", source: gcpK, pick: eq("severity", "NOTICE"), bad: []func(map[string]any){set("severity", "INFO")}},
	{rule: "gcp.audited_resource_labels", source: gcpK, pick: eq("resource.type", "audited_resource"), bad: []func(map[string]any){
		set("resource.labels.method", "google.cloud.secretmanager.v1.SecretManagerService.GetSecret")}},
	{rule: "gcp.kms_resource_labels", source: gcpK, pick: eq("resource.type", "cloudkms_cryptokey"), bad: []func(map[string]any){
		set("resource.labels.crypto_key_id", "another-key")}},
	{rule: "gcp.gke_request", source: gcpK, pick: eq("protoPayload.methodName", "google.container.v1.ClusterManager.UpdateCluster"), bad: []func(map[string]any){
		set("protoPayload.request.name", "projects/example-prod-111111/locations/us-central1/clusters/other"),
		set("protoPayload.request.@type", "type.googleapis.com/google.container.v1.SetLabelsRequest"),
		set("resource.labels.cluster_name", "other")}},
	{rule: "gcp.bigquery_metadata", source: gcpK, pick: eq("protoPayload.methodName", "google.cloud.bigquery.v2.JobService.InsertJob"), bad: []func(map[string]any){
		set("protoPayload.metadata.@type", "type.googleapis.com/google.cloud.bigquery.logging.v1.AuditData"),
		set("protoPayload.metadata.jobChange.job.jobName", "projects/example-prod-111111/jobs/other"),
		set("resource.labels.location", "")}},
	{rule: "gcp.cloudsql_resource", source: gcpK, pick: eq("resource.type", "cloudsql_database"), bad: []func(map[string]any){
		set("resource.labels.database_id", "other"), del("resource.labels.region"), set("protoPayload.request.instance", "other")}},
	{rule: "gcp.cloudsql_authorized_networks", source: gcpK, pick: func(m map[string]any) bool {
		return strVal(m, "protoPayload.request.body.settings.ipConfiguration.authorizedNetworks.0.value") != ""
	}, bad: []func(map[string]any){
		set("protoPayload.request.body.settings.ipConfiguration.authorizedNetworks.0.value", "anywhere"),
		set("protoPayload.request.body.settings.ipConfiguration.authorizedNetworks.0.kind", "acl")}},
	{rule: "gcp.caller_ip", source: gcpK, bad: []func(map[string]any){set("protoPayload.requestMetadata.callerIp", "somewhere")}},
	// Okta
	{rule: "okta.id_prefix", source: okK, pick: func(m map[string]any) bool { return strVal(m, "target.0.type") == "AppInstance" }, bad: []func(map[string]any){
		set("actor.id", "00aWKFv8PwBh9ONCRPtS"), set("actor.id", "00uShort"), set("target.0.id", "00uWKFv8PwBh9ONCRPtS"),
	}},
	{rule: "okta.uuid", source: okK, badRun: true, bad: []func(map[string]any){set("uuid", "1234")}},
	{rule: "okta.outcome", source: okK, bad: []func(map[string]any){
		set("outcome.result", "OK"), both(set("outcome.result", "FAILURE"), set("outcome.reason", nil)),
	}},
	{rule: "okta.security_context_network", source: okK, pick: eq("securityContext.asOrg", "example-isp"), bad: []func(map[string]any){
		set("securityContext.isProxy", true),
		both(set("securityContext.asOrg", "example-hosting"), set("securityContext.isp", "example-hosting"), set("securityContext.asNumber", json.Number("64511")), set("securityContext.isProxy", true)),
		set("securityContext.asNumber", json.Number("13335")),
		set("securityContext.asOrg", "example-unknown"),
		set("securityContext.isp", "someone-else"),
		set("client.ipAddress", "10.1.2.3"),
	}},
	{rule: "okta.client_ip_chain", source: okK, bad: []func(map[string]any){set("request.ipChain.0.ip", "192.0.2.250")}},
	{rule: "okta.published", source: okK, bad: []func(map[string]any){
		set("published", "2026-10-25T00:00:28Z"), set("published", "2026-10-25T00:00:28.469123Z"), set("published", "2001-01-01T00:00:00.000Z"),
	}},
	{rule: "okta.actor_person", source: okK, pick: eq("actor.type", "User"), bad: []func(map[string]any){
		set("actor.alternateId", "ghost@example.com"), set("actor.id", "00uAAAAAAAAAAAAAAAAA"),
	}},
	{rule: "okta.deactivate_no_device", source: okK, pick: eq("eventType", "user.lifecycle.deactivate"), bad: []func(map[string]any){
		set("device", map[string]any{"os_platform": "OSX", "managed": true}),
	}},
	{rule: "okta.dt_hash", source: okK, pick: eq("eventType", "policy.evaluate_sign_on"), bad: []func(map[string]any){
		del("debugContext.debugData.dtHash"), set("debugContext.debugData.dtHash", "5A60"),
	}},
	// GitHub
	{rule: "github.action_fields", source: ghK, pick: eq("action", "protected_branch.destroy"), bad: []func(map[string]any){
		set("branch_name", "main"), del("name"),
	}},
	{rule: "github.action_fields", source: ghK, pick: eq("action", "oauth_application.create"), bad: []func(map[string]any){
		del("oauth_application"), del("oauth_application_id"), set("oauth_app_scope", []any{"repo"}),
	}},
	{rule: "github.common_fields", source: ghK, pick: func(m map[string]any) bool { return strVal(m, "repo") != "" }, bad: []func(map[string]any){
		set("data", map[string]any{"name": "main"}), set("actor_is_bot", "false"), del("repo_id"), del("business_id"),
		set("business", "elsewhere"),
	}},
	{rule: "github.action_known", source: ghK, bad: []func(map[string]any){set("action", "repo.teleport")}},
	{rule: "github.org_repo", source: ghK, pick: func(m map[string]any) bool { return strings.HasPrefix(strVal(m, "action"), "pull_request.") }, bad: []func(map[string]any){
		set("repo", "other-org/api"), set("org", "example-other"), del("repo"), set("repo", "example-org"), set("actor", "-bad login-"),
	}},
	{rule: "github.actor_ip", source: ghK, bad: []func(map[string]any){set("ip", "203.0.113.5"), set("hashed_ip", "00")}},
	{rule: "github.bot_no_ip", source: ghK, pick: eq("actor", "github-actions[bot]"), bad: []func(map[string]any){set("actor_ip", "198.51.100.5")}},
	{rule: "github.document_id", source: ghK, badRun: true, bad: []func(map[string]any){set("_document_id", "!!"), set("_document_id", "short")}},
	{rule: "github.created_at", source: ghK, bad: []func(map[string]any){
		set("created_at", "2026-10-25T00:00:00Z"), set("created_at", json.Number("1000")),
	}},
	{rule: "github.timestamp_consistent", source: ghK,
		good: func(m map[string]any) { setp(m, "@timestamp", m["created_at"], false) },
		bad: []func(map[string]any){
			set("@timestamp", json.Number("1")), set("@timestamp", "2001-01-01T00:00:00.000Z"), set("@timestamp", "yesterday"), set("@timestamp", true),
		}},
	{rule: "github.timestamp_integer", source: ghK,
		good: func(m map[string]any) { setp(m, "@timestamp", m["created_at"], false) },
		bad:  []func(map[string]any){set("@timestamp", "2026-10-25T00:00:00.000Z")}},
	// Workspace
	{rule: "workspace.login_parameters", source: wsK, pick: eq("events.0.name", "login_success"), bad: []func(map[string]any){
		set("events.0.parameters.0.name", "login_kind"),
		set("events.0.name", "login_failure"),
		set("events.0.type", "admin"),
		set("events.0.name", "login_teleport"),
	}},
	{rule: "workspace.admin_parameters", source: wsK, pick: eq("events.0.name", "RENAME_USER"),
		good: set("events.0.parameters", []any{map[string]any{"name": "USER_EMAIL", "value": "priya.sharma@example.com"},
			map[string]any{"name": "NEW_VALUE", "value": "Priya Sharma"}}),
		bad: []func(map[string]any){
			set("events.0.parameters", []any{map[string]any{"name": "USER_NAME", "value": "priya.sharma@example.com"}}),
			set("events.0.type", "GROUP_SETTINGS"),
		}},
	{rule: "workspace.parameter_value", source: wsK, pick: eq("events.0.name", "login_success"), bad: []func(map[string]any){
		set("events.0.parameters.0", map[string]any{"name": "login_type", "value": "x", "multiValue": []any{"y"}}),
		set("events.0.parameters.0", map[string]any{"name": "login_type"}),
	}},
	{rule: "workspace.login_success_parameters", source: wsK, pick: eq("events.0.name", "login_success"), bad: []func(map[string]any){
		set("events.0.parameters.2", map[string]any{"name": "is_suspicious"}),
		set("events.0.parameters.1", map[string]any{"name": "login_challenge_method", "multiValue": []any{"security_key"}}),
		set("events.0.parameters.1", map[string]any{"name": "login_challenge_method", "multiValue": []any{"password", "carrier_pigeon"}}),
	}},
	{rule: "workspace.customer_id", source: wsK, bad: []func(map[string]any){set("id.customerId", "C999999")}},
	{rule: "workspace.unique_qualifier", source: wsK, badRun: true, bad: []func(map[string]any){set("id.uniqueQualifier", "abc"), set("id.uniqueQualifier", "99999999999999999999")}},
	{rule: "workspace.time", source: wsK, bad: []func(map[string]any){
		set("id.time", "2026-10-25T00:00:00+05:30"), set("id.time", "2001-01-01T00:00:00Z"), set("id.time", "2026-10-25T00:00:00.000000Z"),
	}},
	// Cross-source
	{rule: "cross.person_email", source: wsK, bad: []func(map[string]any){
		set("actor.email", "ghost@example.com"), set("actor.email", "Priya.Sharma@example.com"),
	}, badEv: []func(e *core.Ev){func(e *core.Ev) { e.Label.Person = "ghost@example.com" }}},
	{rule: "cross.person_email", source: okK, pick: eq("actor.type", "User"), bad: []func(map[string]any){set("actor.alternateId", "ghost@example.com")}},
	{rule: "cross.ip_network", source: ghK, bad: []func(map[string]any){set("actor_ip", "10.0.0.1")}},
	{rule: "cross.ip_network", source: awsK, pick: eq("userIdentity.type", "IAMUser"), bad: []func(map[string]any){set("sourceIPAddress", "8.8.8.8")}},
	{rule: "cross.time_window", source: okK, badEv: []func(e *core.Ev){
		func(e *core.Ev) { e.TS = poolPlan.End + 3600 }, func(e *core.Ev) { e.TS = poolPlan.Start - 1 },
	}},
	{rule: "cross.synthetic_values", source: wsK, bad: []func(map[string]any){
		set("actor.email", "someone@gmail.com"), set("ipAddress", "8.8.8.8"),
		set("events.0.parameters.0.value", "contact: admin@corp.io"),
	}},
	{rule: "cross.synthetic_values", source: awsK, pick: eq("userIdentity.type", "AssumedRole"), bad: []func(map[string]any){
		set("userIdentity.sessionContext.sessionIssuer.arn", "arn:aws:iam::100200300400:role/real"),
	}},
	// An API run names the AWS documentation's example account where its capture named the test account's other
	// one (a cross-account replica's ARN); an account that is neither configured nor one of those is a leak.
	{rule: "cross.synthetic_values", source: awsK, pick: eq("eventSource", "secretsmanager.amazonaws.com"),
		good: set("requestParameters.crossAccountReplicaARN", "arn:aws:secretsmanager:us-east-1:111122223333:secret:app"),
		bad:  []func(map[string]any){set("requestParameters.crossAccountReplicaARN", "arn:aws:secretsmanager:us-east-1:100200300400:secret:app")},
	},
	// An EC2 API run draws an instance's private address in the default VPC (172.31.0.0/16), as its capture had: a
	// private address there is synthetic under privateIpAddress, and nowhere else.
	{rule: "cross.synthetic_values", source: awsK, pick: eq("eventName", "DescribeInstances"),
		good: set("responseElements.instancesSet.items.0.privateIpAddress", "172.31.20.5"),
		bad: []func(map[string]any){
			set("responseElements.instancesSet.items.0.privateIpAddress", "10.0.0.5"),
			set("responseElements.instancesSet.items.0.ipAddress", "172.31.20.5"),
		}},
	{rule: "cross.synthetic_values", source: okK, bad: []func(map[string]any){set("securityContext.asNumber", json.Number("15169"))}},
}

func TestRulesPassGoodAndRejectBad(t *testing.T) {
	covered := map[string]bool{}
	for _, c := range cases {
		covered[c.rule] = true
		t.Run(c.rule, func(t *testing.T) {
			e, m := pick(t, c.source, c.pick)
			if c.good != nil {
				c.good(m)
			}
			good := withRecord(e, m)
			if vs := run(t, c.rule, good); len(vs) != 0 {
				t.Fatalf("good record rejected: %v", vs)
			}
			for i, f := range c.bad {
				b := clone(m)
				f(b)
				if vs := run(t, c.rule, withRecord(e, b)); len(vs) == 0 {
					bj, _ := json.Marshal(b)
					t.Errorf("bad variant %d accepted: %.300s", i, bj)
				}
			}
			for i, f := range c.badEv {
				be := withRecord(e, clone(m))
				f(&be)
				if vs := run(t, c.rule, be); len(vs) == 0 {
					t.Errorf("bad event variant %d accepted", i)
				}
			}
			if c.badRun {
				twin := withRecord(e, clone(m))
				id := "twin"
				twin.Label.EventID = &id
				if vs := run(t, c.rule, good, twin); len(vs) == 0 {
					t.Error("the same id twice in one run accepted")
				}
				twin.Label.Duplicate = true
				if vs := run(t, c.rule, good, twin); len(vs) != 0 {
					t.Errorf("a re-delivery marked duplicate rejected: %v", vs)
				}
			}
		})
	}
	for _, r := range sanity.All() {
		if !covered[r.ID] && r.ID != "cross.incident_order" {
			t.Errorf("rule %s has no good/bad case", r.ID)
		}
	}
}

func TestIncidentOrder(t *testing.T) {
	// The first incident with two events at different times (single-event incidents cannot be out of order).
	var a, b core.Ev
	first := map[string]core.Ev{}
	for _, e := range samples(t) {
		if e.Label.Incident == nil {
			continue
		}
		f, ok := first[*e.Label.Incident]
		if !ok {
			first[*e.Label.Incident] = e
		} else if e.TS > f.TS {
			a, b = f, e
			break
		}
	}
	if b.Label.Incident == nil {
		t.Fatal("no incident with two events")
	}
	if vs := run(t, "cross.incident_order", a, b); len(vs) != 0 {
		t.Fatalf("ordered incident rejected: %v", vs)
	}
	if vs := run(t, "cross.incident_order", b, a); len(vs) == 0 {
		t.Fatal("incident delivered backwards accepted")
	}
	b.Label.DeliveredLate = true
	if vs := run(t, "cross.incident_order", a, b); len(vs) != 0 {
		t.Fatalf("late delivery rejected: %v", vs)
	}
}

func TestCustomerIDIsOnePerRun(t *testing.T) {
	e, m := pick(t, wsK, nil)
	other := clone(m)
	setp(other, "id.customerId", "C0zzzzzzz", false)
	vs := run(t, "workspace.customer_id", withRecord(e, m), withRecord(e, other))
	found := false
	for _, v := range vs {
		found = found || strings.Contains(v.Message, "customer ids in one run")
	}
	if !found {
		t.Fatalf("two customer ids in one run accepted: %v", vs)
	}
}

func TestAllowRealValues(t *testing.T) {
	e, m := pick(t, wsK, nil)
	setp(m, "ipAddress", "8.8.8.8", false)
	ev := withRecord(e, m)
	r := rule(t, "cross.synthetic_values")
	if len(sanity.Check([]core.Ev{ev}, sanity.Options{Rules: []sanity.Rule{r}})) == 0 {
		t.Fatal("real address accepted without AllowRealValues")
	}
	if vs := sanity.Check([]core.Ev{ev}, sanity.Options{Rules: []sanity.Rule{r}, AllowRealValues: true}); len(vs) != 0 {
		t.Fatalf("AllowRealValues still rejects: %v", vs)
	}
}

func TestPoisonAndNoEventSkipped(t *testing.T) {
	e, _ := pick(t, awsK, nil)
	e.Record = "not an object"
	if vs := sanity.Check([]core.Ev{e}, sanity.Options{}); len(vs) == 0 || vs[0].Rule != "decode" {
		t.Fatalf("a non-object record should be reported as decode, got %v", vs)
	}
	e.Label.Poison = "truncated_json"
	if vs := sanity.Check([]core.Ev{e}, sanity.Options{}); len(vs) != 0 {
		t.Fatalf("poison record checked: %v", vs)
	}
}

func TestRuleMetadata(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range sanity.All() {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		if r.Source == "" || r.Description == "" || (r.Event == nil && r.Run == nil) {
			t.Errorf("%s: incomplete rule", r.ID)
		}
		for _, u := range strings.Fields(r.Citation) {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: citation %q is not an https URL", r.ID, u)
			}
		}
		if r.Citation == "" {
			t.Errorf("%s: no citation", r.ID)
		}
		if strings.ContainsAny(r.Description, "\u2013\u2014") {
			t.Errorf("%s: description has an en or em dash", r.ID)
		}
	}
}
