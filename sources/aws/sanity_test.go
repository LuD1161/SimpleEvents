package aws

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// freshWorld builds a private copy of the default world, so a test can change it without touching the shared
// one other tests read concurrently.
func freshWorld(t *testing.T) *sdk.World {
	t.Helper()
	w, err := sdktest.NewWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// awsRuleSet returns the registered AWS rules by id, after checking that the registry holds exactly AWSRules.
func awsRuleSet(t *testing.T) map[string]sanity.Rule {
	t.Helper()
	byID := map[string]sanity.Rule{}
	for _, r := range sanity.Registered() {
		if r.Source == Kind {
			byID[r.ID] = r
		}
	}
	own := AWSRules()
	if len(own) != len(byID) {
		t.Fatalf("%d registered aws rules, AWSRules has %d", len(byID), len(own))
	}
	for _, r := range own {
		if _, ok := byID[r.ID]; !ok {
			t.Fatalf("rule %s is not registered", r.ID)
		}
		if !strings.HasPrefix(r.ID, "aws.") || r.Citation == "" || r.Description == "" || (r.Event == nil && r.Run == nil) {
			t.Fatalf("rule %s is incomplete: %+v", r.ID, r)
		}
	}
	return byID
}

func decode(t *testing.T, evs []sdk.Ev) []*sanity.Rec {
	t.Helper()
	out := make([]*sanity.Rec, 0, len(evs))
	for i := range evs {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// checkAll runs every AWS rule over rs and returns the messages, prefixed with the rule id.
func checkAll(t *testing.T, x *sanity.Env, rs []*sanity.Rec) []string {
	t.Helper()
	var out []string
	for _, rule := range AWSRules() {
		if rule.Event != nil {
			for _, r := range rs {
				for _, m := range rule.Event(x, r) {
					out = append(out, rule.ID+" "+str0(r.M, "eventName")+": "+m)
				}
			}
		}
		if rule.Run != nil {
			for _, v := range rule.Run(x, rs) {
				out = append(out, v.String())
			}
		}
	}
	return out
}

// Every record the source emits, baseline and every scenario, passes every registered AWS sanity rule, and the
// run covers the identity types and services the rules branch on.
func TestSanityRulesAcceptGeneratedRecords(t *testing.T) {
	t.Parallel()
	awsRuleSet(t)
	evs := run(t, 4000, 7, 2)
	x := sanity.NewEnv(sdktest.World(), end-3*86400, end, false)
	rs := decode(t, evs)
	if msgs := checkAll(t, x, rs); len(msgs) > 0 {
		t.Fatalf("%d violations, first: %s", len(msgs), strings.Join(msgs[:min(5, len(msgs))], "\n"))
	}
	types, sources := map[string]int{}, map[string]int{}
	for _, r := range rs {
		types[sanity.Str(r.M, "userIdentity.type")]++
		sources[sanity.Str(r.M, "eventSource")]++
	}
	for _, typ := range []string{"AssumedRole", "IAMUser", "Root", "AWSService"} {
		if types[typ] == 0 {
			t.Errorf("no %s identity in the run: %v", typ, types)
		}
	}
	for _, s := range []string{"iam.amazonaws.com", "sts.amazonaws.com", "s3.amazonaws.com", "signin.amazonaws.com"} {
		if sources[s] == 0 {
			t.Errorf("no %s event in the run: %v", s, sources)
		}
	}
}

// clone deep-copies r's record (numbers kept exact) and applies edits to the copy.
func clone(t *testing.T, r *sanity.Rec, edits ...func(m map[string]any)) *sanity.Rec {
	t.Helper()
	b, err := json.Marshal(r.M)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	for _, e := range edits {
		e(m)
	}
	return &sanity.Rec{Ev: r.Ev, ID: r.ID, M: m}
}

// set writes v at the dotted path, creating objects on the way; a nil v deletes the key.
func set(path string, v any) func(map[string]any) {
	return func(m map[string]any) {
		keys := strings.Split(path, ".")
		for _, k := range keys[:len(keys)-1] {
			next, ok := m[k].(map[string]any)
			if !ok {
				next = map[string]any{}
				m[k] = next
			}
			m = next
		}
		if v == nil {
			delete(m, keys[len(keys)-1])
			return
		}
		m[keys[len(keys)-1]] = v
	}
}

// null sets the key to JSON null (present but null), which set cannot express.
func null(key string) func(map[string]any) { return func(m map[string]any) { m[key] = nil } }

// Each rule rejects a record broken in the way the rule describes, and only the rule that owns the property
// fires the expected message. Bases are real generated records, so every case differs from a valid record by
// exactly the listed edits.
func TestSanityRulesRejectBrokenRecords(t *testing.T) {
	t.Parallel()
	rules := awsRuleSet(t)
	w := sdktest.World()
	x := sanity.NewEnv(w, end-3*86400, end, false)
	rs := decode(t, run(t, 3000, 5, 1))
	find := func(name string, ok func(r *sanity.Rec) bool) *sanity.Rec {
		for _, r := range rs {
			if ok(r) {
				return r
			}
		}
		t.Fatalf("no generated record for base %s", name)
		return nil
	}
	typ := func(want string) func(r *sanity.Rec) bool {
		return func(r *sanity.Rec) bool { return sanity.Str(r.M, "userIdentity.type") == want }
	}
	user := find("IAMUser", typ("IAMUser"))
	role := find("AssumedRole", func(r *sanity.Rec) bool {
		return typ("AssumedRole")(r) && strings.HasPrefix(sanity.Str(r.M, "userIdentity.accessKeyId"), "ASIA")
	})
	s3 := find("s3", func(r *sanity.Rec) bool {
		return sanity.Str(r.M, "eventSource") == "s3.amazonaws.com" && sanity.Str(r.M, "requestID") != ""
	})
	kms := find("kms", func(r *sanity.Rec) bool { return sanity.Str(r.M, "eventSource") == "kms.amazonaws.com" })
	acct := w.AWSAccountIDs[0]
	other := w.AWSAccountIDs[len(w.AWSAccountIDs)-1]
	if acct == other {
		t.Fatal("the default world needs two AWS accounts")
	}
	unknownRegion := "ap-southeast-2"
	if slices.Contains(w.AWSRegions, unknownRegion) {
		t.Fatalf("%s is configured; pick another unconfigured region", unknownRegion)
	}

	cases := []struct {
		name, rule string
		base       *sanity.Rec
		edits      []func(map[string]any)
		want       string // substring of one message; "" means the rule must accept, "*" any rejection
	}{
		{"iam arn with region", "aws.arn_syntax", user, []func(map[string]any){set("userIdentity.arn", "arn:aws:iam:eu-west-1:"+acct+":user/x")}, "userIdentity.arn"},
		{"unknown account in arn", "aws.arn_account", user, []func(map[string]any){set("requestParameters.roleArn", "arn:aws:iam::999999999999:role/x")}, "999999999999 is not a configured"},
		{"managed policy account", "aws.arn_account", user, []func(map[string]any){set("requestParameters.policyArn", "arn:aws:iam::aws:policy/ReadOnlyAccess")}, ""},
		{"resource account differs from its arn", "aws.arn_account", user, []func(map[string]any){set("resources",
			[]any{map[string]any{"ARN": "arn:aws:iam::" + acct + ":role/x", "accountId": other, "type": "AWS::IAM::Role"}})}, "accountId " + other},
		{"Organizations hides the management account", "aws.arn_account", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"), set("resources",
			[]any{map[string]any{"ARN": "arn:aws:organizations::123456789012:account/o-exampleorgid/" + acct, "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS",
				"type": "AWS::Organizations::Account"}})}, ""},
		{"Organizations names its management account", "aws.arn_account", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"), set("resources",
			[]any{map[string]any{"ARN": "arn:aws:organizations::123456789012:organization/o-exampleorgid", "accountId": "123456789012",
				"type": "AWS::Organizations::Organization"}})}, ""},
		{"another service hides no account", "aws.arn_account", user, []func(map[string]any){set("resources",
			[]any{map[string]any{"ARN": "arn:aws:iam::" + acct + ":role/x", "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS", "type": "AWS::IAM::Role"}})}, "accountId HIDDEN_DUE_TO_SECURITY_REASONS"},
		{"another service names no documentation account", "aws.arn_account", user, []func(map[string]any){set("requestParameters.roleArn", "arn:aws:iam::123456789012:role/x")},
			"123456789012 is not a configured"},
		{"a hidden account is not another account", "aws.arn_account", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"), set("resources",
			[]any{map[string]any{"ARN": "arn:aws:organizations::123456789012:organization/o-exampleorgid", "accountId": acct,
				"type": "AWS::Organizations::Organization"}})}, "accountId " + acct},
		{"unknown account beside a documentation one", "aws.arn_account", user, []func(map[string]any){set("resources",
			[]any{map[string]any{"ARN": "arn:aws:organizations::999999999999:organization/o-exampleorgid", "accountId": "999999999999",
				"type": "AWS::Organizations::Organization"}})}, "999999999999 is not a configured"},
		{"another account's identity store, owner hidden", "aws.arn_account", user, []func(map[string]any){set("eventSource", "identitystore.amazonaws.com"), set("resources",
			[]any{map[string]any{"ARN": "arn:aws:identitystore::123456789012:identitystore/d-0123456789", "accountId": "HIDDEN_DUE_TO_SECURITY_REASONS", "type": "AWS::IdentityStore::IdentityStore"}})}, ""},
		{"a resource AWS owns, named under the caller's account", "aws.arn_account", user, []func(map[string]any){set("resources",
			[]any{map[string]any{"ARN": "arn:aws:sso::aws:applicationProvider/custom", "accountId": acct, "type": "AWS::SSO::ApplicationProvider"}})}, ""},
		{"an identity store user", "aws.create_user_response", user, []func(map[string]any){set("eventSource", "identitystore.amazonaws.com"), set("eventName", "CreateUser"),
			set("responseElements", map[string]any{"userId": "x", "identityStoreId": "d-0123456789"})}, ""},
		{"an unknown account's resource", "aws.arn_account", user, []func(map[string]any){set("resources",
			[]any{map[string]any{"ARN": "arn:aws:identitystore::999999999999:identitystore/d-0123456789", "accountId": "999999999999", "type": "AWS::IdentityStore::IdentityStore"}})}, "999999999999 is not a configured"},
		{"unknown recipient", "aws.identity_account", user, []func(map[string]any){set("recipientAccountId", "999999999999")}, "recipientAccountId"},
		{"unknown identity account", "aws.identity_account", user, []func(map[string]any){set("userIdentity.accountId", "999999999999")}, "userIdentity.accountId \"999999999999\""},
		{"identity account differs from its arn", "aws.identity_account", user, []func(map[string]any){set("userIdentity.accountId", other),
			set("userIdentity.arn", "arn:aws:iam::"+acct+":user/x")}, "userIdentity.arn names"},
		{"invalid region", "aws.region", user, []func(map[string]any){set("awsRegion", "moon-1")}, "awsRegion:"},
		{"unconfigured region", "aws.region", s3, []func(map[string]any){set("awsRegion", unknownRegion)}, "not a configured region"},
		{"iam outside us-east-1", "aws.global_service_region", user, []func(map[string]any){set("eventSource", "iam.amazonaws.com"), set("awsRegion", "eu-west-1")}, "want us-east-1"},
		{"organizations outside us-east-1", "aws.global_service_region", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"),
			set("awsRegion", "eu-west-1")}, "organizations.amazonaws.com event logged in eu-west-1, want us-east-1"},
		{"organizations in us-east-1", "aws.global_service_region", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"),
			set("awsRegion", "us-east-1")}, ""},
		{"sts global endpoint outside us-east-1", "aws.global_service_region", user, []func(map[string]any){set("eventSource", "sts.amazonaws.com"),
			set("tlsDetails.clientProvidedHostHeader", "sts.amazonaws.com"), set("awsRegion", "eu-west-1")}, "STS global endpoint"},
		{"sts regional endpoint in another region", "aws.global_service_region", user, []func(map[string]any){set("eventSource", "sts.amazonaws.com"),
			set("tlsDetails.clientProvidedHostHeader", "sts.eu-west-1.amazonaws.com"), set("awsRegion", "us-east-1")}, "STS regional endpoint"},
		{"sts regional endpoint in its region", "aws.global_service_region", user, []func(map[string]any){set("eventSource", "sts.amazonaws.com"),
			set("tlsDetails.clientProvidedHostHeader", "sts.eu-west-1.amazonaws.com"), set("awsRegion", "eu-west-1")}, ""},
		{"malformed key", "aws.access_key_prefix", user, []func(map[string]any){set("userIdentity.accessKeyId", "XKIA123")}, "*"},
		{"role session with long-term key", "aws.access_key_prefix", role, []func(map[string]any){set("userIdentity.accessKeyId", "AKIA"+strings.Repeat("A", 16))}, "long-term key"},
		{"iam user temporary key without session", "aws.access_key_prefix", user, []func(map[string]any){set("userIdentity.accessKeyId", "ASIA"+strings.Repeat("B", 16)),
			set("userIdentity.sessionContext", nil)}, "no sessionContext"},
		{"iam user temporary key with session", "aws.access_key_prefix", user, []func(map[string]any){set("userIdentity.accessKeyId", "ASIA"+strings.Repeat("B", 16)),
			set("userIdentity.sessionContext.attributes.mfaAuthenticated", "false")}, ""},
		{"no key", "aws.access_key_prefix", user, []func(map[string]any){set("userIdentity.accessKeyId", nil)}, ""},
		{"event id not a uuid", "aws.event_id_uuid", user, []func(map[string]any){set("eventID", "event-1")}, "eventID:"},
		{"s3 request id lowercase", "aws.request_id_format", s3, []func(map[string]any){set("requestID", "0123456789abcdef")}, "16 uppercase hex"},
		{"api request id not a uuid", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "iam.amazonaws.com"), set("requestID", "REQ")}, "requestID:"},
		{"no request id", "aws.request_id_format", user, []func(map[string]any){set("requestID", nil)}, ""},
		{"DynamoDB's own request id", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "dynamodb.amazonaws.com"),
			set("requestID", strings.Repeat("0123456789ABCDEFGHIJKLMNOPQRSTUV", 2)[:52])}, ""},
		{"DynamoDB request id as a UUID", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "dynamodb.amazonaws.com"),
			set("requestID", "1f2e3d4c-5b6a-4890-abcd-ef1234567890")}, "52 base32hex"},
		{"Secrets Manager event names the secret", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("requestID", "Rotation-arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf-1f2e3d4c-5b6a-7890-abcd-ef1234567890")}, ""},
		{"Secrets Manager replication event", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("requestID", "StatusMessage-Metadata-arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf-SUCCESS-us-west-2-1")}, ""},
		{"Secrets Manager deletion message", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("requestID", "SecretDeleteMessage:arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf:2026-11-01T00:36:10Z:Forced")}, ""},
		{"Secrets Manager deletion message without the time", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("requestID", "SecretDeleteMessage:arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf")}, "requestID:"},
		{"Secrets Manager event naming another service's resource", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("requestID", "Rotation-arn:aws:iam::111111111111:role/app")}, "requestID:"},
		{"Secrets Manager child of a batch call", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1:arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf")}, ""},
		{"Secrets Manager child by name", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1:app")}, ""},
		{"Secrets Manager child with two colons", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1:app:1")}, "requestID:"},
		{"Secrets Manager event id on an API call", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsApiCall"), set("requestID", "Rotation-arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf-1f2e3d4c-5b6a-7890-abcd-ef1234567890")}, "requestID:"},
		{"Secrets Manager batch child id on a service event", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1:app")}, "requestID:"},
		{"Secrets Manager api call keeps a uuid", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("requestID", "c6f55930-6bea-47ca-915c-6dbe4daa8db1")}, ""},
		{"another service composes a Secrets Manager id", "aws.request_id_format", kms, []func(map[string]any){
			set("requestID", "Rotation-arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf-1f2e3d4c-5b6a-7890-abcd-ef1234567890")}, "requestID:"},
		{"Secrets Manager event with a bad uuid prefix", "aws.request_id_format", user, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("requestID", "C6F55930-6BEA-47CA-915C-6DBE4DAA8DB1:arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf")}, "requestID:"},
		{"Organizations' handshake accepted marked read", "aws.read_only", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"),
			set("eventName", "AcceptHandshake"), set("readOnly", true)}, "AcceptHandshake readOnly true, want false"},
		{"Organizations' account moved marked read", "aws.read_only", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"),
			set("eventName", "MoveAccount"), set("readOnly", true)}, "MoveAccount readOnly true, want false"},
		{"Organizations' handshake declined as a write", "aws.read_only", user, []func(map[string]any){set("eventSource", "organizations.amazonaws.com"),
			set("eventName", "DeclineHandshake"), set("readOnly", false)}, ""},
		{"list marked write", "aws.read_only", user, []func(map[string]any){set("eventName", "ListBuckets"), set("readOnly", false)}, "ListBuckets readOnly false, want true"},
		{"readOnly not a bool", "aws.read_only", user, []func(map[string]any){set("eventName", "DeleteBucket"), set("readOnly", "false")}, "want false"},
		{"Security Hub logs its finding history as a write", "aws.read_only", user, []func(map[string]any){set("eventSource", "securityhub.amazonaws.com"),
			set("eventName", "GetFindingHistory"), set("readOnly", false)}, ""},
		{"unclassified name", "aws.read_only", user, []func(map[string]any){set("eventName", "Frobnicate"), set("readOnly", true)}, ""},
		{"no readOnly field", "aws.read_only", user, []func(map[string]any){set("eventName", "ListBuckets"), set("readOnly", nil)}, ""},
		{"SSM logs a patch snapshot readOnly false", "aws.read_only", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"),
			set("eventName", "GetDeployablePatchSnapshotForInstance"), set("readOnly", false)}, ""},
		{"SSM's snapshot marked read", "aws.read_only", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"),
			set("eventName", "GetDeployablePatchSnapshotForInstance"), set("readOnly", true)}, "GetDeployablePatchSnapshotForInstance readOnly true, want false"},
		{"ECR logs its account setting write read-only", "aws.read_only", user, []func(map[string]any){set("eventSource", "ecr.amazonaws.com"),
			set("eventName", "PutAccountSetting"), set("readOnly", true)}, ""},
		{"another service's PutAccountSetting is a write", "aws.read_only", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"),
			set("eventName", "PutAccountSetting"), set("readOnly", true)}, "PutAccountSetting readOnly true, want false"},
		{"ECR's ValidatePullThroughCacheRule marked read", "aws.read_only", user, []func(map[string]any){set("eventSource", "ecr.amazonaws.com"),
			set("eventName", "ValidatePullThroughCacheRule"), set("readOnly", true)}, "ValidatePullThroughCacheRule readOnly true, want false"},
		{"ECR names the whole registry", "aws.arn_syntax", user, []func(map[string]any){set("eventSource", "ecr.amazonaws.com"),
			set("resources", []any{map[string]any{"ARN": "*"}})}, ""},
		{"another service's resource of *", "aws.arn_syntax", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"),
			set("resources", []any{map[string]any{"ARN": "*"}})}, "resources.0.ARN"},
		{"SSM's OpenDataChannel marked read", "aws.read_only", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"),
			set("eventName", "OpenDataChannel"), set("readOnly", true)}, "OpenDataChannel readOnly true, want false"},
		{"Logs logs StartQuery as a read", "aws.read_only", user, []func(map[string]any){set("eventSource", "logs.amazonaws.com"),
			set("eventName", "StartQuery"), set("readOnly", true)}, ""},
		{"Logs' StartLiveTail marked write", "aws.read_only", user, []func(map[string]any){set("eventSource", "logs.amazonaws.com"),
			set("eventName", "StartLiveTail"), set("readOnly", false)}, "StartLiveTail readOnly false, want true"},
		{"another service's StartQuery stays a write", "aws.read_only", user, []func(map[string]any){set("eventSource", "athena.amazonaws.com"),
			set("eventName", "StopQuery"), set("readOnly", true)}, "StopQuery readOnly true, want false"},
		{"SSM's ResumeSession marked read", "aws.read_only", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"),
			set("eventName", "ResumeSession"), set("readOnly", true)}, "ResumeSession readOnly true, want false"},
		{"error code IAM logs alone", "aws.error_fields", user, []func(map[string]any){set("errorCode", "CredentialReportNotReadyException"), set("errorMessage", nil), null("responseElements")}, ""},
		{"error code without message", "aws.error_fields", user, []func(map[string]any){set("errorCode", "AccessDenied"), set("errorMessage", nil), null("responseElements")}, "errorCode \"AccessDenied\" without errorMessage"},
		{"message without error code", "aws.error_fields", user, []func(map[string]any){set("errorCode", nil), set("errorMessage", "denied"), null("responseElements")}, "errorMessage \"denied\" without errorCode"},
		{"failed call with response", "aws.error_fields", user, []func(map[string]any){set("errorCode", "AccessDenied"), set("errorMessage", "denied"),
			set("responseElements", map[string]any{"x": "y"})}, "non-null responseElements"},
		{"error code KMS logs alone", "aws.error_fields", kms, []func(map[string]any){set("errorCode", "InvalidCiphertextException"), set("errorMessage", nil),
			null("responseElements")}, ""},
		{"error code SSM logs alone", "aws.error_fields", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"), set("errorCode", "ParameterNotFound"),
			set("errorMessage", nil), null("responseElements")}, ""},
		{"error code CloudWatch logs alone", "aws.error_fields", user, []func(map[string]any){set("eventSource", "monitoring.amazonaws.com"), set("errorCode", "ResourceNotFound"),
			set("errorMessage", nil), null("responseElements")}, ""},
		{"CloudWatch denial without a message", "aws.error_fields", user, []func(map[string]any){set("eventSource", "monitoring.amazonaws.com"), set("errorCode", "AccessDenied"),
			set("errorMessage", nil), null("responseElements")}, "errorCode \"AccessDenied\" without errorMessage"},
		{"SSM denial without a message", "aws.error_fields", user, []func(map[string]any){set("eventSource", "ssm.amazonaws.com"), set("errorCode", "AccessDenied"),
			set("errorMessage", nil), null("responseElements")}, "errorCode \"AccessDenied\" without errorMessage"},
		{"error code another service logs alone", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("errorCode", "NoSuchKey"), set("errorMessage", nil), null("responseElements")}, "errorCode \"NoSuchKey\" without errorMessage"},
		{"GuardDuty denial with its text in the response", "aws.error_fields", user, []func(map[string]any){set("eventSource", "guardduty.amazonaws.com"),
			set("errorCode", "AccessDenied"), set("errorMessage", nil), set("responseElements", map[string]any{"message": "User: x is not authorized", "__type": "AccessDeniedException"})}, ""},
		{"GuardDuty failure with the code alone", "aws.error_fields", user, []func(map[string]any){set("eventSource", "guardduty.amazonaws.com"),
			set("errorCode", "BadRequestException"), set("errorMessage", nil), null("responseElements")}, ""},
		{"Security Hub denial with its text in the response", "aws.error_fields", user, []func(map[string]any){set("eventSource", "securityhub.amazonaws.com"),
			set("errorCode", "AccessDenied"), set("errorMessage", nil), set("responseElements", map[string]any{"message": "User: x is not authorized"})}, ""},
		{"Security Hub failure with the code alone", "aws.error_fields", user, []func(map[string]any){set("eventSource", "securityhub.amazonaws.com"),
			set("errorCode", "InvalidAccessException"), set("errorMessage", nil), null("responseElements")}, ""},
		{"KMS denial comes alone", "aws.error_fields", kms, []func(map[string]any){set("errorCode", "AccessDenied"), set("errorMessage", nil),
			null("responseElements")}, "errorCode \"AccessDenied\" without errorMessage"},
		{"KMS failed call names the key", "aws.error_fields", kms, []func(map[string]any){set("errorCode", "AlreadyExistsException"),
			set("errorMessage", "An alias with the name x already exists"), set("responseElements", map[string]any{"keyId": "key/1"})}, ""},
		{"KMS exception that logs no response keeps one", "aws.error_fields", kms, []func(map[string]any){set("errorCode", "InvalidCiphertextException"),
			set("errorMessage", nil), set("responseElements", map[string]any{"keyId": "key/1"})}, "non-null responseElements"},
		{"KMS denial with a response", "aws.error_fields", kms, []func(map[string]any){set("errorCode", "AccessDenied"), set("errorMessage", "denied"),
			set("responseElements", map[string]any{"keyId": "key/1"})}, "non-null responseElements"},
		{"Secrets Manager failed call names the secret", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("errorCode", "ResourceExistsException"), set("errorMessage", "The secret app already exists"),
			set("responseElements", map[string]any{"arn": "arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf"})}, ""},
		{"Secrets Manager code alone", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("errorCode", "ResourceNotFoundException"), set("errorMessage", nil), null("responseElements")}, "errorCode \"ResourceNotFoundException\" without errorMessage"},
		{"Secrets Manager service event says why it failed", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("errorCode", nil), set("errorMessage", "Rotation has been cancelled during the testSecret step"), null("responseElements")}, ""},
		{"Secrets Manager call with the message alone", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsApiCall"), set("errorCode", nil), set("errorMessage", "Rotation has been cancelled"), null("responseElements")}, "errorMessage \"Rotation has been cancelled\" without errorCode"},
		{"Secrets Manager denial with a response", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("errorCode", "AccessDenied"), set("errorMessage", "denied"), set("responseElements", map[string]any{"arn": "arn:aws:secretsmanager:us-east-1:111111111111:secret:app-AbCdEf"})}, "non-null responseElements"},
		{"Secrets Manager code and message in a service event", "aws.error_fields", kms, []func(map[string]any){set("eventSource", "secretsmanager.amazonaws.com"),
			set("eventType", "AwsServiceEvent"), set("errorCode", "ResourceNotFoundException"), set("errorMessage", "not found"), null("responseElements")}, ""},
		{"read with response", "aws.read_response_null", user, []func(map[string]any){set("eventName", "ListRoles"), set("readOnly", true),
			set("responseElements", map[string]any{"x": "y"})}, "read-only ListRoles"},
		{"credential call with response", "aws.read_response_null", user, []func(map[string]any){set("eventName", "AssumeRole"), set("readOnly", true),
			set("responseElements", map[string]any{"x": "y"})}, ""},
		{"Bedrock data event with a guardrail's assessment", "aws.read_response_null", user, []func(map[string]any){set("eventSource", "bedrock.amazonaws.com"),
			set("eventName", "ApplyGuardrail"), set("readOnly", true), set("eventCategory", "Data"), set("responseElements", map[string]any{"action": "NONE"})}, ""},
		{"Bedrock management read with a response", "aws.read_response_null", user, []func(map[string]any){set("eventSource", "bedrock.amazonaws.com"),
			set("eventName", "GetGuardrail"), set("readOnly", true), set("responseElements", map[string]any{"x": "y"})}, "read-only GetGuardrail"},
		{"Bedrock denial with its body in the response", "aws.error_fields", user, []func(map[string]any){set("eventSource", "bedrock.amazonaws.com"),
			set("errorCode", "AccessDenied"), set("errorMessage", nil), set("responseElements", map[string]any{"message": "denied"})}, ""},
		{"Bedrock logs CreateModelCopyJob read-only", "aws.read_only", user, []func(map[string]any){set("eventSource", "bedrock.amazonaws.com"),
			set("eventName", "CreateModelCopyJob"), set("readOnly", true)}, ""},
		{"Bedrock failed call names the model as asked", "aws.arn_syntax", user, []func(map[string]any){set("eventSource", "bedrock.amazonaws.com"),
			set("errorCode", "ValidationException"), set("resources", []any{map[string]any{"type": "AWS::Bedrock::Model", "ARN": "example.nonexistent-v1:0"}})}, ""},
		{"Bedrock success names a model that is no ARN", "aws.arn_syntax", user, []func(map[string]any){set("eventSource", "bedrock.amazonaws.com"),
			set("resources", []any{map[string]any{"type": "AWS::Bedrock::Model", "ARN": "example.nonexistent-v1:0"}})}, "resources.0.ARN"},
		{"identity store read with response", "aws.read_response_null", user, []func(map[string]any){set("eventSource", "identitystore.amazonaws.com"),
			set("eventName", "DescribeGroupMembership"), set("readOnly", true), set("responseElements", map[string]any{"groupId": "x"})}, ""},
		{"sso-oauth denial with the code alone", "aws.error_fields", user, []func(map[string]any){set("eventSource", "sso-oauth.amazonaws.com"),
			set("errorCode", "AccessDenied"), set("errorMessage", nil), null("responseElements")}, ""},
		{"sdk names Identity Center's admin API", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "sso.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/ssoadmin#1.29.2")}, ""},
		{"sdk names sso for Identity Center", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "sso.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/sso#1.24.2")}, "want api/ssoadmin"},
		{"event time with fraction", "aws.event_time", user, []func(map[string]any){set("eventTime", "2026-11-01T00:00:00.123Z")}, "not yyyy-mm-dd"},
		{"event time impossible date", "aws.event_time", user, []func(map[string]any){set("eventTime", "2026-13-45T25:61:61Z")}, "*"},
		{"event time far from the event", "aws.event_time", user, []func(map[string]any){set("eventTime", "2001-01-01T00:00:00Z")}, "is not the event time"},
		{"source ip garbage", "aws.source_ip", user, []func(map[string]any){set("sourceIPAddress", "not an address")}, "neither an IP"},
		{"source ip internal", "aws.source_ip", user, []func(map[string]any){set("sourceIPAddress", "AWS Internal/3")}, ""},
		{"source of a service event", "aws.source_ip", user, []func(map[string]any){set("sourceIPAddress", "AWS Internal"), set("eventType", "AwsServiceEvent")}, ""},
		{"service from another service", "aws.source_ip", user, []func(map[string]any){set("userIdentity", map[string]any{"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}),
			set("sourceIPAddress", "lambda.amazonaws.com")}, "invokedBy"},
		{"sdk names another service", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "iam.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/s3#1.66.0")}, "want api/iam"},
		{"sdk names its service", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "logs.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/cloudwatchlogs#1.41.2")}, ""},
		{"sdk names CloudWatch for monitoring", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "monitoring.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/cloudwatch#1.42.2")}, ""},
		{"sdk names monitoring", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "monitoring.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/monitoring#1.42.2")}, "want api/cloudwatch"},
		{"exec-env after api", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/s3#1.66.0 exec-env/AWS_ECS_FARGATE")}, "exec-env/ after api/"},
		{"lambda provided runtime exec-env", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("userAgent", "aws-sdk-go-v2/1.32.2 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 exec-env/AWS_Lambda_provided.al2023 api/s3#1.66.0")}, "OS-only Lambda"},
		{"cli command of another service", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "kms.amazonaws.com"),
			set("userAgent", "aws-cli/2.17.50 ua/2.0 os/macos#24.1.0 md/command#ec2.describe-instances")}, "command ec2"},
		{"cli s3api command", "aws.user_agent_service", user, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("userAgent", "aws-cli/2.17.50 ua/2.0 os/macos#24.1.0 md/command#s3api.list-buckets")}, ""},
		{"ec2 AccessDenied", "aws.error_code_family", user, []func(map[string]any){set("eventSource", "ec2.amazonaws.com"),
			set("errorCode", "AccessDenied")}, "no Client. or Server. prefix"},
		{"ec2 UnauthorizedOperation", "aws.error_code_family", user, []func(map[string]any){set("eventSource", "ec2.amazonaws.com"),
			set("errorCode", "Client.UnauthorizedOperation")}, ""},
		{"kms with ec2 prefix", "aws.error_code_family", user, []func(map[string]any){set("eventSource", "kms.amazonaws.com"),
			set("errorCode", "Client.UnauthorizedOperation")}, "has EC2's"},
		{"GetCallerIdentity denied", "aws.get_caller_identity_allowed", user, []func(map[string]any){set("eventSource", "sts.amazonaws.com"),
			set("eventName", "GetCallerIdentity"), set("errorCode", "AccessDenied")}, "GetCallerIdentity denied"},
		{"GetCallerIdentity throttled", "aws.get_caller_identity_allowed", user, []func(map[string]any){set("eventSource", "sts.amazonaws.com"),
			set("eventName", "GetCallerIdentity"), set("errorCode", "Throttling")}, ""},
		{"read-only decrypts", "aws.permission_set_grants", role, []func(map[string]any){set("eventSource", "kms.amazonaws.com"),
			set("eventName", "Decrypt"), set("errorCode", nil), set("eventType", "AwsApiCall"),
			set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_ReadOnlyAccess_2c3d4e5f6a7b8c9d")}, "kms:Decrypt succeeded in a ReadOnlyAccess"},
		{"read-only decrypt denied", "aws.permission_set_grants", role, []func(map[string]any){set("eventSource", "kms.amazonaws.com"),
			set("eventName", "Decrypt"), set("errorCode", "AccessDenied"), set("eventType", "AwsApiCall"),
			set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_ReadOnlyAccess_2c3d4e5f6a7b8c9d")}, ""},
		{"read-only writes", "aws.permission_set_grants", role, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("eventName", "PutBucketTagging"), set("readOnly", false), set("errorCode", nil), set("eventType", "AwsApiCall"),
			set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_ReadOnlyAccess_2c3d4e5f6a7b8c9d")}, "s3:PutBucketTagging succeeded"},
		{"power user reads a role", "aws.permission_set_grants", role, []func(map[string]any){set("eventSource", "iam.amazonaws.com"),
			set("eventName", "GetRole"), set("errorCode", nil), set("eventType", "AwsApiCall"),
			set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_PowerUserAccess_1b2c3d4e5f6a7b8c")}, "iam:GetRole succeeded in a PowerUserAccess"},
		{"power user lists roles", "aws.permission_set_grants", role, []func(map[string]any){set("eventSource", "iam.amazonaws.com"),
			set("eventName", "ListRoles"), set("errorCode", nil), set("eventType", "AwsApiCall"),
			set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_PowerUserAccess_1b2c3d4e5f6a7b8c")}, ""},
		{"iam regional host", "aws.iam_host", user, []func(map[string]any){set("eventSource", "iam.amazonaws.com"),
			set("tlsDetails.clientProvidedHostHeader", "iam.us-east-1.amazonaws.com")}, "want iam.amazonaws.com"},
		{"iam global host", "aws.iam_host", user, []func(map[string]any){set("eventSource", "iam.amazonaws.com"),
			set("tlsDetails.clientProvidedHostHeader", "iam.amazonaws.com")}, ""},
		{"thin CreateUser response", "aws.create_user_response", user, append(apiCall("CreateUser", map[string]any{"userName": "temp-1"}),
			set("responseElements", map[string]any{"user": map[string]any{"userName": "temp-1", "arn": "arn:aws:iam::" + acct + ":user/temp-1"}})), "without createDate"},
		{"CreateUser response for another user", "aws.create_user_response", user, append(apiCall("CreateUser", map[string]any{"userName": "temp-1"}),
			set("responseElements", map[string]any{"user": fullUser("temp-2")})), "requested \"temp-1\""},
		{"full CreateUser response", "aws.create_user_response", user, append(apiCall("CreateUser", map[string]any{"userName": "temp-1"}),
			set("responseElements", map[string]any{"user": fullUser("temp-1")})), ""},
		{"thin CreateAccessKey response", "aws.create_access_key_response", user, append(apiCall("CreateAccessKey", map[string]any{"userName": "temp-1"}),
			set("responseElements", map[string]any{"accessKey": map[string]any{"userName": "temp-1", "status": "Active", "accessKeyId": "AKIAEXAMPLE"}})), "without createDate"},
		{"CreateAccessKey response for another user", "aws.create_access_key_response", user, append(apiCall("CreateAccessKey", map[string]any{"userName": "temp-1"}),
			set("responseElements", map[string]any{"accessKey": fullKey("temp-2")})), "requested \"temp-1\""},
		{"CreateAccessKey response with secret", "aws.create_access_key_response", user, append(apiCall("CreateAccessKey", map[string]any{"userName": "temp-1"}),
			set("responseElements", map[string]any{"accessKey": fullKey("temp-1")}), set("responseElements.accessKey.secretAccessKey", "x")), "logs the secret"},
		{"root CreateAccessKey response", "aws.create_access_key_response", user, append(apiCall("CreateAccessKey", nil),
			set("responseElements", map[string]any{"accessKey": fullKey("")})), ""},
		{"ListBuckets without host", "aws.list_buckets_host", user, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("eventName", "ListBuckets"), null("requestParameters")}, "without the host"},
		{"ListBuckets with host", "aws.list_buckets_host", user, []func(map[string]any){set("eventSource", "s3.amazonaws.com"),
			set("eventName", "ListBuckets"), set("requestParameters", map[string]any{"host": []any{"s3.us-west-2.amazonaws.com"}})}, ""},
		{"ingress without rule set", "aws.sg_ingress_rule_set", user, append(apiCall("AuthorizeSecurityGroupIngress", map[string]any{"groupId": "sg-1"}),
			set("responseElements", map[string]any{"_return": true})), "without _return true"},
		{"ingress rule of another group", "aws.sg_ingress_rule_set", user, append(apiCall("AuthorizeSecurityGroupIngress", map[string]any{"groupId": "sg-1"}),
			set("responseElements", ruleSet("sg-2"))), "not a rule of sg-1"},
		{"ingress with rule set", "aws.sg_ingress_rule_set", user, append(apiCall("AuthorizeSecurityGroupIngress", map[string]any{"groupId": "sg-1"}),
			set("responseElements", ruleSet("sg-1"))), ""},
		{"power user lambda", "aws.permission_set_grants", role, []func(map[string]any){set("eventSource", "lambda.amazonaws.com"),
			set("eventName", "GetFunction20150331v2"), set("errorCode", nil), set("eventType", "AwsApiCall"),
			set("userIdentity.sessionContext.sessionIssuer.userName", "AWSReservedSSO_PowerUserAccess_1b2c3d4e5f6a7b8c")}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, ok := rules[tc.rule]
			if !ok {
				t.Fatalf("no rule %s", tc.rule)
			}
			if got := rule.Event(x, tc.base); len(got) > 0 {
				t.Fatalf("base record already fails %s: %v", tc.rule, got)
			}
			got := rule.Event(x, clone(t, tc.base, tc.edits...))
			switch tc.want {
			case "":
				if len(got) > 0 {
					t.Fatalf("%s rejected a valid variant: %v", tc.rule, got)
				}
			case "*":
				if len(got) == 0 {
					t.Fatalf("%s accepted %s", tc.rule, tc.name)
				}
			default:
				if !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, tc.want) }) {
					t.Fatalf("%s: got %v, want a message containing %q", tc.rule, got, tc.want)
				}
			}
		})
	}
}

// A duplicated eventID is a run-level violation naming the rule; distinct ids are not.
func TestSanityEventIDsUniqueInRun(t *testing.T) {
	t.Parallel()
	rule := awsRuleSet(t)["aws.event_id_uuid"]
	x := sanity.NewEnv(sdktest.World(), end-3*86400, end, false)
	rs := decode(t, run(t, 200, 2, 0))
	if v := rule.Run(x, rs); len(v) != 0 {
		t.Fatalf("generated ids collide: %v", v)
	}
	dup := clone(t, rs[1], set("eventID", sanity.Str(rs[0].M, "eventID")))
	v := rule.Run(x, append([]*sanity.Rec{rs[0]}, dup))
	if len(v) == 0 || v[0].Rule != "aws.event_id_uuid" {
		t.Fatalf("duplicate id not reported: %v", v)
	}
}

// awsIdentity checks each userIdentity type against its documented shape.
func TestSanityIdentityShapes(t *testing.T) {
	t.Parallel()
	const a = "111111111111"
	issuer := func(typ, arn, name, acct, pid string) map[string]any {
		return map[string]any{"type": typ, "arn": arn, "userName": name, "accountId": acct, "principalId": pid}
	}
	role := func(edit func(u, is map[string]any)) map[string]any {
		is := issuer("Role", "arn:aws:iam::"+a+":role/app", "app", a, "AROAEXAMPLE")
		u := map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::" + a + ":assumed-role/app/s1", "principalId": "AROAEXAMPLE:s1",
			"accountId": a, "sessionContext": map[string]any{"sessionIssuer": is}}
		if edit != nil {
			edit(u, is)
		}
		return u
	}
	cases := []struct {
		name string
		u    map[string]any // nil: no userIdentity at all
		want string         // "" means accepted
	}{
		{"missing", nil, "no userIdentity"},
		{"assumed role ok", role(nil), ""},
		{"assumed role wrong arn", role(func(u, _ map[string]any) { u["arn"] = "arn:aws:iam::" + a + ":role/app" }), "is not arn:aws:sts"},
		{"assumed role no issuer", role(func(u, _ map[string]any) { delete(u, "sessionContext") }), "without a sessionIssuer"},
		{"assumed role issuer not a role", role(func(_, is map[string]any) { is["arn"] = "arn:aws:iam::" + a + ":user/app" }), "is not an IAM role ARN"},
		{"assumed role name mismatch", role(func(_, is map[string]any) { is["userName"] = "other" }), "differ"},
		{"assumed role account mismatch", role(func(_, is map[string]any) { is["accountId"] = "222222222222" }), "account differs"},
		{"assumed role principal mismatch", role(func(u, _ map[string]any) { u["principalId"] = "AROAEXAMPLE:other" }), "principalId"},
		{"root ok", map[string]any{"type": "Root", "arn": "arn:aws:iam::" + a + ":root", "principalId": a, "accountId": a}, ""},
		{"root wrong", map[string]any{"type": "Root", "arn": "arn:aws:iam::" + a + ":user/x", "principalId": "x", "accountId": a, "userName": "x"}, "carries a userName"},
		{"iam user ok", map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::" + a + ":user/ci", "userName": "ci", "principalId": "AIDAEXAMPLE"}, ""},
		{"iam user not a user arn", map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::" + a + ":role/ci", "userName": "ci"}, "not an iam :user/"},
		{"iam user name mismatch", map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::" + a + ":user/ci", "userName": "cd"}, "arn names"},
		{"iam user principal not AIDA", map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::" + a + ":user/ci", "userName": "ci", "principalId": "AROA1"}, "AIDA"},
		{"federated ok", map[string]any{"type": "FederatedUser", "arn": "arn:aws:sts::" + a + ":federated-user/bob",
			"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "IAMUser"}}}, ""},
		{"federated wrong arn", map[string]any{"type": "FederatedUser", "arn": "arn:aws:iam::" + a + ":user/bob"}, "federated-user ARN"},
		{"federated wrong issuer", map[string]any{"type": "FederatedUser", "arn": "arn:aws:sts::" + a + ":federated-user/bob",
			"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role"}}}, "want IAMUser or Root"},
		{"service ok", map[string]any{"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}, ""},
		{"service without invoker", map[string]any{"type": "AWSService"}, "without invokedBy"},
		{"service with key", map[string]any{"type": "AWSService", "invokedBy": "ec2.amazonaws.com", "accessKeyId": "AKIAEXAMPLE"}, "arn or access key"},
		{"saml ok", map[string]any{"type": "SAMLUser", "userName": "bob@example.com", "identityProvider": "arn:aws:iam::" + a + ":saml-provider/idp"}, ""},
		{"web identity without provider", map[string]any{"type": "WebIdentityUser", "userName": "repo"}, "without userName or identityProvider"},
		{"unknown type", map[string]any{"type": "Alien"}, "unknown userIdentity.type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]any{}
			if tc.u != nil {
				m["userIdentity"] = tc.u
			}
			got := awsIdentity(nil, &sanity.Rec{M: m})
			if tc.want == "" {
				if len(got) > 0 {
					t.Fatalf("rejected: %v", got)
				}
				return
			}
			if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, tc.want) }) {
				t.Fatalf("got %v, want %q", got, tc.want)
			}
		})
	}
}

// The read/write classification by API name, including the documented exceptions.
func TestReadOnlyClassification(t *testing.T) {
	t.Parallel()
	cases := []struct {
		source, name string
		ro, ok       bool
	}{
		{"sts.amazonaws.com", "AssumeRole", true, true},
		{"sts.amazonaws.com", "GetCallerIdentity", true, true},
		{"sts.amazonaws.com", "GetScopedCredentials", false, true},
		{"sts.amazonaws.com", "GetWebIdentityToken", false, true},
		{"sts.amazonaws.com", "GetSessionToken", false, false}, // the capture logs false, the scenarios write true: not judged
		{"sts.amazonaws.com", "GetAccessKeyInfo", true, true},
		{"kms.amazonaws.com", "Decrypt", true, true},
		{"kms.amazonaws.com", "GenerateDataKeyWithoutPlaintext", true, true},
		{"kms.amazonaws.com", "ReEncrypt", true, true},
		{"s3.amazonaws.com", "Decrypt", false, false}, // the KMS exception is KMS only
		{"signin.amazonaws.com", "ConsoleLogin", false, true},
		{"ec2.amazonaws.com", "DescribeInstances", true, true},
		{"logs.amazonaws.com", "FilterLogEvents", true, true},
		{"s3.amazonaws.com", "HeadObject", true, true},
		{"s3.amazonaws.com", "PutBucketAcl", false, true},
		{"ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", false, true},
		{"iam.amazonaws.com", "Deregister", false, true},
		{"x.amazonaws.com", "Frobnicate", false, false},
		{"secretsmanager.amazonaws.com", "BatchGetSecretValue", true, true},
		{"secretsmanager.amazonaws.com", "ValidateResourcePolicy", true, true},
		{"secretsmanager.amazonaws.com", "RotateSecret", false, true},
		{"secretsmanager.amazonaws.com", "CancelRotateSecret", false, true},
		{"secretsmanager.amazonaws.com", "ReplicateSecretToRegions", false, true},
		{"kms.amazonaws.com", "SynchronizeMultiRegionKey", false, true},
		{"ec2.amazonaws.com", "MonitorInstances", false, true},
		{"ec2.amazonaws.com", "UnmonitorInstances", false, true},
		{"ec2.amazonaws.com", "RebootInstances", false, true},
		{"ec2.amazonaws.com", "SendDiagnosticInterrupt", false, true},
		{"signin.amazonaws.com", "BatchRevokeSessions", true, true}, // the Sign-In API logs its revocations and token requests read-only
		{"signin.amazonaws.com", "CreateOAuth2Token", true, true},
		{"signin.amazonaws.com", "RevokeOAuth2Token", true, true},
		{"signin.amazonaws.com", "CreateBearerToken", true, true},
		{"iam.amazonaws.com", "CreateBearerToken", false, true}, // a Sign-In exception only
		{"dynamodb.amazonaws.com", "DescribeExport", false, true},
		{"dynamodb.amazonaws.com", "ListImports", false, true},
		{"dynamodb.amazonaws.com", "DescribeTable", true, true},
	}
	for _, tc := range cases {
		if ro, ok := awsReadOnly(tc.source, tc.name); ro != tc.ro || ok != tc.ok {
			t.Errorf("%s %s: readOnly %v ok %v, want %v %v", tc.source, tc.name, ro, ok, tc.ro, tc.ok)
		}
	}
}

// The ARN collector finds the identity, parameter and resource ARNs and skips non-ARN values.
func TestARNCollector(t *testing.T) {
	t.Parallel()
	m := map[string]any{
		"userIdentity":      map[string]any{"arn": "arn:aws:iam::111111111111:user/a"},
		"requestParameters": map[string]any{"roleArn": "not-an-arn", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
		"resources":         []any{map[string]any{"ARN": "arn:aws:s3:::bucket"}, map[string]any{"type": "AWS::S3::Bucket"}},
	}
	got := awsARNs(&sanity.Rec{M: m})
	want := map[string]string{"userIdentity.arn": "arn:aws:iam::111111111111:user/a",
		"requestParameters.policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "resources.0.ARN": "arn:aws:s3:::bucket"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %q, want %q", k, got[k], v)
		}
	}
	x := sanity.NewEnv(sdktest.World(), 0, 0, false)
	if !awsAccountOK(x, sdktest.World().AWSProd) || awsAccountOK(x, "999999999999") {
		t.Fatal("awsAccountOK does not follow the configured accounts")
	}
}

// Every event the source emits (including the story halves) has a row in the aws.cloudtrail event catalog, rows
// are unique, and the catalog id is eventType/eventName.
func TestCatalogCoversEmittedEvents(t *testing.T) {
	t.Parallel()
	var cat *sdk.EventCatalog
	for _, c := range sdk.EventCatalogs() {
		if c.Kind == Kind {
			cat = &c
		}
	}
	if cat == nil {
		t.Fatal("no aws.cloudtrail event catalog")
	}
	rows := map[string]bool{}
	for _, r := range cat.Rows {
		if rows[r.ID] {
			t.Fatalf("duplicate row %s", r.ID)
		}
		if r.Doc.When == "" {
			t.Fatalf("row %s has no When", r.ID)
		}
		rows[r.ID] = true
	}
	if id, ok := cat.Namer()(map[string]any{"eventType": "AwsApiCall", "eventName": "ListBuckets"}); !ok || id != "AwsApiCall/ListBuckets" {
		t.Fatalf("EventID gave %q %v", id, ok)
	}
	evs := run(t, 3000, 9, 2)
	off, adm := storyHalves(t, 4)
	evs = append(append(evs, off...), adm...)
	// The API runs are driven whole (the documentation sweep's way): every operation of every captured service
	// must be emitted.
	source{}.Sweep(sdktest.Ctx(5), func(e sdk.Ev) { evs = append(evs, e) })
	apiRows := map[string]bool{}
	for _, id := range APIRunRowIDs() {
		apiRows[id] = true
	}
	seen := map[string]bool{}
	for _, e := range evs {
		id, _ := cat.Namer()(rec(e))
		seen[id] = true
		if !rows[id] {
			t.Errorf("emitted %s has no catalog row", id)
		}
	}
	plain := 0
	for id := range rows {
		if !apiRows[id] {
			plain++
		}
	}
	plainSeen := len(seen) - len(apiRows)
	if plainSeen < plain/2 {
		t.Fatalf("run emitted only %d of %d catalogued events", plainSeen, plain)
	}
	for id := range apiRows {
		if !seen[id] {
			t.Errorf("the API runs do not emit %s", id)
		}
	}
}

// storyHalves runs both story halves for the default world's subjects with a fixed seed.
func storyHalves(t *testing.T, seed int64) (offboarded, escalation []sdk.Ev) {
	t.Helper()
	c := sdktest.Ctx(seed)
	w := c.World
	var gone sdk.IamUser
	var goneEmail string
	for _, p := range w.Offboarded {
		if u, ok := w.IamUserOwnedBy(p.Email()); ok {
			gone, goneEmail = u, p.Email()
			break
		}
	}
	if goneEmail == "" {
		t.Fatal("the default world has no offboarded person with an IAM user")
	}
	active := w.OwnedIamUser()
	offboarded = viaPlan(c, gone, end-3600, OffboardedKeySpan, "st-1", func(c *sdk.Ctx, sl sdk.Slot, k BoundKey) []sdk.Ev {
		return OffboardedKeyStoryHalf(c, sl, k, "st", goneEmail, []string{"det_a"})
	})
	escalation = viaPlan(c, active, end-1800, AdminEscalationSpan, "st2-1", func(c *sdk.Ctx, sl sdk.Slot, k BoundKey) []sdk.Ev {
		return AdminEscalationStoryHalf(c, sl, k, "st2", active.Owner, []string{"det_b"})
	})
	return offboarded, escalation
}

// viaPlan plants gen as a one-off incident at ts: its Plan binds user's key with BindUser, as a story's does.
func viaPlan(c *sdk.Ctx, user sdk.IamUser, ts, span float64, inc string, gen func(*sdk.Ctx, sdk.Slot, BoundKey) []sdk.Ev) []sdk.Ev {
	sc := sdk.Scenario{Name: "via_plan", Source: Kind, MaxSpan: sdk.Span(span),
		Plan: func(p *sdk.Planner, sl sdk.Slot) (sdk.Handles, error) {
			if k, ok := BindUser(p, user, sl.At, sl.Until); ok {
				return k, nil
			}
			// The owner's cleanup came before: take over their offboarding, as the offboarding story does.
			for _, q := range p.C.World.People {
				if q.Email() == user.Owner && p.OwnLeave(q.Handle, sl.At-86400, sl.At) == nil {
					if k, ok := BindUser(p, user, sl.At, sl.Until); ok {
						return k, nil
					}
				}
			}
			return nil, sdk.ErrNoSubject
		},
		Gen: func(c *sdk.Ctx, sl sdk.Slot, h sdk.Handles) []sdk.Ev { return gen(c, sl, h.(BoundKey)) }}
	return sdk.GenerateIncident(c, sc, ts, inc)
}

// The story halves: record shapes of their scenarios, story labels on every event, the detection on the write
// that does the damage only, correct write flags, time order, the person's own IAM user as the actor, records
// that pass the sanity rules, and the same bytes for the same seed.
func TestStoryHalves(t *testing.T) {
	t.Parallel()
	off, adm := storyHalves(t, 4)
	c := sdktest.Ctx(4)
	check := func(name string, evs []sdk.Ev, story, incident, user string, names []string, writes []bool, detAt int, det string) {
		t.Helper()
		if len(evs) != len(names) {
			t.Fatalf("%s: %d events, want %d", name, len(evs), len(names))
		}
		person := evs[0].Label.Person
		if !strings.HasSuffix(person, "@example.com") {
			t.Fatalf("%s: person %q", name, person)
		}
		for i, e := range evs {
			r, l := rec(e), e.Label
			if r["eventName"] != names[i] || e.Source != Kind {
				t.Fatalf("%s %d: %s %v", name, i, e.Source, r["eventName"])
			}
			if l.Story == nil || *l.Story != story || l.Incident == nil || *l.Incident != incident || l.Scenario != story || l.Person != person {
				t.Fatalf("%s %d: label %+v", name, i, l)
			}
			if l.Write == nil || *l.Write != writes[i] || r["readOnly"] != !writes[i] {
				t.Fatalf("%s %d: write %v readOnly %v", name, i, l.Write, r["readOnly"])
			}
			id := ident(e)
			minted := r["eventName"] == "ListRoles" && strings.HasPrefix(str0(id, "userName"), "temp-") // the escalation's new key, used
			if id["type"] != "IAMUser" || (id["userName"] != user && !minted) || !strings.HasPrefix(str0(id, "accessKeyId"), "AKIA") {
				t.Fatalf("%s %d: identity %v", name, i, id)
			}
			if r["recipientAccountId"] != prod(c) || r["awsRegion"] != "us-east-1" {
				t.Fatalf("%s %d: account %v region %v", name, i, r["recipientAccountId"], r["awsRegion"])
			}
			wantDet := []string{}
			if i == detAt {
				wantDet = []string{det}
			}
			if !slices.Equal(l.Detections, wantDet) && (len(wantDet) != 0 || len(l.Detections) != 0) {
				t.Fatalf("%s %d: detections %v, want %v", name, i, l.Detections, wantDet)
			}
			if i > 0 && evs[i-1].TS >= e.TS {
				t.Fatalf("%s %d: not after the previous event", name, i)
			}
		}
		x := sanity.NewEnv(sdktest.World(), end-86400, end, false)
		if msgs := checkAll(t, x, decode(t, evs)); len(msgs) > 0 {
			t.Fatalf("%s: sanity violations %v", name, msgs)
		}
	}

	gone := ident(off[0])["userName"].(string)
	check("offboarded", off, "st", "st-1", gone, []string{"ListBuckets", "PutBucketAcl"}, []bool{false, true}, 1, "det_a")
	acl := rec(off[1])["requestParameters"].(map[string]any)
	if b, _ := json.Marshal(acl); !strings.Contains(string(b), "AllUsers") {
		t.Fatalf("PutBucketAcl does not grant public read: %s", b)
	}

	active := sdktest.World().OwnedIamUser()
	check("escalation", adm, "st2", "st2-1", active.Name, []string{"CreateUser", "AttachUserPolicy", "CreateAccessKey", "ListRoles"}, []bool{true, true, true, false}, 1, "det_b")
	created := rec(adm[0])["requestParameters"].(map[string]any)["userName"].(string)
	if !strings.HasPrefix(created, "temp-") {
		t.Fatalf("created user %q", created)
	}
	attach := rec(adm[1])["requestParameters"].(map[string]any)
	if attach["userName"] != created || attach["policyArn"] != "arn:aws:iam::aws:policy/AdministratorAccess" {
		t.Fatalf("AttachUserPolicy %v", attach)
	}
	key := rec(adm[2])["responseElements"].(map[string]any)["accessKey"].(map[string]any)
	if key["userName"] != created || !strings.HasPrefix(str0(key, "accessKeyId"), "AKIA") {
		t.Fatalf("CreateAccessKey %v", key)
	}

	off2, adm2 := storyHalves(t, 4)
	a, _ := json.Marshal(append(off, adm...))
	b, _ := json.Marshal(append(off2, adm2...))
	if !bytes.Equal(a, b) {
		t.Fatal("same seed, different story halves")
	}
	off3, _ := storyHalves(t, 5)
	if rec(off3[0])["eventID"] == rec(off[0])["eventID"] {
		t.Fatal("a different seed gave the same eventID")
	}
}

// Available follows the aws section of the configuration.
func TestAvailableFollowsConfig(t *testing.T) {
	t.Parallel()
	w := freshWorld(t)
	if !(source{}).Available(w) {
		t.Fatal("the default world configures aws")
	}
	w.HasAWS = false
	if (source{}).Available(w) {
		t.Fatal("available without an aws section")
	}
}

// Render passes a record that is not a map through unchanged; Retime leaves an unparseable or missing session
// time alone and still moves eventTime.
func TestRenderAndRetimeEdges(t *testing.T) {
	t.Parallel()
	raw := json.RawMessage(`{"a":1}`)
	e := sdk.Ev{Record: raw}
	if got, ok := (source{}).Render(sdktest.Ctx(1), &e, "eventbridge").(json.RawMessage); !ok || string(got) != string(raw) {
		t.Fatalf("non-map record rendered as %v", got)
	}
	r := map[string]any{"eventTime": "x", "userIdentity": map[string]any{"sessionContext": map[string]any{
		"attributes": map[string]any{"creationDate": "garbage"}}}, "responseElements": map[string]any{"credentials": map[string]any{}}}
	e = sdk.Ev{Record: r}
	(source{}).Retime(&e, end, 60)
	if r["eventTime"] != sdk.ISO(end, false) {
		t.Fatalf("eventTime %v", r["eventTime"])
	}
	if got := sub(sub(sub(r, "userIdentity"), "sessionContext"), "attributes")["creationDate"]; got != "garbage" {
		t.Fatalf("unparseable creationDate rewritten to %v", got)
	}
	if _, ok := sub(sub(r, "responseElements"), "credentials")["expiration"]; ok {
		t.Fatal("absent expiration was created")
	}
	e = sdk.Ev{Record: map[string]any{"eventTime": "x"}} // no identity, no response
	(source{}).Retime(&e, end, 60)
}

// A world without resources still yields usable names: every resource lookup falls back to a fixed placeholder
// instead of panicking or returning an empty name.
func TestResourceFallbacks(t *testing.T) {
	t.Parallel()
	w := freshWorld(t)
	w.Resources = nil
	c := sdktest.Ctx(1)
	c.World = w
	acct := prod(c)
	if _, ok := pickRes(c, "aws_s3_bucket", acct); ok {
		t.Fatal("picked a resource from an empty world")
	}
	if got := resName(c, "aws_s3_bucket", acct, "fb"); got != "fb" {
		t.Fatalf("resName %q", got)
	}
	if got := managedRoleName(c, acct); got != "app-role" {
		t.Fatalf("managedRoleName %q", got)
	}
	if got := artifactBucket(c, acct); got != "example-artifacts" {
		t.Fatalf("artifactBucket %q", got)
	}
	if got := breakGlassRole(c, acct); got != "break-glass" {
		t.Fatalf("breakGlassRole %q", got)
	}

	// An unmanaged role without a break-glass name is used when no role says break-glass.
	w.Resources = []sdk.Resource{{Kind: "aws_iam_role", Name: "legacy-admin", Account: acct, Managed: false}}
	if got := breakGlassRole(c, acct); got != "legacy-admin" {
		t.Fatalf("breakGlassRole %q", got)
	}

	// With the default world, lookups return real resources of the account.
	d := sdktest.Ctx(1)
	if got := resName(d, "aws_s3_bucket", acct, "fb"); got == "fb" {
		t.Fatal("resName fell back with buckets configured")
	}
	if got := managedRoleName(d, acct); got == "app-role" {
		t.Fatal("managedRoleName fell back with roles configured")
	}
	if got := artifactBucket(d, acct); got == "example-artifacts" {
		t.Fatal("artifactBucket fell back with buckets configured")
	}
}

// Small planners: the change kinds default to every writable kind, a team pick falls back to anyone active, and
// nextString changes the value unless repeats are allowed.
func TestPlannerHelpers(t *testing.T) {
	t.Parallel()
	if got := kindsOr(nil); !slices.Equal(got, cfg.AWSChangeKinds) || len(got) == 0 {
		t.Fatalf("kindsOr(nil) = %v", got)
	}
	if got := kindsOr([]string{"aws_s3_bucket"}); !slices.Equal(got, []string{"aws_s3_bucket"}) {
		t.Fatalf("kindsOr kept %v", got)
	}
	c := sdktest.Ctx(2)
	w := c.World
	if p := teamPerson(c, end, 3600, "no-such-team"); p.Email() == "" || p.Offboarded {
		t.Fatalf("fallback person %+v", p)
	}
	team := w.ActivePeople[0].Team
	for range 20 {
		if p := teamPerson(c, end, 3600, team); p.Team != team {
			t.Fatalf("picked %s of team %s, want team %s", p.Email(), p.Team, team)
		}
	}
	xs := []string{"a", "b", "c"}
	for range 50 {
		if got := nextString(c, false, xs, "a"); got == "a" || !slices.Contains(xs, got) {
			t.Fatalf("nextString repeated or invented %q", got)
		}
	}
	repeats := false
	for range 200 {
		got := nextString(c, true, xs, "a")
		if !slices.Contains(xs, got) {
			t.Fatalf("nextString invented %q", got)
		}
		repeats = repeats || got == "a"
	}
	if !repeats {
		t.Fatal("free nextString never repeated the current value")
	}
}

// apiCall turns a record into a successful AwsApiCall of name with the given requestParameters.
func apiCall(name string, params map[string]any) []func(map[string]any) {
	p := func(m map[string]any) { m["requestParameters"] = params }
	return []func(map[string]any){set("eventType", "AwsApiCall"), set("eventName", name), set("errorCode", nil), set("errorMessage", nil), p}
}

func fullUser(name string) map[string]any {
	return map[string]any{"userName": name, "path": "/", "userId": "AIDAEXAMPLE0123456789", "arn": "arn:aws:iam::111111111111:user/" + name,
		"createDate": "2026-11-01T00:00:00Z"}
}

func fullKey(user string) map[string]any {
	k := map[string]any{"status": "Active", "accessKeyId": "AKIAEXAMPLE012345678", "createDate": "2026-11-01T00:00:00Z"}
	if user != "" {
		k["userName"] = user
	}
	return k
}

func ruleSet(group string) map[string]any {
	return map[string]any{"_return": true, "securityGroupRuleSet": map[string]any{"items": []any{map[string]any{"groupId": group,
		"securityGroupRuleId": "sgr-0123456789abcdef0"}}}}
}

// Planted records of an API carry the same requestParameters and responseElements keys as benign records of the
// same API (tags aside: only the service user lookalike tags its user), so a rule cannot tell them apart by a
// missing field. A root user's own access key names no user and is compared without userName.
func TestPlantedShapesMatchBaseline(t *testing.T) {
	t.Parallel()
	evs := run(t, 20000, 3, 2)
	keys := func(m map[string]any, path string) string {
		var ks []string
		for k := range sanity.Obj(m, path) {
			if k != "tags" && k != "userName" {
				ks = append(ks, k)
			}
		}
		slices.Sort(ks)
		return strings.Join(ks, ",")
	}
	shape := func(r map[string]any) string {
		return keys(r, "requestParameters") + "|" + keys(r, "responseElements") + "|" + keys(r, "responseElements.user") + "|" +
			keys(r, "responseElements.accessKey") + "|" + strings.Join(func() []string {
			var out []string
			for _, it := range sanity.Arr(r, "responseElements.securityGroupRuleSet.items") {
				for k := range it.(map[string]any) {
					if k != "description" {
						out = append(out, k)
					}
				}
			}
			slices.Sort(out)
			return out
		}(), ",")
	}
	names := []string{"CreateUser", "CreateAccessKey", "ListBuckets", "AuthorizeSecurityGroupIngress"}
	base, planted := map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, e := range evs {
		r := rec(e)
		n := str0(r, "eventName")
		if !slices.Contains(names, n) || r["errorCode"] != nil {
			continue
		}
		m := base
		if e.Label.Scenario != "baseline" {
			m = planted
		}
		if m[n] == nil {
			m[n] = map[string]bool{}
		}
		m[n][shape(r)] = true
	}
	for _, n := range names {
		if len(base[n]) == 0 || len(planted[n]) == 0 {
			t.Fatalf("%s: baseline shapes %v, planted shapes %v: need both", n, base[n], planted[n])
		}
		for s := range planted[n] {
			if !base[n][s] {
				t.Errorf("%s: planted shape %q is not a baseline shape %v", n, s, base[n])
			}
		}
	}
}
