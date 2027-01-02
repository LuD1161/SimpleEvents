package aws

// Generated CloudTrail records must look like real ones.
//
// Checked against corpus/ (shapes of real, published CloudTrail records and the AWS API models; see
// corpus/SOURCES.md). A failure here means the generator drifted from reality, or the corpus learned something
// new: fix the generator, or explain the difference here.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/ctmodel"
)

// Identity types AWS documents that no public dataset we use contains. They stay unverified until a real capture
// confirms them (see README "Accuracy").
// SAMLUser: written from the CloudTrail userIdentity reference (principalId, userName, identityProvider),
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
// WebIdentityUser was verified against the maintainer's real test account on 2026-11-18 (corpus/real_test_account_shapes.json,
// web_identity_shape): successful AssumeRoleWithWebIdentity plus follow-on AssumedRole records with populated
// webIdFederationData; SAMLUser has no capture yet.
var unverifiedIdentityTypes = map[string]bool{"SAMLUser": true}

// Request parameters CloudTrail logs that are not input members of the API model. CloudTrail does not log the
// SAML assertion itself (`SAMLAssertion`); its documented example record carries the assertion's ID instead
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html).
// CloudTrail-logged request parameters that are not input members of the API model (STS logs the assertion/token
// ID, never the assertion/token itself). Both verified against real records in corpus/real_test_account_shapes.json
// (webIdentityTokenId, 2026-11-18 capture) or the documented SAML example.
var unmodelledParams = map[string]bool{
	"sts.amazonaws.com:AssumeRoleWithSAML.samlAssertionID":           true,
	"sts.amazonaws.com:AssumeRoleWithWebIdentity.webIdentityTokenId": true,
	"ssm.amazonaws.com:ListInstanceAssociations.InstanceId":          true,
	// Logged by RDS for a call its botocore model takes without this member (the 2026-12-20 coverage capture:
	// DescribeDataGroups answered InvalidAction and logged requestParameters with includeShared).
	"rds.amazonaws.com:DescribeDataGroups.includeShared": true,
	// Logged by Lambda in its 2026-12-20 coverage capture: GetAccountSettings names the feature flags the client
	// asks for, an Invoke that Lambda makes itself (a durable function's replay) names the function as its source,
	// and InvokeExecution, the record of an asynchronous invocation, is no API operation at all.
	"lambda.amazonaws.com:GetAccountSettings.includeBlacklistedFeatures":                   true,
	"lambda.amazonaws.com:GetAccountSettings.includeDeprecatedFeaturesAccess":              true,
	"lambda.amazonaws.com:GetAccountSettings.includeDeprecatedRuntimeDetails":              true,
	"lambda.amazonaws.com:GetAccountSettings.includePreviewFeatures":                       true,
	"lambda.amazonaws.com:GetAccountSettings.includeUnreservedConcurrentExecutionsMinimum": true,
	"lambda.amazonaws.com:Invoke.contentType":                                              true,
	"lambda.amazonaws.com:Invoke.sourceAccount":                                            true,
	"lambda.amazonaws.com:Invoke.sourceArn":                                                true,
	"lambda.amazonaws.com:InvokeExecution.contentType":                                     true,
	"lambda.amazonaws.com:InvokeExecution.functionName":                                    true,
	"lambda.amazonaws.com:InvokeExecution.logType":                                         true,
	"lambda.amazonaws.com:InvokeExecution.sourceAccount":                                   true,
	"lambda.amazonaws.com:InvokeExecution.sourceArn":                                       true,
	// RunInstances logs the image and the instance counts under instancesSet, as the original EC2 API named them;
	// the model has ImageId, MinCount and MaxCount at the top. Verified in the EC2 coverage capture
	// (apidata/ec2.json).
	"ec2.amazonaws.com:RunInstances.instancesSet": true,
	// Logged by ECS on a recorded RegisterTaskDefinition (dryrun false), though the botocore model has no such member.
	"ecs.amazonaws.com:RegisterTaskDefinition.dryrun": true,
	// The same on a recorded UpdateService (the ECS coverage capture, apidata/ecs.json).
	"ecs.amazonaws.com:UpdateService.dryrun": true,
}

// Events the generator emits that no public dataset or checked API model covers yet.
// S3 and EC2 aren't in the API-model check (their CloudTrail parameters don't follow the API models; see corpus/SOURCES.md); any name left here exists
// in neither source and is listed so it gets reviewed.
var allowedUnverifiedEvents = map[string]bool{
	// The two EC2 service events are not API operations, so no API model lists them; their shape (accountId and
	// invokedBy, no type) is the documented service-event shape
	// (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/non-api-aws-service-events.html).
	"ec2.amazonaws.com:AutomatedDefaultVpcCreation": true, "ec2.amazonaws.com:SharedSnapshotVolumeCreated": true,
	"s3.amazonaws.com:ListBuckets": true, "s3.amazonaws.com:GetBucketPolicy": true, "s3.amazonaws.com:PutBucketTagging": true,
	"s3.amazonaws.com:DeleteBucketPublicAccessBlock": true,
	"ec2.amazonaws.com:DescribeSecurityGroups":       true, "ec2.amazonaws.com:DescribeVpcs": true,
	"ec2.amazonaws.com:RevokeSecurityGroupIngress": true, "ec2.amazonaws.com:CreateTags": true,
	"ec2.amazonaws.com:ModifyInstanceAttribute": true,
	// Reviewed against the maintainer's test-account capture (corpus/real_test_account_shapes.json), whose
	// parameter shapes the next subtest compares; neither the public datasets nor the API model subset has them.
	"ec2.amazonaws.com:DescribeAddresses": true, "ec2.amazonaws.com:DescribeDhcpOptions": true,
	"ec2.amazonaws.com:DescribeInternetGateways": true, "ec2.amazonaws.com:DescribeRouteTables": true,
	"ec2.amazonaws.com:DescribeVpnGateways": true, "s3.amazonaws.com:GetBucketAcl": true, "s3.amazonaws.com:GetBucketEncryption": true,
	"s3.amazonaws.com:GetBucketLifecycle": true, "s3.amazonaws.com:GetBucketLocation": true, "s3.amazonaws.com:GetBucketLogging": true,
	"s3.amazonaws.com:GetBucketVersioning": true,
	// Lambda logs an asynchronous invocation as InvokeExecution, made by itself (userIdentity type AWSService), as
	// its 2026-12-20 coverage capture shows: no API model lists it.
	"lambda.amazonaws.com:InvokeExecution": true,
	// CloudWatch's PutCompositeAlarm is in the CloudWatch coverage capture (apidata/cloudwatch.json),
	// whose record layout posture_drift follows; the monitoring model is not in the checked subset.
	"monitoring.amazonaws.com:PutCompositeAlarm": true,
	// These low-rate baseline reads are API operations but absent from the checked dataset/model subset; they are
	// synthetic CloudTrail records using the corresponding AWS API operation names.
	"backup.amazonaws.com:ListTags": true, "elasticloadbalancing.amazonaws.com:DescribeTargetHealth": true,
	"inspector2.amazonaws.com:ListFindings": true, "kinesis.amazonaws.com:ListShards": true,
	"ssm.amazonaws.com:ListInstanceAssociations": true, "states.amazonaws.com:DescribeStateMachine": true,
	"states.amazonaws.com:ListExecutions": true, "states.amazonaws.com:ListTagsForResource": true,
	// posture_drift's writes in EC2, S3 and Bedrock Agents, whose models stay out of the check above (EC2's and S3's
	// parameters do not follow their models; Bedrock's event source spans several models). Each record's keys are the
	// input and output members of the botocore model named here (ec2 2016-11-15, s3 2006-03-01, s3control
	// 2018-08-20, bedrock-agent 2023-06-05), laid out as the coverage captures in sources/aws/apidata log the same
	// operation (ec2.json, vpc.json, s3.json, bedrock.json; the EC2 ones and CreateAgent refused there, so their
	// successful responses follow the model alone).
	"ec2.amazonaws.com:CreateLaunchTemplate": true, "ec2.amazonaws.com:CreateSecurityGroup": true,
	"ec2.amazonaws.com:CreateVpcEndpoint": true, "ec2.amazonaws.com:CreateClientVpnEndpoint": true,
	"ec2.amazonaws.com:ModifyClientVpnEndpoint": true, "ec2.amazonaws.com:CreateTransitGateway": true,
	"ec2.amazonaws.com:ModifyTransitGateway": true, "ec2.amazonaws.com:ModifyVpcEndpointServicePermissions": true,
	"ec2.amazonaws.com:CreateDefaultVpc": true, "ec2.amazonaws.com:CreateDefaultSubnet": true,
	"s3.amazonaws.com:CreateAccessPoint": true, "s3.amazonaws.com:PutBucketOwnershipControls": true,
	"bedrock.amazonaws.com:CreateAgent": true, "bedrock.amazonaws.com:UpdateAgent": true,
}

func load(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "corpus", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// skel is the JSON shape of v: keys, types and nesting, with no values. Corpus skeletons use the same form:
// a map, a one-element list, or a type name ("str", "int", "float", "bool", "null", or "a|b" unions).
func skel(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = skel(e)
		}
		return out
	case []any:
		var inner any
		for _, e := range x {
			if inner == nil {
				inner = skel(e)
			} else {
				inner = merge(inner, skel(e))
			}
		}
		if inner == nil {
			return []any{}
		}
		return []any{inner}
	case nil:
		return "null"
	case bool:
		return "bool"
	case int, int64:
		return "int"
	case float64:
		return "float"
	}
	return "str"
}

func types(s any) map[string]bool {
	switch x := s.(type) {
	case map[string]any:
		return map[string]bool{"object": true}
	case []any:
		return map[string]bool{"array": true}
	case string:
		out := map[string]bool{}
		for _, p := range strings.Split(x, "|") {
			out[p] = true
		}
		return out
	}
	return map[string]bool{}
}

func merge(a, b any) any {
	switch x := a.(type) {
	case map[string]any:
		if y, ok := b.(map[string]any); ok {
			out := map[string]any{}
			for k, v := range x {
				out[k] = v
			}
			for k, v := range y {
				if old, ok := out[k]; ok {
					out[k] = merge(old, v)
				} else {
					out[k] = v
				}
			}
			return out
		}
	case []any:
		if y, ok := b.([]any); ok {
			if len(x) == 0 || len(y) == 0 {
				if len(x) == 0 {
					return y
				}
				return x
			}
			return []any{merge(x[0], y[0])}
		}
	}
	if fmt.Sprint(a) == fmt.Sprint(b) {
		return a
	}
	// Keep structure when one side is null (an optional object), otherwise widen to a type union.
	if a == "null" {
		switch b.(type) {
		case map[string]any, []any:
			return b
		}
	}
	if b == "null" {
		switch a.(type) {
		case map[string]any, []any:
			return a
		}
	}
	u := types(a)
	for k := range types(b) {
		u[k] = true
	}
	return strings.Join(sortedKeys(u), "|")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// mismatches lists type disagreements on keys both shapes have. Keys only one side has are not errors here.
// deepMerge recursively merges two decoded JSON shapes: map keys from both sides, b winning on scalar conflicts.
// The test-account capture and the public corpora merge so a field either corpus alone lacks (populated
// webIdFederationData) still counts as seen in real data.
func deepMerge(a, b any) any {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		out := make(map[string]any, len(am)+len(bm))
		for k, v := range am {
			out[k] = v
		}
		for k, v := range bm {
			if av, ok := out[k]; ok {
				out[k] = deepMerge(av, v)
			} else {
				out[k] = v
			}
		}
		return out
	}
	if b != nil {
		return b
	}
	return a
}

func mismatches(gen, real any, path string) []string {
	var out []string
	gm, gok := gen.(map[string]any)
	rm, rok := real.(map[string]any)
	if gok && rok {
		for _, k := range sortedKeys(gm) {
			if rv, ok := rm[k]; ok {
				out = append(out, mismatches(gm[k], rv, path+"."+k)...)
			}
		}
		return out
	}
	gl, gok := gen.([]any)
	rl, rok := real.([]any)
	if gok && rok {
		if len(gl) > 0 && len(rl) > 0 {
			return mismatches(gl[0], rl[0], path+"[]")
		}
		return nil
	}
	g, r := types(gen), types(real)
	// null on either side means "absent in that record": not a type conflict.
	subset := true
	for k := range g {
		if k != "null" && !r[k] {
			subset = false
		}
	}
	if !subset && !r["null"] {
		out = append(out, fmt.Sprintf("%s: generated %v vs real %v", path, sortedKeys(g), sortedKeys(r)))
	}
	return out
}

// extraKeys lists the keys the generator emits that real records never have (recursive, objects only).
func extraKeys(gen, real any, path string) []string {
	var out []string
	gm, gok := gen.(map[string]any)
	rm, rok := real.(map[string]any)
	if gok && rok {
		for _, k := range sortedKeys(gm) {
			if rv, ok := rm[k]; !ok {
				out = append(out, path+"."+k)
			} else {
				out = append(out, extraKeys(gm[k], rv, path+"."+k)...)
			}
		}
	}
	return out
}

type shapes struct {
	EventVersions map[string]int `json:"event_versions"`
	TopLevel      struct {
		Always   []string `json:"always"`
		Optional []string `json:"optional"`
	} `json:"top_level"`
	UserIdentity map[string]any            `json:"user_identity"`
	Events       map[string]map[string]any `json:"events"`
}

type apiModels struct {
	Services map[string]struct {
		Operations map[string][]string `json:"operations"`
	} `json:"services"`
}

// generated is the corpus test input: 20000 events with every AWS scenario twice.
func generated(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range run(t, 20000, 5, 2) {
		out = append(out, e.Record.(map[string]any))
	}
	return out
}

func TestAgainstRealShapes(t *testing.T) {
	var corpus shapes
	load(t, "aws_cloudtrail_shapes.json", &corpus)
	var api apiModels
	load(t, "api_input_members.json", &api)
	records := generated(t)

	t.Run("top level keys", func(t *testing.T) {
		known := map[string]bool{}
		for _, k := range append(slices.Clone(corpus.TopLevel.Always), corpus.TopLevel.Optional...) {
			known[k] = true
		}
		for _, r := range records {
			for k := range r {
				if !known[k] {
					t.Fatalf("%v: key %s is in no real record", r["eventName"], k)
				}
			}
			for _, k := range corpus.TopLevel.Always {
				if _, ok := r[k]; !ok {
					t.Fatalf("%v: missing always-present key %s", r["eventName"], k)
				}
			}
		}
	})

	t.Run("event version seen in real data", func(t *testing.T) {
		for _, r := range records {
			if _, ok := corpus.EventVersions[r["eventVersion"].(string)]; !ok {
				t.Fatalf("eventVersion %v never seen in real data", r["eventVersion"])
			}
		}
	})

	t.Run("user identity shapes", func(t *testing.T) {
		var capture shapes
		load(t, "real_test_account_shapes.json", &capture)
		userIdentity := deepMerge(corpus.UserIdentity, capture.UserIdentity)
		seen := map[string]bool{}
		for _, r := range records {
			ui := r["userIdentity"].(map[string]any)
			typ, _ := ui["type"].(string)
			if typ == "" {
				typ = "missing" // service events carry no type; the corpus files their shape under "missing"
			}
			seen[typ] = true
			if unverifiedIdentityTypes[typ] {
				continue
			}
			realMap, ok := userIdentity.(map[string]any)
			if !ok {
				t.Fatalf("merged identity shapes are not a map")
				return
			}
			real, ok := realMap[typ]
			if !ok {
				t.Fatalf("identity type %s never seen in real data", typ)
			}
			if m := mismatches(skel(ui), real, ""); len(m) > 0 {
				t.Fatalf("%s: %v", typ, m)
			}
			if m := extraKeys(skel(ui), real, ""); len(m) > 0 {
				t.Fatalf("%s: generated keys not in any real record: %v", typ, m)
			}
		}
		verified := 0
		for typ := range seen {
			if !unverifiedIdentityTypes[typ] {
				verified++
			}
		}
		if verified == 0 {
			t.Fatal("no verified identity type generated")
		}
	})

	t.Run("event parameters match real records", func(t *testing.T) {
		checked := map[string]bool{}
		for _, r := range records {
			key := r["eventSource"].(string) + ":" + r["eventName"].(string)
			real, ok := corpus.Events[key]
			if !ok {
				continue
			}
			checked[key] = true
			for _, field := range []string{"requestParameters", "responseElements", "additionalEventData"} {
				if rv, ok := real[field]; ok && r[field] != nil {
					if m := mismatches(skel(r[field]), rv, ""); len(m) > 0 {
						t.Fatalf("%s %s: %v", key, field, m)
					}
				}
			}
		}
		if len(checked) < 15 {
			t.Fatalf("only %d events compared with real records: %v", len(checked), sortedKeys(checked))
		}
	})

	t.Run("event names exist in real data or API models", func(t *testing.T) {
		suffix := regexp.MustCompile(`\d{8}(v\d+)?$`)
		unknown := map[string]bool{}
		for _, r := range records {
			src, name := r["eventSource"].(string), r["eventName"].(string)
			op := suffix.ReplaceAllString(name, "")
			if _, ok := corpus.Events[src+":"+name]; ok {
				continue
			}
			if svc, ok := api.Services[src]; ok {
				if _, ok := svc.Operations[op]; ok {
					continue
				}
			}
			unknown[src+":"+name] = true
		}
		for _, k := range sortedKeys(unknown) {
			if !allowedUnverifiedEvents[k] {
				t.Errorf("%s exists in no public dataset or API model; add it to allowedUnverifiedEvents after review", k)
			}
		}
	})

	t.Run("event parameters match the real test account capture", func(t *testing.T) {
		var real shapes
		load(t, "real_test_account_shapes.json", &real)
		var meta struct {
			Coverage struct {
				RecordsCaptured int `json:"records_captured"`
			} `json:"coverage"`
			ConsoleRecords int `json:"session_credential_from_console_records"`
		}
		load(t, "real_test_account_shapes.json", &meta)
		if meta.Coverage.RecordsCaptured < 1000 {
			t.Fatalf("capture shrank: only %d records", meta.Coverage.RecordsCaptured)
		}
		if meta.ConsoleRecords == 0 {
			t.Fatal("capture documents no console-flagged records; re-run the capture before relying on it")
		}
		checked := map[string]bool{}
		for _, r := range records {
			key := r["eventSource"].(string) + ":" + r["eventName"].(string)
			entry, ok := real.Events[key]
			if !ok {
				continue
			}
			checked[key] = true
			for _, field := range []string{"requestParameters", "responseElements", "additionalEventData"} {
				if rv, ok := entry[field]; ok && r[field] != nil {
					if m := mismatches(skel(r[field]), rv, ""); len(m) > 0 {
						t.Fatalf("%s %s (real test account): %v", key, field, m)
					}
				}
			}
		}
		t.Logf("%d generated events matched against the test-account capture: %v", len(checked), sortedKeys(checked))
	})

	t.Run("request parameters are API members", func(t *testing.T) {
		suffix := regexp.MustCompile(`\d{8}(v\d+)?$`)
		bad := map[string]bool{}
		for _, r := range records {
			svc, ok := api.Services[r["eventSource"].(string)]
			params, isMap := r["requestParameters"].(map[string]any)
			if !ok || !isMap {
				continue
			}
			op := suffix.ReplaceAllString(r["eventName"].(string), "")
			// EC2 and S3 do not log their input members by name: EC2 wraps newer calls in <Operation>Request and
			// logs lists under their XML names (instancesSet), S3 logs URI, header and sub-resource keys
			// (bucketName, x-amz-acl, tagging). sdk/ctmodel applies those protocol rules; its top-level keys are
			// compared here.
			if m, err := ctmodel.Load(r["eventSource"].(string)); err == nil && (m.Protocol == "ec2" || m.Protocol == "rest-xml") {
				got, err := ctmodel.CheckRequest(m.Source, op, params)
				if err != nil {
					continue // no operation of that name: the event-name check above covers it
				}
				for _, x := range got {
					if !strings.ContainsAny(x.Path, ".[") {
						bad[fmt.Sprintf("%s:%s.%s", r["eventSource"], op, x.Path)] = true
					}
				}
				continue
			}
			members := map[string]bool{}
			for _, m := range svc.Operations[op] {
				members[strings.ToLower(m)] = true
			}
			for k := range params {
				if !members[strings.ToLower(k)] {
					bad[fmt.Sprintf("%s:%s.%s", r["eventSource"], op, k)] = true
				}
			}
		}
		for _, k := range sortedKeys(bad) {
			if !unmodelledParams[k] {
				t.Errorf("%s is not an input member of the API model", k)
			}
		}
	})
}
