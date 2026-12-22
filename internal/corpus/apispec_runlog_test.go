package corpus

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

// A coverage run of S3 in the later harness's layout (runlog.jsonl, .matches.json, cloudtrail/unmatched/), small
// enough to read: a setup call through another service's API that is not a call of the run, SDK operations that
// CloudTrail logs under another eventName (ListObjectsV2 as ListObjects, a second client's PutPublicAccessBlock as
// PutAccountPublicAccessBlock), data events, a batch delete from the role without permissions whose key S3 logs as
// its own event in the caller's session, a presigned URL and an anonymous request fetched with curl, and a call that
// left no record.

const (
	bucketAccount = "111111111111"
	bucketName    = "team1-coverage-bucket-alpha"
	bucketKey     = "docs/a.txt"
	bucketCIARN   = "arn:aws:sts::" + bucketAccount + ":assumed-role/ci-oidc/api-coverage"
	bucketCID     = "AROAEXAMPLE000000001:api-coverage"
	bucketNoARN   = "arn:aws:sts::" + bucketAccount + ":assumed-role/s3-smoke-denied/coverage"
	bucketNoID    = "AROAEXAMPLE000000002:coverage"
	bucketVersion = "Vx3kExampleVersion0000000000_aZ9"
	bucketCurl    = "curl/7.88.1"
)

// bucketRequestID is a call's requestID as S3 returns it: 16 uppercase letters and digits.
func bucketRequestID(n int) string { return fmt.Sprintf("REQ%013d", n) }

// bucketRecord is an S3 record of the capture: a data event unless management says otherwise.
func bucketRecord(event string, n int, requestID, at, principal, arn string, management bool) map[string]any {
	rec := widgetRecord(event, n, requestID, at, principal, arn)
	rec["eventSource"], rec["awsRegion"] = "s3.amazonaws.com", "us-east-1"
	rec["userAgent"] = "[Boto3/1.45.5 md/Botocore#1.45.5]"
	rec["requestParameters"] = map[string]any{"bucketName": bucketName, "Host": bucketName + ".s3.amazonaws.com"}
	rec["responseElements"] = nil
	rec["tlsDetails"] = widgetTLS(bucketName + ".s3.amazonaws.com")
	rec["additionalEventData"] = map[string]any{"SignatureVersion": "SigV4", "AuthenticationMethod": "AuthHeader", "bytesTransferredIn": 0}
	rec["eventCategory"], rec["managementEvent"] = "Management", true
	if !management {
		rec["eventCategory"], rec["managementEvent"] = "Data", false
		rec["requestParameters"].(map[string]any)["key"] = bucketKey
		rec["resources"] = []any{map[string]any{"accountId": bucketAccount, "type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::" + bucketName},
			map[string]any{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::" + bucketName + "/" + bucketKey}}
	}
	return rec
}

func bucketCapture(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "s3", widgetModel, "service-2.json.gz"), `{"metadata":{"endpointPrefix":"s3","signingName":"s3"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,cloudtrail_logged,event_source,event_name,read_only\n"+
		"CreateBucket,yes,yes,s3.amazonaws.com,CreateBucket,False\nListObjectsV2,yes,yes,s3.amazonaws.com,ListObjects,True\n"+
		"ListObjects,yes (2 calls),yes,s3.amazonaws.com,ListObjects,True\nDeleteObjects,yes,yes,s3.amazonaws.com,DeleteObjects,False\n"+
		"DeleteObject,yes,yes,s3.amazonaws.com,DeleteObject,False\n"+
		"GetObject,yes (2 calls),yes,s3.amazonaws.com,GetObject,True\n"+
		"s3control:PutPublicAccessBlock,yes,yes,s3.amazonaws.com,PutAccountPublicAccessBlock,False\nHeadBucket,yes,no,,,\n"+
		"WriteGetObjectResponse,\"no, only inside an Object Lambda invocation\",unknown,,,\n")
	lines := []string{
		`{"ts":"2026-11-20T09:59:00+00:00","op":"CreateTrail","variant":null,"principal":"admin","status":200,"request_id":null,"error":null,"service":"cloudtrail"}`,
		fmt.Sprintf(`{"ts":"2026-11-20T10:00:00+00:00","op":"CreateBucket","variant":"data","principal":"admin","status":200,"request_id":%q,"error":null,"service":"s3"}`, bucketRequestID(1)),
		fmt.Sprintf(`{"ts":"2026-11-20T10:00:10+00:00","op":"ListObjectsV2","variant":null,"principal":"admin","status":200,"request_id":%q,"error":null,"service":"s3"}`, bucketRequestID(2)),
		fmt.Sprintf(`{"ts":"2026-11-20T10:00:20+00:00","op":"DeleteObjects","variant":"denied","principal":"noperm-role","status":200,"request_id":%q,"error":null,"service":"s3"}`, bucketRequestID(3)),
		fmt.Sprintf(`{"ts":"2026-11-20T10:00:30+00:00","op":"GetObject","variant":null,"principal":"presigned","status":"200","request_id":%q,"error":null,"service":"s3","via":"curl"}`, bucketRequestID(4)),
		fmt.Sprintf(`{"ts":"2026-11-20T10:00:40+00:00","op":"GetObject","variant":null,"principal":"anonymous","status":"403","request_id":%q,"error":null,"service":"s3","via":"curl"}`, bucketRequestID(5)),
		fmt.Sprintf(`{"ts":"2026-11-20T10:00:50+00:00","op":"PutPublicAccessBlock","variant":"account","principal":"admin","status":200,"request_id":%q,"error":null,"service":"s3control"}`, bucketRequestID(6)),
		fmt.Sprintf(`{"ts":"2026-11-20T10:01:00+00:00","op":"HeadBucket","variant":null,"principal":"admin","status":200,"request_id":%q,"error":null,"service":"s3"}`, bucketRequestID(7)),
	}
	put(t, filepath.Join(capture, "runlog.jsonl"), strings.Join(lines, "\n")+"\n")
	matches := map[string][]map[string]string{}
	for i := 1; i <= 6; i++ {
		matches[bucketRequestID(i)] = []map[string]string{{"eventID": widgetEventID(i)}}
	}
	raw, err := json.Marshal(matches)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(capture, ".matches.json"), string(raw))

	create := bucketRecord("CreateBucket", 1, bucketRequestID(1), "2026-11-20T10:00:00Z", bucketCID, bucketCIARN, true)
	list := bucketRecord("ListObjects", 2, bucketRequestID(2), "2026-11-20T10:00:10Z", bucketCID, bucketCIARN, false)
	list["requestParameters"].(map[string]any)["list-type"] = "2"
	del := bucketRecord("DeleteObjects", 3, bucketRequestID(3), "2026-11-20T10:00:20Z", bucketNoID, bucketNoARN, false)
	del["requestParameters"].(map[string]any)["delete"] = ""
	child := bucketRecord("DeleteObject", 11, "", "2026-11-20T10:00:21Z", bucketNoID, bucketNoARN, false)
	child["eventType"], child["requestParameters"] = "AwsServiceEvent", nil
	child["errorCode"], child["errorMessage"] = "AccessDenied", "Access Denied"
	child["additionalEventData"].(map[string]any)["parentRequestID"] = bucketRequestID(3)
	presigned := bucketRecord("GetObject", 4, bucketRequestID(4), "2026-11-20T10:00:30Z", bucketCID, bucketCIARN, false)
	presigned["userAgent"] = "[" + bucketCurl + "]"
	presigned["requestParameters"].(map[string]any)["Expires"] = "1795000000"
	presigned["requestParameters"].(map[string]any)["versionId"] = bucketVersion
	presigned["additionalEventData"].(map[string]any)["AuthenticationMethod"] = "QueryString"
	anon := bucketRecord("GetObject", 5, bucketRequestID(5), "2026-11-20T10:00:40Z", "", "", false)
	anon["userIdentity"] = map[string]any{"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}
	anon["userAgent"] = "[" + bucketCurl + "]"
	anon["errorCode"], anon["errorMessage"] = "AccessDenied", "Access Denied"
	pab := bucketRecord("PutAccountPublicAccessBlock", 6, bucketRequestID(6), "2026-11-20T10:00:50Z", bucketCID, bucketCIARN, true)
	pab["requestParameters"] = map[string]any{"Host": bucketAccount + ".s3-control.us-east-1.amazonaws.com"}
	pab["tlsDetails"] = widgetTLS(bucketAccount + ".s3-control.us-east-1.amazonaws.com")
	// What the throwaway trail recorded meanwhile of another service: not the run's.
	stray := widgetRecord("Decrypt", 12, widgetRequestID(12), "2026-11-20T10:00:22Z", bucketCID, bucketCIARN)
	stray["eventSource"] = "kms.amazonaws.com"
	for _, rec := range []map[string]any{create, list, del, presigned, anon, pab} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	for _, rec := range []map[string]any{child, stray} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", "unmatched", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// The later harness's layout builds a spec as the first one's does: the run's own calls in order, by the eventName
// CloudTrail logs, each data event saying so, and what S3 logs that the earlier captures never showed.
func TestBuildAPISpecReadsTheRunlogLayout(t *testing.T) {
	capture, botocore := bucketCapture(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "s3.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "s3", "", report, out); err == nil {
		t.Fatal("the first pass wrote a spec with nothing reviewed")
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.Literals, bucketCurl) || !slices.Contains(r.Unlogged, "HeadBucket  admin success") {
		t.Fatalf("the report does not list curl's user agent or the unlogged HeadBucket: %+v", r)
	}
	// The review keeps the constants the report proposes, never a string that names the account (the control
	// endpoint's host is templated once "control" is a reviewed word).
	literals := []string{"control"}
	for _, l := range r.Literals {
		if !strings.Contains(l, bucketAccount) {
			literals = append(literals, l)
		}
	}
	raw, _ = json.Marshal(APISpecReview{Literals: literals, Messages: r.Messages, Names: map[string]string{bucketName: "data bucket"}})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "s3", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Decrypt") || strings.Contains(string(raw), "CreateTrail") || strings.Contains(string(raw), bucketRequestID(3)) {
		t.Fatal("the spec holds another service's record, the harness's setup call or a captured requestID")
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	for op := range spec.Operations {
		ops = append(ops, op)
	}
	slices.Sort(ops)
	if want := []string{"CreateBucket", "DeleteObject", "DeleteObjects", "GetObject", "HeadBucket", "ListObjects", "PutAccountPublicAccessBlock"}; !reflect.DeepEqual(ops, want) ||
		!spec.Operations["ListObjects"].ReadOnly || spec.Operations["HeadBucket"].Logged != "no" {
		t.Fatalf("operations by eventName: %v %+v", ops, spec.Operations)
	}
	if len(spec.Calls) != 6 {
		t.Fatalf("calls: %+v", spec.Calls)
	}
	var calls []string
	for _, c := range spec.Calls {
		kind := ""
		if c.Data {
			kind = "Data"
		}
		calls = append(calls, c.Op+"/"+c.Caller+"/"+kind)
		if c.RequestID != nil {
			t.Errorf("%s keeps S3's requestID %v: the run draws one", c.Op, c.RequestID)
		}
	}
	if want := []string{"CreateBucket/ci/", "ListObjects/ci/Data", "DeleteObjects/restricted/Data", "GetObject/ci/Data", "GetObject/anonymous/Data", "PutAccountPublicAccessBlock/ci/"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls: %v", calls)
	}
	// The key of the batch delete: S3's own event in the caller's session, naming the call as its parent.
	del := spec.Calls[2]
	if len(del.After) != 1 {
		t.Fatalf("the batch delete's key: %+v", del.After)
	}
	key := del.After[0]
	if key.Op != "DeleteObject" || key.Event != "AwsServiceEvent" || key.Service != "" || key.Via != "" || !key.Data || key.Error != "AccessDenied" ||
		key.Caller != "" || key.Params != nil || !reflect.DeepEqual(key.Additional.(map[string]any)["parentRequestID"], apispec.Parts{apispec.Ref("call")}) {
		t.Errorf("the batch delete's key: %+v", key)
	}
	// The presigned URL and the anonymous request: curl's user agent, the URL's expiry and the version's id.
	pre, anon := spec.Calls[3], spec.Calls[4]
	p := pre.Params.(map[string]any)
	if pre.Agent != bucketCurl || anon.Agent != bucketCurl || spec.Calls[0].Agent != "" || !reflect.DeepEqual(p["Expires"], apispec.Parts{apispec.Ref("epoch")}) {
		t.Errorf("presigned: %+v, anonymous: %+v", pre, anon)
	}
	v, ok := p["versionId"].(apispec.Parts)
	if !ok || len(v) != 1 || spec.IDs[string(v[0].(apispec.Ref))] != (apispec.ID{Kind: "token", N: len(bucketVersion)}) {
		t.Errorf("a version's id is a token the run draws: %v %+v", p["versionId"], spec.IDs)
	}
	// The hosts a record's tlsDetails names: the bucket's virtual host, and the account's control endpoint.
	if want := (apispec.Parts{apispec.Ref("r1"), ".s3.amazonaws.com"}); !reflect.DeepEqual(spec.Calls[0].Host, want) {
		t.Errorf("the bucket's host: %#v", spec.Calls[0].Host)
	}
	if want := (apispec.Parts{apispec.Ref("account"), ".s3-control.", apispec.Ref("region"), ".amazonaws.com"}); !reflect.DeepEqual(spec.Calls[5].Host, want) {
		t.Errorf("the control endpoint: %#v", spec.Calls[5].Host)
	}
	if n := spec.Names["r1"]; n.Key != "bucketName" || n.What != "data bucket" {
		t.Errorf("the bucket's name: %+v", spec.Names)
	}
	if n := spec.Names["r2"]; n.Type != "object" {
		t.Errorf("an object's key is one name, its ARN's type object: %+v", spec.Names)
	}
}

// An S3 ARN names a bucket, or an object by its bucket and its whole key.
func TestAPISpecARNOfS3(t *testing.T) {
	for _, tc := range []struct{ arn, tail, typ string }{
		{"arn:aws:s3:::bucket-a", "bucket-a", ""},
		{"arn:aws:s3:::bucket-a/docs/a.txt", "docs/a.txt", "object"},
		{"arn:aws:s3:us-east-1:111111111111:accesspoint/ap-a", "ap-a", "accesspoint"},
	} {
		if tail, typ, ok := specARNTail(tc.arn); !ok || tail != tc.tail || typ != tc.typ {
			t.Errorf("%s: %q %q %v", tc.arn, tail, typ, ok)
		}
	}
	if _, _, ok := specARNTail("arn:aws:s3:::bucket-a/"); ok {
		t.Error("a bucket ARN with an empty key names an object")
	}
}

// S3's request ids (16 uppercase letters and digits, 40 hex digits for S3 Express) are drawn by the run as UUIDs
// are; a requestID of another service in that form is not.
func TestAPISpecRequestIDOfS3(t *testing.T) {
	b := newAPISpecBuilder("s3")
	for _, rec := range []map[string]any{
		{"eventSource": "s3.amazonaws.com", "requestID": "SYDG3WE4VBW461EY"},
		{"eventSource": "s3express.amazonaws.com", "requestID": strings.Repeat("0A", 20)},
	} {
		if got := b.requestID(rec, ""); got != nil {
			t.Errorf("%v: %v", rec, got)
		}
	}
	if b.requestID(map[string]any{"eventSource": "kms.amazonaws.com", "requestID": "SYDG3WE4VBW461EY"}, ""); len(b.unresolved) == 0 {
		t.Error("another service's requestID in S3's form was placed")
	}
}

// The user agent of a client that is no AWS SDK is kept only once reviewed; an SDK's, the CLI's or a service's is
// the run's own.
func TestAPISpecAgent(t *testing.T) {
	b := newAPISpecBuilder("s3")
	for _, ua := range []string{"[Boto3/1.45.5 md/Botocore#1.45.5]", "aws-cli/2.17.0", "s3.amazonaws.com", "AWS Internal", ""} {
		if got := b.agent(map[string]any{"userAgent": ua}); got != "" {
			t.Errorf("%q: %q", ua, got)
		}
	}
	if got := b.agent(map[string]any{"userAgent": "[" + bucketCurl + "]"}); got != bucketCurl || len(b.unresolved) != 1 {
		t.Errorf("curl unreviewed: %q %v", got, b.unresolved)
	}
	b = newAPISpecBuilder("s3")
	b.literals[bucketCurl] = true
	if got := b.agent(map[string]any{"userAgent": "[" + bucketCurl + "]"}); got != bucketCurl || len(b.unresolved) != 0 {
		t.Errorf("curl reviewed: %q %v", got, b.unresolved)
	}
}
