package corpus

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

// A coverage run of a made-up service, in the layout the harness writes and small enough to read: five calls,
// two of them logged by nothing (a call CloudTrail does not log, and an invalid one), a name, an id, an ARN,
// free text, an enum value, a big number, two identical polls after a call and a refusal in the documented
// IAM form.

const (
	widgetModel    = "2026-12-01"
	widgetAccount  = "111111111111"
	widgetName     = "team1-ctcov-widget-alpha"
	widgetID       = "wid-0123456789abcdef0123456789abcdef"
	widgetAuditID  = "aud-0123456789abcdef0123456789abcdef"
	widgetText     = "alpha widget for the coverage run"
	widgetCID      = "ROLEPRINCIPAL00001:api-coverage"
	widgetCIARN    = "arn:aws:sts::" + widgetAccount + ":assumed-role/ci-oidc/api-coverage"
	widgetNoARN    = "arn:aws:sts::" + widgetAccount + ":assumed-role/widget-smoke-denied/coverage"
	widgetARN      = "arn:aws:widget:eu-west-1:" + widgetAccount + ":widget/" + widgetName
	widgetOwner    = "wid-abcdef0123456789abcdef01234567" // a team's own label, shaped like an id
	widgetEndpoint = "login.widget.example.com"
	widgetOperator = "widgetOperator"
	widgetUserID   = "AIDAEXAMPLE2222222222"
	widgetUserKey  = "AKIAEXAMPLE222222222"
	widgetUserARN  = "arn:aws:iam::" + widgetAccount + ":user/" + widgetOperator
	widgetMessage  = "User: " + widgetNoARN + " is not authorized to perform: widget:DeleteWidget on resource: " + widgetARN + " because no identity-based policy allows the widget:DeleteWidget action"
	widgetTemplate = "User: {caller} is not authorized to perform: {action} on resource: arn:aws:widget:{region}:{account}:widget/{r1} because no identity-based policy allows the {action} action"
)

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// An IAM id names its type in its first four letters (ANPA, AIDA, AKIA): a run draws the rest.
func TestAPISpecIDKeepsTheIAMPrefix(t *testing.T) {
	for v, want := range map[string]apiSpecID{"ANPAEXAMPLE2222222222": {Prefix: "ANPA", Kind: "base32", N: 17}, "AKIAEXAMPLE222222222": {Prefix: "AKIA", Kind: "base32", N: 16}} {
		if got, ok := wholeID(v); !ok || got != want {
			t.Errorf("%s: %+v, %v", v, got, ok)
		}
	}
}

// A UUID inside a string (a KMS key id in an ARN, the deletion task of a service-linked role) is an id, as a
// whole UUID is: it reads as a made-up value otherwise.
func TestAPISpecEmbeddedUUID(t *testing.T) {
	b := newAPISpecBuilder("widget")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.literals["task"], b.structural["x"] = true, true
	const id = "0ceb26db-8f03-495e-8e73-15f5415913da"
	got, ok := b.template("deletionTaskId", "task/x/"+id)
	if !ok || got != "task/x/{i1}" || b.idPat[id] != (apiSpecID{Kind: "uuid"}) {
		t.Fatalf("got %q, %v", got, ok)
	}
}

func gzput(t *testing.T, path, text string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	put(t, path, buf.String())
}

func widgetEventID(n int) string { return fmt.Sprintf("%08x-1111-4111-8111-111111111111", n) }

// widgetRequestID is a call's requestID: a UUID, as the API services log them (a service that composes its own,
// as Secrets Manager does, has a template in the spec).
func widgetRequestID(n int) string { return fmt.Sprintf("%08x-2222-4222-8222-222222222222", n) }

// widgetTLS is the tlsDetails of a record an external client made, naming the host it called.
func widgetTLS(host string) map[string]any {
	return map[string]any{"tlsVersion": "TLSv1.2", "cipherSuite": "ECDHE-RSA-AES128-GCM-SHA256", "clientProvidedHostHeader": host}
}

// widgetRecord is a CloudTrail record of the capture; requestID is empty for a record no call lists.
func widgetRecord(event string, n int, requestID, at, principal, arn string) map[string]any {
	rec := map[string]any{
		"eventVersion":       "1.10",
		"userIdentity":       map[string]any{"type": "AssumedRole", "principalId": principal, "arn": arn, "accountId": widgetAccount},
		"eventTime":          at,
		"eventSource":        "widget.amazonaws.com",
		"eventName":          event,
		"awsRegion":          "eu-west-1",
		"sourceIPAddress":    net.IP{192, 0, 2, 1}.String(),
		"userAgent":          "aws-sdk-go",
		"eventID":            widgetEventID(n),
		"eventType":          "AwsApiCall",
		"recipientAccountId": widgetAccount,
	}
	if requestID != "" {
		rec["requestID"] = requestID
	}
	return rec
}

// widgetCapture writes the capture and the botocore model of the widget service, and returns their folders. With
// more, the run also has a caller that is an IAM user, a record the service logged as made through itself after
// the create, a refused delete that lists its resource, a call that failed with the code alone, and two values
// only the review can place (an id-shaped name and a DNS name).
func widgetCapture(t *testing.T) (capture, botocore string) {
	return widgetCaptureWith(t, false)
}

func widgetCaptureWith(t *testing.T, more bool) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{"Engine":{"type":"string","enum":["WIDGET_V1","WIDGET_V2"]},"Status":{"type":"string","enum":["ACTIVE","INACTIVE"]}}}`)
	operations := "CreateWidget,yes,false,yes\nDeleteWidget,yes,false,partial\nDescribeWidgets,yes,true,yes\nPurgeWidget,yes,false,no\n"
	if more {
		operations += "RefreshWidget,yes,true,yes\nGetWidgetReport,yes,true,yes\n" // a read the service makes itself, and a report
	}
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\n"+operations)
	callerList := [][4]string{{"CreateWidget", "valid", "admin", ""}, {"PurgeWidget", "valid", "admin", ""}, {"DescribeWidgets", "valid", "admin", ""},
		{"DeleteWidget", "invalid-input", "admin", "client-error"}, {"DeleteWidget", "denied", "denied", "denied"}}
	if more {
		callerList = append(callerList, [4]string{"DescribeWidgets", "valid", "actor", "success"}, [4]string{"GetWidgetReport", "not-ready", "admin", "client-error"})
	}
	var calls strings.Builder
	for i, c := range callerList {
		fmt.Fprintf(&calls, `{"op":%q,"variant":%q,"who":%q,"outcome":%q,"request_id":%q}`+"\n", c[0], c[1], c[2], c[3], widgetRequestID(i+1))
	}
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), calls.String())
	csv := fmt.Sprintf("request_id,op,who,outcome,logged,n_records,event_ids\n"+
		widgetRequestID(1)+",CreateWidget,admin,,yes,1,%s\n"+widgetRequestID(2)+",PurgeWidget,admin,,no,0,\n"+
		widgetRequestID(3)+",DescribeWidgets,admin,,yes,1,%s\n"+widgetRequestID(4)+",DeleteWidget,admin,client-error,no,0,\n"+
		widgetRequestID(5)+",DeleteWidget,denied,denied,yes,1,%s\n",
		widgetEventID(1), widgetEventID(3), widgetEventID(4))
	if more {
		csv += fmt.Sprintf(widgetRequestID(6)+",DescribeWidgets,actor,success,yes,1,%s\n"+widgetRequestID(7)+",GetWidgetReport,admin,client-error,yes,1,%s\n",
			widgetEventID(7), widgetEventID(9))
	}
	put(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), csv)

	widget := map[string]any{"widgetName": widgetName, "status": "ACTIVE", "widgetId": widgetID}
	look := map[string]any{"widgetName": widgetName}
	create := widgetRecord("CreateWidget", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["requestParameters"] = map[string]any{"widgetName": widgetName, "description": widgetText, "engine": "WIDGET_V2", "status": "ACTIVE", "retentionDays": 30}
	create["responseElements"] = map[string]any{"widgetArn": widgetARN, "widgetId": widgetID, "auditId": widgetAuditID, "createdAt": "2026-11-20T10:00:01Z", "revision": 1763932800}
	poll1 := widgetRecord("DescribeWidgets", 5, "", "2026-11-20T10:00:05Z", widgetCID, widgetCIARN)
	poll1["requestParameters"] = look
	poll2 := widgetRecord("DescribeWidgets", 6, "", "2026-11-20T10:00:05Z", widgetCID, widgetCIARN)
	poll2["requestParameters"] = look
	describe := widgetRecord("DescribeWidgets", 3, widgetRequestID(3), "2026-11-20T10:01:00Z", widgetCID, widgetCIARN)
	describe["requestParameters"] = look
	describe["responseElements"] = map[string]any{"widgets": []any{widget, widget, widget, widget}}
	refuse := widgetRecord("DeleteWidget", 4, widgetRequestID(5), "2026-11-20T10:02:00Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN)
	refuse["errorCode"] = "AccessDenied"
	refuse["errorMessage"] = widgetMessage
	refuse["requestParameters"] = nil
	records := []map[string]any{create, poll1, poll2, describe, refuse}
	if more {
		create["requestParameters"].(map[string]any)["owner"] = widgetOwner
		create["requestParameters"].(map[string]any)["providerUrl"] = widgetEndpoint
		refresh := widgetRecord("RefreshWidget", 8, "", "2026-11-20T10:00:08Z", widgetCID, widgetCIARN)
		refresh["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
		refresh["sourceIPAddress"], refresh["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
		refresh["requestParameters"] = look
		mine := widgetRecord("DescribeWidgets", 7, widgetRequestID(6), "2026-11-20T10:03:00Z", widgetUserID, widgetUserARN)
		mine["userIdentity"] = map[string]any{"type": "IAMUser", "principalId": widgetUserID, "arn": widgetUserARN, "accountId": widgetAccount,
			"accessKeyId": widgetUserKey, "userName": widgetOperator}
		mine["requestParameters"] = look
		report := widgetRecord("GetWidgetReport", 9, widgetRequestID(7), "2026-11-20T10:04:00Z", widgetCID, widgetCIARN)
		report["errorCode"], report["requestParameters"] = "WidgetReportNotReadyException", nil
		refuse["resources"] = []any{map[string]any{"accountId": widgetAccount, "type": "AWS::Widget::Widget", "ARN": widgetARN}}
		records = append(records, refresh, mine, report)
	}
	for _, rec := range records {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// With nothing reviewed the builder places what it can (the name, the id, the ARN, the enum values, the time),
// lists the rest in the report (the free text, the message template, the big number, the call that left no
// record) and writes no spec.
func TestBuildAPISpecWritesNothingUnreviewed(t *testing.T) {
	capture, botocore := widgetCapture(t)
	dir := t.TempDir()
	out, report := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json")
	err := (&Config{Log: io.Discard}).BuildAPISpec(capture, botocore, "widget", "", report, out)
	want := "2 strings and 1 numbers of " + capture + " are not placed"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("BuildAPISpec = %v, want an error naming %q", err, want)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("a spec was written before the review: %v", err)
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Text) != 1 || r.Text[0] != widgetText || len(r.Literals) != 1 || r.Literals[0] != widgetTemplate ||
		len(r.Numbers) != 1 || r.Numbers[0] != "1763932800" || len(r.Messages) != 1 || r.Messages[0] != widgetTemplate ||
		len(r.Names) != 1 || !strings.Contains(r.Names[0], widgetName) || len(r.IDs) != 2 || !strings.Contains(strings.Join(r.IDs, " "), widgetID) ||
		len(r.Unlogged) != 2 || !strings.Contains(r.Unlogged[0]+r.Unlogged[1], "DeleteWidget invalid-input admin") ||
		!strings.Contains(r.Unlogged[0]+r.Unlogged[1], "PurgeWidget valid admin") || len(r.Unresolved) != 2 {
		t.Fatalf("report: %+v", r)
	}
}

// With the report reviewed the builder writes a spec the source can parse: the calls in the captured order,
// each with the shape of its record and nothing identifying left in it.
func TestBuildAPISpecWritesAReviewedSpec(t *testing.T) {
	capture, botocore := widgetCapture(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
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
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	raw, _ = json.Marshal(APISpecReview{Literals: r.Literals, Text: text, Messages: r.Messages, Numbers: r.Numbers})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	// Two ids first met in one record are numbered by member name, so every build gives the same bytes.
	again := filepath.Join(dir, "again.json")
	for i := 0; i < 6; i++ {
		if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, again); err != nil {
			t.Fatal(err)
		}
		if second, err := os.ReadFile(again); err != nil || !bytes.Equal(second, raw) {
			t.Fatalf("two builds of one capture differ: %v", err)
		}
	}
	for what, re := range leaks {
		if what == "arn" {
			continue // the shapes keep the ARN's service and resource type
		}
		if loc := re.FindStringIndex(string(raw)); loc != nil {
			t.Errorf("the spec contains a %s: %q", what, raw[loc[0]:loc[1]])
		}
	}
	for _, s := range []string{"ctcov", widgetID, widgetAuditID, widgetName, "arn:aws:sts:", widgetEventID(1), "192.0.2.1"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Service != "widget" || spec.Source != "widget.amazonaws.com" || spec.Model != "widget/"+widgetModel ||
		!reflect.DeepEqual(spec.Operations, map[string]apispec.Op{
			"CreateWidget": {Logged: "yes"}, "DeleteWidget": {Logged: "partial"}, "DescribeWidgets": {ReadOnly: true, Logged: "yes"}, "PurgeWidget": {Logged: "no"},
		}) ||
		!reflect.DeepEqual(spec.Names, map[string]apispec.Name{"r1": {Key: "widgetName", Type: "widget"}}) ||
		!reflect.DeepEqual(spec.IDs, map[string]apispec.ID{"i1": {Prefix: "aud-", Kind: "hex", N: 32}, "i2": {Prefix: "wid-", Kind: "hex", N: 32}}) ||
		len(spec.Keysets) != 3 ||
		len(spec.Calls) != 3 {
		t.Fatalf("spec: %+v", spec)
	}
	poll := -1
	for i, k := range spec.Keysets { // the poll record has no requestID: the harness lists no call for it
		if !slices.Contains(k, "requestID") {
			poll = i
		}
	}
	create := spec.Calls[0]
	widget := map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}, "status": "ACTIVE", "widgetId": apispec.Parts{apispec.Ref("i2")}}
	if create.Op != "CreateWidget" || create.Caller != "ci" || create.Pause != 0 || create.Error != "" ||
		!slices.Contains(spec.Keysets[create.Keys], "requestID") || poll < 0 ||
		!reflect.DeepEqual(create.Params, map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}, "description": "a widget of the test suite",
			"engine": "WIDGET_V2", "status": "ACTIVE", "retentionDays": int64(30)}) ||
		!reflect.DeepEqual(create.Response, map[string]any{
			"widgetArn": apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1")}, "widgetId": apispec.Parts{apispec.Ref("i2")}, "auditId": apispec.Parts{apispec.Ref("i1")},
			"createdAt": apispec.Parts{apispec.Ref("time")}, "revision": int64(1763932800)}) ||
		len(create.After) != 1 || !reflect.DeepEqual(create.After[0], apispec.Step{Op: "DescribeWidgets", ReadOnly: true, Count: 2, Params: map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}}, Keys: poll}) {
		t.Fatalf("CreateWidget: %+v", create)
	}
	describe := spec.Calls[1]
	if describe.Op != "DescribeWidgets" || describe.Caller != "ci" || describe.Pause != 60 ||
		!reflect.DeepEqual(describe.Response, map[string]any{"widgets": []any{widget, widget, widget}}) {
		t.Fatalf("DescribeWidgets: %+v", describe)
	}
	refuse := spec.Calls[2]
	if len(refuse.After) != 0 || !reflect.DeepEqual(refuse.Step, apispec.Step{Op: "DeleteWidget", Caller: "restricted", Error: "AccessDenied",
		Message: apispec.Parts{"User: ", apispec.Ref("caller"), " is not authorized to perform: ", apispec.Ref("action"), " on resource: arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1"), " because no identity-based policy allows the ", apispec.Ref("action"), " action"},
		Pause:   60, Keys: refuse.Keys}) || refuse.Keys == create.Keys {
		t.Fatalf("DeleteWidget: %+v", refuse)
	}
}

// A review that leaves the harness's marker in the spec (as what replaces free text) is refused as well, and
// nothing is written.
func TestBuildAPISpecRefusesTheMarker(t *testing.T) {
	capture, botocore := widgetCapture(t)
	dir := t.TempDir()
	out, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "review.json")
	text := map[string]string{widgetText: "a ctcov widget"}
	raw, _ := json.Marshal(APISpecReview{Literals: []string{widgetTemplate}, Text: text, Messages: []string{widgetTemplate}, Numbers: []string{"1763932800"}})
	put(t, review, string(raw))
	err := (&Config{Log: io.Discard}).BuildAPISpec(capture, botocore, "widget", review, "", out)
	if err == nil || !strings.Contains(err.Error(), "the capture's own marker is left in the spec") {
		t.Fatalf("BuildAPISpec = %v, want the marker refused", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("a spec was written with the marker: %v", err)
	}
}

// A caller that is an IAM user is kept as one: the placeholders of the user's name and of the ids of the user and
// of its key, so the source replays the user's calls with the user the run created earlier. A record the service
// logged as made through the caller's own session (invokedBy names the service) is kept as a record via the
// service. Two values only the review can place are bound by it: a team's label that is shaped like an id, and a
// DNS name that keeps its domain.
func TestBuildAPISpecPlacesAUserARecordViaTheServiceAndReviewedNames(t *testing.T) {
	capture, botocore := widgetCaptureWith(t, true)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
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
	// Unreviewed, the label reads as an id and the DNS name is left unplaced.
	if !strings.Contains(strings.Join(r.IDs, "\n"), widgetOwner) || !strings.Contains(strings.Join(r.Literals, "\n")+strings.Join(r.Text, "\n"), widgetEndpoint) {
		t.Fatalf("report: ids %q, literals %q, text %q", r.IDs, r.Literals, r.Text)
	}
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	approved := APISpecReview{Literals: []string{widgetTemplate, "widget", "example", "com", "AWS::Widget::Widget"}, Text: text, Messages: r.Messages, Numbers: r.Numbers,
		Names: map[string]string{widgetOwner: "team", widgetEndpoint: "login"}}
	raw, _ = json.Marshal(approved)
	put(t, review, string(raw))
	// Two names bound before widgetName renumber it in the refusal's template: the message is approved again as
	// this build numbers it, and nothing else is left.
	err = cfg.BuildAPISpec(capture, botocore, "widget", review, report, out)
	raw, _ = os.ReadFile(report)
	var again APISpecReport
	_ = json.Unmarshal(raw, &again)
	if err == nil || len(again.Unresolved) != 1 || !strings.Contains(again.Unresolved[0], "widget/{r3}") {
		t.Fatalf("the refusal after the review: %v, unplaced %q", err, again.Unresolved)
	}
	approved.Messages = again.Messages
	raw, _ = json.Marshal(approved)
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		raw, _ = os.ReadFile(report)
		_ = json.Unmarshal(raw, &again)
		t.Fatalf("%v; unplaced: %q", err, again.Unresolved)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ctcov", widgetID, widgetAuditID, widgetName, widgetOwner, widgetEndpoint, widgetOperator, widgetUserID, widgetUserKey} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	wantNames := map[string]apispec.Name{
		"r1": {Key: "owner", What: "team"}, "r2": {Key: "providerUrl", What: "login", Domain: "widget.example.com"},
		"r3": {Key: "widgetName", Type: "widget"}, "r4": {Key: "userName", Type: "user"},
	}
	if users, names := reflect.DeepEqual(spec.Users, map[string]apispec.User{"user": {Name: "r4", ID: "i3", AccessKey: "i4"}}), reflect.DeepEqual(spec.Names, wantNames); !users || !names || len(spec.Calls) != 5 {
		t.Fatalf("spec: users equal %v (%+v), names equal %v (%+v), %d calls", users, spec.Users, names, spec.Names, len(spec.Calls))
	}
	create := spec.Calls[0]
	if !reflect.DeepEqual(create.Params, map[string]any{"widgetName": apispec.Parts{apispec.Ref("r3")}, "description": "a widget of the test suite",
		"engine": "WIDGET_V2", "status": "ACTIVE", "retentionDays": int64(30), "owner": apispec.Parts{apispec.Ref("r1")}, "providerUrl": apispec.Parts{apispec.Ref("r2")}}) {
		t.Fatalf("CreateWidget: %+v", create.Params)
	}
	look := map[string]any{"widgetName": apispec.Parts{apispec.Ref("r3")}}
	if len(create.After) != 2 ||
		!reflect.DeepEqual(create.After[0], apispec.Step{Op: "DescribeWidgets", ReadOnly: true, Count: 2, Params: look, Keys: create.After[0].Keys}) ||
		!reflect.DeepEqual(create.After[1], apispec.Step{Op: "RefreshWidget", ReadOnly: true, Via: "widget.amazonaws.com", Count: 1, Params: look, Keys: create.After[1].Keys}) {
		t.Fatalf("the records after CreateWidget: %+v", create.After)
	}
	mine := spec.Calls[3]
	if mine.Op != "DescribeWidgets" || mine.Caller != "user" || mine.Pause != 60 || len(mine.After) != 0 {
		t.Fatalf("the user's call: %+v", mine)
	}
	// The refused delete lists the widget it names, and the report that was not ready failed with the code alone.
	refused := spec.Calls[2]
	if !reflect.DeepEqual(refused.Resources, []any{map[string]any{"accountId": apispec.Parts{apispec.Ref("account")}, "type": "AWS::Widget::Widget",
		"ARN": create.Response.(map[string]any)["widgetArn"]}}) {
		t.Fatalf("DeleteWidget: resources %+v", refused.Resources)
	}
	notReady := spec.Calls[4]
	if notReady.Op != "GetWidgetReport" || notReady.Error != "WidgetReportNotReadyException" || notReady.Message != nil || notReady.Params != nil || notReady.Response != nil || notReady.Pause != 60 {
		t.Fatalf("GetWidgetReport: %+v", notReady)
	}
}

// A coverage run shaped like KMS's, in the harness layout: calls.jsonl alone matches records to calls (there is
// no calls-vs-cloudtrail.csv), a multi-region widget's replica is created in another Region under the caller's
// request id, before the call's own record; a service-linked role under its own path reads the widget in a
// session named by a UUID; the service rotates the widget as its own event; and the key of a map (an encryption
// context) is a name. Two sessions of the role are one session of the run.
func widgetCaptureWide(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},
		  "operations":{"CreateWidget":{"input":{"shape":"CreateWidgetRequest"},"output":{"shape":"CreateWidgetResult"}},
		                "ReplicateWidget":{"input":{"shape":"ReplicateWidgetRequest"},"output":{"shape":"ReplicateWidgetResult"}}},
		  "shapes":{"EncryptionContextMap":{"type":"map","key":{"shape":"String"},"value":{"shape":"String"}},
		            "CreateWidgetRequest":{"type":"structure","members":{"widgetName":{"shape":"String"},"encryptionContext":{"shape":"EncryptionContextMap"}}},
		            "CreateWidgetResult":{"type":"structure","members":{"widgetArn":{"shape":"String"},"widgetId":{"shape":"String"}}},
		            "ReplicateWidgetRequest":{"type":"structure","members":{"widgetName":{"shape":"String"}}},
		            "ReplicateWidgetResult":{"type":"structure","members":{"replicaArn":{"shape":"String"}}}}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nCreateWidget,yes,false,yes\nReplicateWidget,yes,false,yes\n")
	put(t, filepath.Join(capture, "raw", "calls.jsonl"),
		fmt.Sprintf(`{"op":"CreateWidget","variant":"valid","who":"admin","outcome":"","request_id":%q,"region":"eu-west-1"}`+"\n"+
			`{"op":"ReplicateWidget","variant":"valid","who":"admin-usw2","outcome":"","request_id":%q,"region":"eu-west-1"}`+"\n", widgetRequestID(1), widgetRequestID(2)))
	look := map[string]any{"widgetName": widgetName}
	create := widgetRecord("CreateWidget", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["requestParameters"] = map[string]any{"widgetName": widgetName, "encryptionContext": map[string]any{widgetLabel: "on", "re": "1"}}
	create["responseElements"] = map[string]any{"widgetArn": widgetARN, "widgetId": widgetID}
	create["additionalEventData"] = map[string]any{"widgetMaterialId": "wmat-" + strings.Repeat("0123456789abcdef", 4)}
	sync1, sync2 := widgetServiceRead(widgetSession1, 2, "2026-11-20T10:00:03Z"), widgetServiceRead(widgetSession2, 3, "2026-11-20T10:00:06Z")
	rotate := widgetRecord("RotateWidget", 4, "", "2026-11-20T10:00:08Z", "", "")
	rotate["userIdentity"] = map[string]any{"accountId": widgetAccount, "invokedBy": "AWS Internal"}
	rotate["sourceIPAddress"], rotate["userAgent"] = "AWS Internal", "AWS Internal"
	rotate["requestParameters"], rotate["responseElements"] = nil, nil
	rotate["eventType"] = "AwsServiceEvent"
	rotate["resources"] = []any{map[string]any{"accountId": widgetAccount, "type": "AWS::Widget::Widget", "ARN": widgetARN}}
	rotate["serviceEventDetails"] = map[string]any{"rotation": "ON_DEMAND", "widgetId": widgetID}
	replica := widgetRecord("CreateWidget", 6, widgetRequestID(2), "2026-11-20T10:00:59Z", widgetCID, widgetCIARN)
	replica["awsRegion"] = "us-west-2"
	replica["requestParameters"], replica["responseElements"] = look, map[string]any{"widgetArn": widgetReplicaARN, "widgetId": widgetID}
	replicate := widgetRecord("ReplicateWidget", 7, widgetRequestID(2), "2026-11-20T10:01:00Z", widgetCID, widgetCIARN)
	replicate["requestParameters"], replicate["responseElements"] = look, map[string]any{"replicaArn": widgetReplicaARN}
	for _, rec := range []map[string]any{create, sync1, sync2, rotate, replica, replicate} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// widgetServiceRead is a record the service's role made: invokedBy, source and user agent name the service, the
// session issuer is the role under its own path, and the session is named by a UUID.
func widgetServiceRead(session string, n int, at string) map[string]any {
	rec := widgetRecord("SynchronizeWidget", n, widgetRequestID(100+n), at, widgetSLRID+":"+session, "arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetSLR+"/"+session)
	rec["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
	rec["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
		"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetSLRID, "accountId": widgetAccount, "userName": widgetSLR,
			"arn": "arn:aws:iam::" + widgetAccount + ":role/aws-service-role/mrk.widget.amazonaws.com/" + widgetSLR},
		"attributes": map[string]any{"creationDate": at, "mfaAuthenticated": "false"}}
	rec["sourceIPAddress"], rec["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	rec["requestParameters"] = map[string]any{"widgetName": widgetName}
	return rec
}

const (
	widgetLabel      = "team1-ctcov-label"
	widgetSLR        = "AWSServiceRoleForWidgetReplicas"
	widgetSLRID      = "AROAEXAMPLE4444444444"
	widgetSession1   = "0ceb26db-8f03-495e-8e73-15f5415913da"
	widgetSession2   = "6d1d3f5e-8b0e-4a3a-9a2f-1c0f4a6b7c8d"
	widgetReplicaARN = "arn:aws:widget:us-west-2:" + widgetAccount + ":widget/" + widgetName
)

// The builder places another Region, a service-linked role under its own path with one session for the run, a
// service event with its details, and the key of a map as a name; nothing is written before the review places
// the literals, and the spec holds none of the captured values.
func TestBuildAPISpecPlacesAnotherRegionAServiceAndAServiceEvent(t *testing.T) {
	capture, botocore := widgetCaptureWide(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
		t.Fatal("the first pass wrote a spec with nothing reviewed")
	}
	raw, _ := os.ReadFile(report)
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.Literals, widgetSLR) || !slices.Contains(r.Literals, "ON_DEMAND") {
		t.Fatalf("the report does not list the service's constants: %q", r.Literals)
	}
	// The key of the map is bound as a name of the run, as the records bind theirs; the report shows it for the
	// review to say what it names.
	if names := strings.Join(r.Names, "\n"); !strings.Contains(names, "key=encryptionContext  "+widgetLabel) {
		t.Fatalf("the report does not list the map's key as a name: %q", r.Names)
	}
	approved := APISpecReview{Literals: []string{widgetSLR, "ON_DEMAND", "on"}, Names: map[string]string{widgetLabel: "context", "re": "context"}}
	raw, _ = json.Marshal(approved)
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatalf("%v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ctcov", widgetID, widgetName, widgetLabel, widgetSLRID, widgetSession1, widgetSession2, "us-west-2"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	for what, re := range leaks {
		if what == "arn" {
			continue // the shapes keep the ARN's service and resource type
		}
		if loc := re.FindStringIndex(string(raw)); loc != nil {
			t.Errorf("the spec contains a %s: %q", what, raw[loc[0]:loc[1]])
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.Services, map[string]apispec.Service{"widget.amazonaws.com": {Role: widgetSLR, Session: "{i3}", Path: "mrk.widget.amazonaws.com"}}) ||
		!reflect.DeepEqual(spec.Names, map[string]apispec.Name{"r1": {Key: "widgetName", Type: "widget"}, "r2": {Key: "encryptionContext", What: "context"},
			"r3": {Key: "encryptionContext", What: "context"}}) ||
		!reflect.DeepEqual(spec.IDs, map[string]apispec.ID{"i1": {Prefix: "wid-", Kind: "hex", N: 32}, "i2": {Prefix: "wmat-", Kind: "hex", N: 64}, "i3": {Kind: "uuid"}}) ||
		!reflect.DeepEqual(spec.Operations, map[string]apispec.Op{"CreateWidget": {Logged: "yes"}, "ReplicateWidget": {Logged: "yes"}}) || len(spec.Calls) != 2 {
		t.Fatalf("spec: services %+v, names %+v, ids %+v, operations %+v, %d calls", spec.Services, spec.Names, spec.IDs, spec.Operations, len(spec.Calls))
	}
	arn := apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1")}
	replicaARN := apispec.Parts{"arn:aws:widget:", apispec.Ref("region2"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1")}
	name, id := map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}}, apispec.Parts{apispec.Ref("i1")}
	create := spec.Calls[0]
	if create.Op != "CreateWidget" || create.Caller != "ci" || create.Region != "" ||
		!reflect.DeepEqual(create.Params, map[string]any{"widgetName": name["widgetName"], "encryptionContext": map[string]any{"{r2}": "1", "{r3}": "on"}}) ||
		!reflect.DeepEqual(create.Additional, map[string]any{"widgetMaterialId": apispec.Parts{apispec.Ref("i2")}}) ||
		!reflect.DeepEqual(create.Response, map[string]any{"widgetArn": arn, "widgetId": id}) || len(create.After) != 3 {
		t.Fatalf("CreateWidget: %+v", create)
	}
	sync, rotate, replica := create.After[0], create.After[1], create.After[2]
	if !reflect.DeepEqual(sync, apispec.Step{Op: "SynchronizeWidget", Service: "widget.amazonaws.com", Count: 2, Params: name, Keys: sync.Keys}) ||
		!slices.Contains(spec.Keysets[sync.Keys], "requestID") || slices.Contains(spec.Keysets[sync.Keys], "tlsDetails") {
		t.Errorf("the service's two reads as one session of the run: %+v, keys %v", sync, spec.Keysets[sync.Keys])
	}
	if !reflect.DeepEqual(rotate, apispec.Step{Op: "RotateWidget", Service: "widget.amazonaws.com", Via: "AWS Internal", Event: "AwsServiceEvent", Count: 1, Keys: rotate.Keys,
		Resources: []any{map[string]any{"accountId": apispec.Parts{apispec.Ref("account")}, "type": "AWS::Widget::Widget", "ARN": arn}},
		Details:   map[string]any{"rotation": "ON_DEMAND", "widgetId": id}}) ||
		slices.Contains(spec.Keysets[rotate.Keys], "requestID") || !slices.Contains(spec.Keysets[rotate.Keys], "serviceEventDetails") {
		t.Errorf("the service event: %+v, keys %v", rotate, spec.Keysets[rotate.Keys])
	}
	if !reflect.DeepEqual(replica, apispec.Step{Op: "CreateWidget", Region: "{region2}", Pause: 50, Count: 1, Keys: replica.Keys, Params: name,
		Response: map[string]any{"widgetArn": replicaARN, "widgetId": id}}) {
		t.Errorf("the replica the caller's request id created in another Region: %+v", replica)
	}
	replicate := spec.Calls[1]
	if !reflect.DeepEqual(replicate.Step, apispec.Step{Op: "ReplicateWidget", Caller: "ci", Keys: replicate.Keys, Params: name, Response: map[string]any{"replicaArn": replicaARN}}) {
		t.Errorf("ReplicateWidget, made from the job's session in another Region: %+v", replicate)
	}
}

const (
	widgetRotator    = widgetName + "-rotator" // the account's role the service assumes, and the session's name
	widgetRotatorID  = "AROAEXAMPLE6666666666"
	widgetKeyID      = "5f0e8d3c-9a7b-4c2d-8e1f-0a9b8c7d6e5f"
	widgetDeniedRole = widgetName + "-denied" // named by the denial alone
	widgetRotateMsg  = "The rotation of " + widgetARN + " failed"
)

// widgetCaptureRotation is a run whose service acts after a call: in the caller's own session, through another
// service's API (KMS generating a data key), through a function it invokes (the function's execution role, in a
// session named after the function, calling the service and another one through it), and as its own event under
// its own name, with additionalEventData, a requestID it composed and the reason it failed. The children of a
// batch call carry the call's requestID, and a denial names a role no call used.
func widgetCaptureRotation(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nCreateWidget,yes,false,yes\nBatchGetWidget,yes,true,yes\nGetWidget,yes,true,yes\n"+
		"DeleteWidget,yes,false,yes\n")
	var calls strings.Builder
	for i, c := range [][4]string{{"CreateWidget", "valid", "admin", ""}, {"BatchGetWidget", "valid", "admin", ""}, {"DeleteWidget", "denied", "denied", "denied"}} {
		fmt.Fprintf(&calls, `{"op":%q,"variant":%q,"who":%q,"outcome":%q,"request_id":%q}`+"\n", c[0], c[1], c[2], c[3], widgetRequestID(i+1))
	}
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), calls.String())
	put(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), "request_id,op,who,outcome,logged,n_records,event_ids\n"+
		widgetRequestID(1)+",CreateWidget,admin,,yes,1,"+widgetEventID(1)+"\n"+widgetRequestID(2)+",BatchGetWidget,admin,,yes,1,"+widgetEventID(4)+"\n"+
		widgetRequestID(3)+",DeleteWidget,denied,denied,yes,1,"+widgetEventID(6)+"\n")
	look := map[string]any{"widgetName": widgetName}
	create := widgetRecord("CreateWidget", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["requestParameters"], create["responseElements"] = look, map[string]any{"widgetArn": widgetARN, "widgetId": widgetID}
	sync := widgetRecord("SynchronizeWidget", 2, widgetRequestID(11), "2026-11-20T10:00:03Z", widgetRotatorID+":"+widgetRotator,
		"arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetRotator+"/"+widgetRotator)
	sync["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
		"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetRotatorID, "accountId": widgetAccount, "userName": widgetRotator,
			"arn": "arn:aws:iam::" + widgetAccount + ":role/" + widgetRotator},
		"attributes": map[string]any{"creationDate": "2026-11-20T10:00:03Z", "mfaAuthenticated": "false"}}
	sync["requestParameters"] = look
	wrap := widgetRecord("GenerateKey", 8, widgetRequestID(13), "2026-11-20T10:00:02Z", widgetCID, widgetCIARN) // the caller's own session, through the service
	wrap["eventSource"], wrap["readOnly"] = "kms.amazonaws.com", true
	wrap["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
	wrap["sourceIPAddress"], wrap["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	wrap["requestParameters"], wrap["responseElements"] = map[string]any{"keyId": widgetKeyID}, nil
	wrap["vpcEndpointId"], wrap["vpcEndpointAccountId"], wrap["sharedEventID"] = "AWS Internal", "AWS Internal", widgetRequestID(14) // as EC2's frontend's calls to KMS
	gen := widgetRecord("GenerateKey", 7, widgetRequestID(12), "2026-11-20T10:00:05Z", widgetRotatorID+":"+widgetRotator,
		"arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetRotator+"/"+widgetRotator)
	gen["eventSource"] = "kms.amazonaws.com"
	gen["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
	gen["userIdentity"].(map[string]any)["sessionContext"] = sync["userIdentity"].(map[string]any)["sessionContext"]
	gen["sourceIPAddress"], gen["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	gen["requestParameters"], gen["responseElements"] = map[string]any{"keyId": widgetKeyID}, nil
	gen["vpcEndpointId"], gen["vpcEndpointAccountId"], gen["sharedEventID"] = "widget.amazonaws.com", "widget.amazonaws.com", widgetRequestID(15) // as Secrets Manager's
	rotate := widgetRecord("RotateWidget", 3, "", "2026-11-20T10:00:08Z", "", "")
	rotate["userIdentity"] = map[string]any{"accountId": widgetAccount, "invokedBy": "widget.amazonaws.com"}
	rotate["sourceIPAddress"], rotate["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	rotate["requestParameters"], rotate["responseElements"] = nil, nil
	rotate["eventType"] = "AwsServiceEvent"
	rotate["additionalEventData"] = map[string]any{"widgetArn": widgetARN, "kmsKeyArn": "arn:aws:kms:eu-west-1:" + widgetAccount + ":key/" + widgetKeyID,
		"secretArn": "arn:aws:widget:eu-west-1:" + widgetAccount + ":secret/" + widgetName + "-Ab12Cd"}
	rotate["requestID"] = "Rotation-" + widgetARN
	rotate["errorMessage"] = widgetRotateMsg
	batch := widgetRecord("BatchGetWidget", 4, widgetRequestID(2), "2026-11-20T10:00:12Z", widgetCID, widgetCIARN)
	batch["requestParameters"], batch["responseElements"] = map[string]any{}, nil
	child := widgetRecord("GetWidget", 5, widgetRequestID(2)+":"+widgetARN, "2026-11-20T10:00:12Z", widgetCID, widgetCIARN)
	child["requestParameters"], child["responseElements"] = look, nil
	refuse := widgetRecord("DeleteWidget", 6, widgetRequestID(3), "2026-11-20T10:00:15Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN)
	refuse["errorCode"], refuse["requestParameters"] = "AccessDenied", nil
	refuse["errorMessage"] = "User: " + widgetNoARN + " is not authorized to perform: widget:DeleteWidget on resource: " + widgetDeniedRole +
		" because no identity-based policy allows the widget:DeleteWidget action"
	for _, rec := range []map[string]any{create, wrap, sync, gen, rotate, batch, child, refuse} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// The builder places a call to another service's API in the caller's own session, a function the service invoked
// (its execution role, in a session named after it), calling the service and another one through it, the service's own event under its own name with additionalEventData, a
// requestID it composed and the reason it failed, the children of a batch call under its requestID ({call}), an
// opaque id behind its type in an ARN (key/<uuid>) and a role a denial names alone: the review's names are bound
// whole before a name they hold.
func TestBuildAPISpecPlacesAnAccountRoleAComposedRequestIDAndAMessage(t *testing.T) {
	capture, botocore := widgetCaptureRotation(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
		t.Fatal("the first pass wrote a spec with nothing reviewed")
	}
	raw, _ := os.ReadFile(report)
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if unplaced := strings.Join(r.Unresolved, "\n"); !strings.Contains(unplaced, widgetRotator+"  <-  role") {
		t.Fatalf("the report does not ask who assumes the function's role: %q", r.Unresolved)
	}
	var err error
	for range 3 { // each pass's report names the messages as the review lets the builder read them
		raw, _ := os.ReadFile(report)
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		approved := APISpecReview{Literals: r.Literals, Messages: r.Messages, Roles: map[string]string{widgetRotator: "lambda.amazonaws.com"},
			Names: map[string]string{widgetRotator: "rotation function role", widgetDeniedRole: "the role the denied job would have had"}}
		raw, _ = json.Marshal(approved)
		put(t, review, string(raw))
		if err = cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("%v", err)
	}
	if !slices.Contains(r.Literals, "Rotation") {
		t.Errorf("the report does not list the word of the composed requestID: %q", r.Literals)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ctcov", widgetID, widgetName, widgetRotator, widgetRotatorID, widgetKeyID, widgetDeniedRole,
		widgetRequestID(1), widgetRequestID(2), widgetRequestID(3), widgetRequestID(11)} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	for what, re := range leaks {
		if what == "arn" {
			continue // the shapes keep the ARN's service and resource type
		}
		if loc := re.FindStringIndex(string(raw)); loc != nil {
			t.Errorf("the spec contains a %s: %q", what, raw[loc[0]:loc[1]])
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	arn := apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1")}
	fn := apispec.Service{Role: "{r2}", Session: "{r2}", AssumedBy: "lambda.amazonaws.com"}
	if !reflect.DeepEqual(spec.Services, map[string]apispec.Service{"widget.amazonaws.com": fn, "kms.amazonaws.com": fn}) ||
		!reflect.DeepEqual(spec.Names, map[string]apispec.Name{"r1": {Key: "widgetName", Type: "widget"}, "r2": {Key: "role", What: "rotation function role"},
			"r3": {Key: "arn", Type: "secret", Of: "r1"}, "r4": {Key: "errorMessage", What: "the role the denied job would have had"}}) ||
		!reflect.DeepEqual(spec.IDs, map[string]apispec.ID{"i1": {Prefix: "wid-", Kind: "hex", N: 32}, "i2": {Kind: "uuid"}}) || len(spec.Calls) != 3 {
		t.Fatalf("spec: services %+v, names %+v, ids %+v, %d calls", spec.Services, spec.Names, spec.IDs, len(spec.Calls))
	}
	name := map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}}
	create, batch, refuse := spec.Calls[0], spec.Calls[1], spec.Calls[2]
	if wrap := create.After[0]; !reflect.DeepEqual(wrap, apispec.Step{Op: "GenerateKey", Api: "kms.amazonaws.com", ReadOnly: true, Via: "widget.amazonaws.com", Endpoint: "AWS Internal", Count: 1,
		Params: map[string]any{"keyId": apispec.Parts{apispec.Ref("i2")}}, Keys: wrap.Keys}) || len(create.After) != 4 {
		t.Errorf("the caller's own call to another service's API, through the service: %+v", wrap)
	}
	sync, gen, rotate := create.After[1], create.After[2], create.After[3]
	if !reflect.DeepEqual(sync, apispec.Step{Op: "SynchronizeWidget", Service: "widget.amazonaws.com", Count: 1, Params: name, Keys: sync.Keys}) {
		t.Errorf("the function's own call, in a session named after it: %+v", sync)
	}
	if !reflect.DeepEqual(gen, apispec.Step{Op: "GenerateKey", Service: "kms.amazonaws.com", Via: "widget.amazonaws.com", Count: 1,
		Params: map[string]any{"keyId": apispec.Parts{apispec.Ref("i2")}}, Keys: gen.Keys}) {
		t.Errorf("the function's call to another service, made through the capture's service: %+v", gen)
	}
	if !reflect.DeepEqual(rotate, apispec.Step{Op: "RotateWidget", Service: "widget.amazonaws.com", Via: "widget.amazonaws.com", Event: "AwsServiceEvent", Count: 1, Keys: rotate.Keys,
		Additional: map[string]any{"widgetArn": arn, "kmsKeyArn": apispec.Parts{"arn:aws:kms:", apispec.Ref("region"), ":", apispec.Ref("account"), ":key/", apispec.Ref("i2")},
			"secretArn": apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":secret/", apispec.Ref("r3")}},
		RequestID: apispec.Parts{"Rotation-arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1")},
		Message:   apispec.Parts{"The rotation of arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":widget/", apispec.Ref("r1"), " failed"}}) ||
		!slices.Contains(spec.Keysets[rotate.Keys], "requestID") || !slices.Contains(spec.Keysets[rotate.Keys], "additionalEventData") ||
		slices.Contains(spec.Keysets[rotate.Keys], "errorCode") || slices.Contains(spec.Keysets[rotate.Keys], "serviceEventDetails") {
		t.Errorf("the service's own event, with the requestID it composed and why it failed: %+v, keys %v", rotate, spec.Keysets[rotate.Keys])
	}
	if !reflect.DeepEqual(batch.Step, apispec.Step{Op: "BatchGetWidget", Caller: "ci", ReadOnly: true, Keys: batch.Keys, Params: map[string]any{}}) || len(batch.After) != 1 ||
		!reflect.DeepEqual(batch.After[0], apispec.Step{Op: "GetWidget", ReadOnly: true, RequestID: apispec.Parts{apispec.Ref("call"), ":arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"),
			":widget/", apispec.Ref("r1")}, Params: name, Count: 1, Keys: batch.After[0].Keys}) {
		t.Errorf("the batch call and its child under the call's requestID: %+v, %+v", batch.Step, batch.After)
	}
	if !reflect.DeepEqual(refuse.Step, apispec.Step{Op: "DeleteWidget", Caller: "restricted", Error: "AccessDenied", Keys: refuse.Keys,
		Message: apispec.Parts{"User: ", apispec.Ref("caller"), " is not authorized to perform: ", apispec.Ref("action"), " on resource: ", apispec.Ref("r4"),
			" because no identity-based policy allows the ", apispec.Ref("action"), " action"}}) {
		t.Errorf("the denial naming a role no call used: %+v", refuse)
	}
}

// A coverage run shaped like SSM's. An EC2 instance's agent registers the instance before the first call under the
// pseudo-role aws:ec2-instance, with credentials issued to the instance (inScopeOf), then reports the instance's
// state under the instance profile's role: both records are this service's own, so the profile stands under EC2,
// the service that assumes it. KMS generates a data key for the caller's parameter in the caller's own session,
// from AWS's network, and the caller makes a key itself. The service's own role acts in two sessions, one named
// after the caller's. A session's id is drawn after the caller's session name, and the URL of its stream carries a
// long token. The agent opens a data channel with the scope alone as its identity, and a control channel from
// AWS's network. A parameter's name has a leading slash its ARN does not.
func widgetCaptureAgent(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nPutParameter,yes,false,yes\nStartSession,yes,false,yes\n")
	put(t, filepath.Join(capture, "raw", "calls.jsonl"),
		fmt.Sprintf(`{"op":"PutParameter","variant":"valid","who":"admin","outcome":"","request_id":%q}`+"\n"+
			`{"op":"StartSession","variant":"valid","who":"admin","outcome":"","request_id":%q}`+"\n", widgetRequestID(1), widgetRequestID(2)))
	put(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), "request_id,op,who,outcome,logged,n_records,event_ids\n"+
		widgetRequestID(1)+",PutParameter,admin,,yes,1,"+widgetEventID(1)+"\n"+widgetRequestID(2)+",StartSession,admin,,yes,1,"+widgetEventID(2)+"\n")
	const agent = "192.0.2.10"
	issued := map[string]any{"issuerType": "AWS::EC2::Instance", "credentialsIssuedTo": "arn:aws:ec2:eu-west-1:" + widgetAccount + ":instance/" + widgetInstance}
	register := widgetRecord("RegisterManagedInstance", 11, "", "2026-11-20T09:59:00Z", widgetAccount+":aws:ec2-instance:"+widgetInstance,
		"arn:aws:sts::"+widgetAccount+":assumed-role/aws:ec2-instance/"+widgetInstance)
	register["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
		"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetAccount + ":aws:ec2-instance", "accountId": widgetAccount, "userName": "aws:ec2-instance",
			"arn": "arn:aws:iam::" + widgetAccount + ":role/aws:ec2-instance"},
		"attributes": map[string]any{"creationDate": "2026-11-20T09:58:00Z", "mfaAuthenticated": "false"}, "ec2RoleDelivery": "2.0"}
	register["userIdentity"].(map[string]any)["inScopeOf"] = issued
	register["sourceIPAddress"], register["userAgent"] = agent, widgetAgentUA
	register["requestParameters"] = map[string]any{"publicKey": widgetPublicKey, "publicKeyType": "Rsa", "fingerprint": widgetInstance}
	register["responseElements"] = map[string]any{"instanceId": widgetInstance}
	profiled := func(event string, n int, at, from string) map[string]any { // the instance, under its profile's role
		rec := widgetRecord(event, n, "", at, widgetProfileID+":"+widgetInstance, "arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetProfile+"/"+widgetInstance)
		rec["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
			"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetProfileID, "accountId": widgetAccount, "userName": widgetProfile,
				"arn": "arn:aws:iam::" + widgetAccount + ":role/" + widgetProfile},
			"attributes": map[string]any{"creationDate": "2026-11-20T09:58:00Z", "mfaAuthenticated": "false"}, "ec2RoleDelivery": "2.0"}
		rec["userIdentity"].(map[string]any)["inScopeOf"] = issued
		rec["sourceIPAddress"], rec["userAgent"] = from, from
		return rec
	}
	ping := profiled("UpdateInstanceInformation", 12, "2026-11-20T09:59:30Z", agent)
	ping["userAgent"] = widgetAgentUA
	ping["tlsDetails"] = widgetTLS("widget.eu-west-1.amazonaws.com")
	ping["requestParameters"] = map[string]any{"instanceId": widgetInstance, "agentStatus": "Active"}
	create := widgetRecord("PutParameter", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["requestParameters"] = map[string]any{"name": widgetParam, "type": "SecureString"}
	gen := widgetRecord("GenerateDataKey", 13, "", "2026-11-20T10:00:01Z", widgetCID, widgetCIARN) // the caller's own session, from AWS's network
	gen["eventSource"], gen["readOnly"] = "kms.amazonaws.com", true
	gen["userIdentity"].(map[string]any)["invokedBy"] = "AWS Internal"
	gen["sourceIPAddress"], gen["userAgent"] = "AWS Internal", "AWS Internal"
	gen["requestParameters"] = map[string]any{"encryptionContext": map[string]any{"PARAMETER_ARN": widgetParamARN, "aws-crypto-public-key": widgetCtxKey}}
	gen["additionalEventData"] = map[string]any{"keyMaterialId": widgetMaterial}
	service := func(event string, n int, at, session string) map[string]any { // the service's own role, in a session
		rec := widgetRecord(event, n, "", at, widgetSLRID+":"+session, "arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetSLR+"/"+session)
		rec["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
		rec["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
			"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetSLRID, "accountId": widgetAccount, "userName": widgetSLR,
				"arn": "arn:aws:iam::" + widgetAccount + ":role/aws-service-role/widget.amazonaws.com/" + widgetSLR},
			"attributes": map[string]any{"creationDate": at, "mfaAuthenticated": "false"}}
		rec["sourceIPAddress"], rec["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
		return rec
	}
	getDoc, send := service("GetDocument", 14, "2026-11-20T10:00:03Z", widgetCISession), service("SendCommand", 15, "2026-11-20T10:00:05Z", "StateManagerService")
	session := widgetRecord("StartSession", 2, widgetRequestID(2), "2026-11-20T10:01:00Z", widgetCID, widgetCIARN)
	sessionID := widgetCISession + "-" + widgetRun
	session["responseElements"] = map[string]any{"sessionId": sessionID, "streamUrl": "wss://ssmmessages.eu-west-1.amazonaws.com/v1/data-channel/" + sessionID + "?role=publish_subscribe&cell-number=" + widgetCell}
	open := widgetRecord("OpenDataChannel", 16, "", "2026-11-20T10:01:02Z", "", "") // the scope alone, over the channel the service opened
	open["userIdentity"] = map[string]any{"type": "AssumedRole", "accountId": widgetAccount, "inScopeOf": map[string]any{}}
	open["sourceIPAddress"], open["userAgent"] = agent, "widget.amazonaws.com"
	open["requestParameters"] = map[string]any{"requireAcknowledgement": false, "sessionId": sessionID, "clientInstanceId": widgetInstance}
	control := profiled("CreateControlChannel", 17, "2026-11-20T10:01:03Z", "AWS Internal") // over the message gateway, whose host tlsDetails names
	control["tlsDetails"] = widgetTLS("widgetmessages.eu-west-1.amazonaws.com")
	control["responseElements"] = map[string]any{"url": "wss://ssmmessages.eu-west-1.amazonaws.com/v1/control-channel/" + widgetInstance + "?role=subscribe&stream=input"}
	key := widgetRecord("CreateKey", 18, "", "2026-11-20T10:01:05Z", widgetCID, widgetCIARN) // the caller's own call to KMS
	key["eventSource"] = "kms.amazonaws.com"
	key["requestParameters"], key["responseElements"] = nil, nil
	for _, rec := range []map[string]any{register, ping, create, gen, getDoc, send, session, open, control, key} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

const (
	widgetProfile   = widgetName + "-profile" // the instance profile's role: the agent acts through it
	widgetProfileID = "AROAEXAMPLE5555555555"
	widgetInstance  = "i-0123456789abcdef0"
	widgetParam     = "/" + widgetName + "-param" // a parameter's name, as asked for
	widgetParamARN  = "arn:aws:widget:eu-west-1:" + widgetAccount + ":parameter" + widgetParam
	widgetCISession = "api-coverage"               // the CI session (widgetCIARN's last part)
	widgetRun       = "k7m2p9q4z8w3x6n1v5b0t7y6r8" // what the service draws after a caller's session name
	widgetAgentUA   = "aws-sdk-go/1.2.3 os/linux lang/go md/GOOS/linux arch/amd64 amazon-ssm-agent/3.3.5828.0"
)

// The tokens of the agent's capture: a public key (366 characters, mixed case), the key of an encryption context
// (68), a stream's cell-number (189, with the signs of base64) and a key material id (64 hex).
var (
	widgetPublicKey = strings.Repeat("AbCdEf01Gh23Ij45+/Kl67Mn89Op", 13) + "Qr"
	widgetCtxKey    = strings.Repeat("ZyXw98Vu76Ts54Rq", 4) + "Po12"
	widgetCell      = strings.Repeat("qW/eR+tYu6Io5Pa3Sd2Fg", 9)
	widgetMaterial  = strings.Repeat("0123456789abcdef", 4)
)

// The builder places a role another service assumes under the assuming service when its records are the capture's
// own (an EC2 instance's profile: source, the shape of inScopeOf, the delivery of the credentials), with its
// records before the first call and the registration's issuer; a scope alone as an identity, found by the
// instance's address; AWS's network as a source; the service's own role in two sessions, one the caller's; a
// session id drawn after the caller's session name; long tokens whole and inside a URL; the caller's own call to
// another service's API with and without AWS's network; and a parameter's name, with and without its slash, as
// one name.
func TestBuildAPISpecPlacesAnInstanceProfileAndTheCallersSession(t *testing.T) {
	capture, botocore := widgetCaptureAgent(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
		t.Fatal("the first pass wrote a spec with nothing reviewed")
	}
	raw, _ := os.ReadFile(report)
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if unplaced := strings.Join(r.Unresolved, "\n"); !strings.Contains(unplaced, widgetProfile+"  <-  role") {
		t.Fatalf("the report does not ask who assumes the instance profile's role: %q", r.Unresolved)
	}
	literals := []string{widgetSLR, "StateManagerService", "Rsa", "SecureString", "Active", "AWS", "EC2", "Instance", "aws", "ec2", "instance", "crypto", "public", "key",
		"wss", "ssmmessages", "amazonaws", "com", "v1", "data", "channel", "role", "publish", "subscribe", "cell", "number", "control", "stream", "input"}
	var err error
	for range 3 { // the messages are approved as the review lets the builder read them
		approved := APISpecReview{Literals: literals, Messages: r.Messages, Roles: map[string]string{widgetProfile: "ec2.amazonaws.com"},
			Names: map[string]string{widgetProfile: "instance profile role"}}
		raw, _ = json.Marshal(approved)
		put(t, review, string(raw))
		if err = cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err == nil {
			break
		}
		raw, _ = os.ReadFile(report)
		if decodeErr := json.Unmarshal(raw, &r); decodeErr != nil {
			t.Fatal(decodeErr)
		}
	}
	if err != nil {
		t.Fatalf("%v; unplaced: %q", err, r.Unresolved)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ctcov", widgetID, widgetInstance, widgetProfile, widgetProfileID, widgetPublicKey, widgetCtxKey, widgetCell, widgetRun, widgetMaterial,
		widgetCISession, "192.0.2", widgetRequestID(1), widgetRequestID(2)} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	for what, re := range leaks {
		if what == "arn" {
			continue // the shapes keep the ARN's service and resource type
		}
		if loc := re.FindStringIndex(string(raw)); loc != nil {
			t.Errorf("the spec contains a %s: %q", what, raw[loc[0]:loc[1]])
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	issued := map[string]any{"issuerType": "AWS::EC2::Instance",
		"credentialsIssuedTo": apispec.Parts{"arn:aws:ec2:", apispec.Ref("region"), ":", apispec.Ref("account"), ":instance/", apispec.Ref("i1")}}
	profile := spec.Services["ec2.amazonaws.com"]
	if !reflect.DeepEqual(spec.Services["widget.amazonaws.com"], apispec.Service{Role: widgetSLR, Session: "{caller-session}"}) ||
		!reflect.DeepEqual(profile, apispec.Service{Role: "{r2}", Session: "{i1}", AssumedBy: "ec2.amazonaws.com", Source: "widget.amazonaws.com",
			InScopeOf: profile.InScopeOf, RoleDelivery: "2.0"}) || !reflect.DeepEqual(spec.Shapes[profile.InScopeOf], issued) ||
		!reflect.DeepEqual(spec.Names, map[string]apispec.Name{"r1": {Key: "name", Type: "parameter"}, "r2": {Key: "role", What: "instance profile role"}}) ||
		!reflect.DeepEqual(spec.IDs, map[string]apispec.ID{"i1": {Prefix: "i-", Kind: "hex", N: 17}, "i2": {Kind: "b64", N: 366}, "i3": {Kind: "b64", N: 68},
			"i4": {Kind: "hex", N: 64}, "i5": {Kind: "lower", N: 26}, "i6": {Kind: "b64", N: 189}}) || len(spec.Calls) != 2 || len(spec.Before) != 2 {
		t.Fatalf("spec: services %+v, shape %v, names %+v, ids %+v, %d calls, %d before", spec.Services, spec.Shapes[profile.InScopeOf], spec.Names, spec.IDs, len(spec.Calls), len(spec.Before))
	}
	register, ping := spec.Before[0], spec.Before[1]
	if !reflect.DeepEqual(register, apispec.Step{Op: "RegisterManagedInstance", Service: "ec2.amazonaws.com", Issuer: apispec.Parts{apispec.Ref("account"), ":aws:ec2-instance"},
		Params:   map[string]any{"publicKey": apispec.Parts{apispec.Ref("i2")}, "publicKeyType": "Rsa", "fingerprint": apispec.Parts{apispec.Ref("i1")}},
		Response: map[string]any{"instanceId": apispec.Parts{apispec.Ref("i1")}}, Count: 1, Keys: register.Keys}) ||
		!reflect.DeepEqual(ping, apispec.Step{Op: "UpdateInstanceInformation", Service: "ec2.amazonaws.com", Pause: 30, Count: 1, Keys: ping.Keys,
			Params: map[string]any{"instanceId": apispec.Parts{apispec.Ref("i1")}, "agentStatus": "Active"}}) {
		t.Errorf("the agent's registration and its report before the first call: %+v, %+v", register, ping)
	}
	param, start := spec.Calls[0], spec.Calls[1]
	if param.Op != "PutParameter" || param.Pause != 30 || len(param.After) != 3 ||
		!reflect.DeepEqual(param.Params, map[string]any{"name": apispec.Parts{"/", apispec.Ref("r1")}, "type": "SecureString"}) {
		t.Errorf("the call that makes a parameter: %+v", param.Step)
	}
	gen, getDoc, send := param.After[0], param.After[1], param.After[2]
	if !reflect.DeepEqual(gen, apispec.Step{Op: "GenerateDataKey", Api: "kms.amazonaws.com", ReadOnly: true, Via: "AWS Internal", Count: 1, Keys: gen.Keys,
		Params: map[string]any{"encryptionContext": map[string]any{
			"PARAMETER_ARN":         apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":parameter/", apispec.Ref("r1")},
			"aws-crypto-public-key": apispec.Parts{apispec.Ref("i3")}}},
		Additional: map[string]any{"keyMaterialId": apispec.Parts{apispec.Ref("i4")}}}) {
		t.Errorf("the key generated for the caller's parameter, in the caller's own session from AWS's network: %+v", gen)
	}
	if !reflect.DeepEqual(getDoc, apispec.Step{Op: "GetDocument", Service: "widget.amazonaws.com", Session: "{caller-session}", Count: 1, Keys: getDoc.Keys}) ||
		!reflect.DeepEqual(send, apispec.Step{Op: "SendCommand", Service: "widget.amazonaws.com", Session: "StateManagerService", Count: 1, Keys: send.Keys}) {
		t.Errorf("the service's own role in the caller's session and in its own: %+v, %+v", getDoc, send)
	}
	sid := apispec.Parts{apispec.Ref("caller-session"), "-", apispec.Ref("i5")}
	if !reflect.DeepEqual(start.Step, apispec.Step{Op: "StartSession", Caller: "ci", Pause: 60, Keys: start.Keys,
		Response: map[string]any{"sessionId": sid, "streamUrl": apispec.Parts{"wss://ssmmessages.", apispec.Ref("region"), ".amazonaws.com/v1/data-channel/",
			apispec.Ref("caller-session"), "-", apispec.Ref("i5"), "?role=publish_subscribe&cell-number=", apispec.Ref("i6")}}}) || len(start.After) != 3 {
		t.Errorf("the session, its id drawn after the caller's session name and its stream: %+v", start.Step)
	}
	open, control, key := start.After[0], start.After[1], start.After[2]
	if !reflect.DeepEqual(open, apispec.Step{Op: "OpenDataChannel", Service: "ec2.amazonaws.com", Identity: "scope", Count: 1, Keys: open.Keys,
		Params: map[string]any{"requireAcknowledgement": false, "sessionId": sid, "clientInstanceId": apispec.Parts{apispec.Ref("i1")}}}) ||
		!reflect.DeepEqual(control, apispec.Step{Op: "CreateControlChannel", Service: "ec2.amazonaws.com", Source: "AWS Internal", Host: apispec.Parts{"widgetmessages.", apispec.Ref("region"), ".amazonaws.com"}, Count: 1, Keys: control.Keys,
			Response: map[string]any{"url": apispec.Parts{"wss://ssmmessages.", apispec.Ref("region"), ".amazonaws.com/v1/control-channel/",
				apispec.Ref("i1"), "?role=subscribe&stream=input"}}}) ||
		!reflect.DeepEqual(key, apispec.Step{Op: "CreateKey", Api: "kms.amazonaws.com", Count: 1, Keys: key.Keys}) {
		t.Errorf("the data channel with the scope alone, the control channel from AWS's network, the caller's own key: %+v, %+v, %+v", open, control, key)
	}
}

// The harness's marker in what would read as an id (the run's own label) keeps it out of the ids, for the review
// to place as a name; a job's session from another Region is the ci caller.
func TestAPISpecMarkerIsNoID(t *testing.T) {
	for _, v := range []string{"ctcov-wid-" + widgetID[len("wid-"):], "ctcov-kms-" + widgetAccount} {
		if id, ok := wholeID(v); ok {
			t.Errorf("%s is placed as the id %+v", v, id)
		}
	}
	b := newAPISpecBuilder("widget")
	b.account, b.region = widgetAccount, "eu-west-1"
	if got := b.replacePrefixedIDs("alias/ctcov-wid-0123456789abcdef", "aliasName"); got != "alias/ctcov-wid-0123456789abcdef" || len(b.ids) != 0 {
		t.Errorf("a prefixed id with the marker: %q, ids %v", got, b.ids)
	}
	if got := b.replacePrefixedIDs("alias/wid-0123456789abcdef", "aliasName"); got != "alias/\x00{i1}\x00" {
		t.Errorf("a prefixed id without the marker: %q", got)
	}
	for who, want := range map[string]string{"admin": "ci", "admin-usw2": "ci", "denied": "restricted", "denied-stream": "restricted", "actor": "user", "actor-x": "actor-x", "nobody": ""} {
		if got := specCaller(who); got != want {
			t.Errorf("specCaller(%q) = %q, want %q", who, got, want)
		}
	}
}

// A captured name is left in the spec where it stands as a whole word: a short name (the label of an encryption
// context) is not left in a longer word of a text (record), and is left next to punctuation.
func TestAPISpecLeakFindsANameAsAWholeWord(t *testing.T) {
	b := newAPISpecBuilder("widget")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.nameBound = []string{"re"}
	for text, leak := range map[string]bool{"each call's CloudTrail record": false, "xre1": false, "alias/re": true, "re, then": true, "re-encrypt": true} {
		if err := b.leak(text); (err != nil) != leak {
			t.Errorf("leak(%q) = %v, want a leak: %v", text, err, leak)
		}
	}
}

// A UUID inside an errorMessage is an id too, bound whole before the account it ends with: RDS names an
// integration as a zero UUID whose last group is an account id, and the template keeps it one id.
func TestAPISpecEmbeddedUUIDInMessage(t *testing.T) {
	b := newAPISpecBuilder("widget")
	b.account, b.region = widgetAccount, "eu-west-1"
	const template = "The integration [{i1}] could not be found in the current AWS Region."
	id := "00000000-0000-0000-0000-" + widgetAccount
	b.review.Messages = []string{template}
	if got := b.message("The integration ["+id+"] could not be found in the current AWS Region.", "ci", "rds:DescribeIntegrations"); got != template ||
		b.idPat[id] != (apiSpecID{Kind: "uuid"}) {
		t.Fatalf("got %q, id %v", got, b.idPat[id])
	}
}

// The ids of EC2 that are neither hex nor base32: a key pair's fingerprint (the base64 of a digest, as it is
// padded), the MAC of a network interface (02, locally administered, and five bytes), an MD5 fingerprint (sixteen
// pairs) and an organization of AWS Organizations.
func TestAPISpecIDsOfEC2(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	b.account, b.region = widgetAccount, "eu-west-1"
	for i, tc := range []struct {
		key, v string
		want   apiSpecID
	}{
		{"keyFingerprint", strings.Repeat("A", 43) + "=", apiSpecID{Kind: "b64", N: 43}},
		{"keyFingerprint", strings.Repeat("A", 22) + "==", apiSpecID{Kind: "b64", N: 22}},
		{"macAddress", "02:11:22:33:44:55", apiSpecID{Prefix: "02:", Kind: "hexpairs", N: 5}},
		{"keyFingerprint", "01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10", apiSpecID{Kind: "hexpairs", N: 16}},
		{"organizationArn", "o-exampleorg1", apiSpecID{Prefix: "o-", Kind: "lower", N: 11}},
	} {
		if got, ok := wholeID(tc.v); !ok || got != tc.want {
			t.Errorf("%s: wholeID = %+v, %v", tc.key, got, ok)
		}
		if s := b.string(tc.key, tc.v); s != fmt.Sprintf("{i%d}", i+1) || b.idPat[tc.v] != tc.want {
			t.Errorf("%s: placed as %q, %+v", tc.key, s, b.idPat[tc.v])
		}
	}
}

// An EC2 denial ends with an encoded authorization failure message, a long base64url token: an id of its own
// kind, as long as the captured one.
func TestAPISpecEncodedAuthorizationFailureIsAnID(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	b.account, b.region, b.source = widgetAccount, "eu-west-1", "ec2.amazonaws.com"
	blob := strings.Repeat("Qk3_", 32)
	const template = "You are not authorized to perform this operation. Encoded authorization failure message: {i1}"
	b.review.Messages = []string{template}
	if got := b.message("You are not authorized to perform this operation. Encoded authorization failure message: "+blob, "ci", "ec2:DeleteKeyPair"); got != template ||
		b.idPat[blob] != (apiSpecID{Kind: "b64url", N: len(blob)}) {
		t.Fatalf("got %q, id %v", got, b.idPat[blob])
	}
}

// EC2 writes when an instance was launched as a JSON number of milliseconds since the epoch: a time of the run
// under a member that says when ({epoch-ms}); a number of that size under any other member is one to review.
func TestAPISpecEpochMilliseconds(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	if got := b.shape("", "launchTime", json.Number("1763932800000")); got != "{epoch-ms}" {
		t.Errorf("launchTime: %v", got)
	}
	if got := b.shape("", "launchTime", json.Number("30")); got != json.Number("30") || len(b.bigNumbers) != 0 {
		t.Errorf("a small launchTime: %v, big numbers %v", got, b.bigNumbers)
	}
	if got := b.shape("", "instanceNumber", json.Number("1763932800000")); got != json.Number("1763932800000") || len(b.bigNumbers) != 1 {
		t.Errorf("a big number under another member: %v, big numbers %v", got, b.bigNumbers)
	}
}

// Lambda writes a durable execution's times as JSON numbers of seconds with milliseconds ({epoch-s}) under a
// member named a timestamp, a function's lastModified with milliseconds and a +0000 offset ({time-offset}) and an
// event source mapping's written out in English ({time-text}).
func TestAPISpecLambdaTimes(t *testing.T) {
	b := newAPISpecBuilder("lambda")
	if got := b.shape("", "startTimestamp", json.Number("1795000000.250")); got != "{epoch-s}" {
		t.Errorf("startTimestamp: %v", got)
	}
	if got := b.shape("", "stopTimestamp", json.Number("1795000000")); got != "{epoch-s}" {
		t.Errorf("a whole stopTimestamp: %v", got)
	}
	if got := b.shape("", "memorySize", json.Number("1795000000.250")); got != json.Number("1795000000.250") {
		t.Errorf("a number of that size under another member: %v", got)
	}
	for v, want := range map[string]string{
		"2026-11-20T10:00:00.250+0000": "{time-offset}", "Nov 20, 2026, 10:00:00 AM": "{time-text}", "Jan 2, 2026, 9:04:05 PM": "{time-text}",
	} {
		if got := b.string("lastModified", v); got != want {
			t.Errorf("%q: %v, want %s", v, got, want)
		}
	}
	if got := b.string("lastModified", "2026-11-20T10:00:00+0100"); got == "{time-offset}" {
		t.Errorf("an offset other than UTC is placed as %v", got)
	}
}

// EC2 names a private address in the DNS name it gives an instance, ip-a-b-c-d.ec2.internal: the name extends the
// address, which the review makes a name of the run, bound when the DNS name is met first. An address itself is
// no DNS name, although it is shaped like one.
func TestAPISpecDNSNameOfAnAddress(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.structural["ec2"], b.literals["internal"] = true, true
	b.review.Names = map[string]string{"10.0.1.5": "private address"}
	b.named["10.0.1.5"] = true
	if got := b.bindName("ip-10-0-1-5.ec2.internal", apiSpecName{Key: "privateDnsName"}); got != "{r2}" ||
		b.names["10.0.1.5"] != "{r1}" || b.nameInfo["{r1}"] != (apiSpecName{Key: "privateIpAddress", What: "private address"}) ||
		b.nameInfo["{r2}"] != (apiSpecName{Key: "privateDnsName", Domain: "ec2.internal", Of: "{r1}"}) || len(b.unresolved) != 0 {
		t.Fatalf("names %v, info %+v %+v, unresolved %v", b.names, b.nameInfo["{r1}"], b.nameInfo["{r2}"], b.unresolved)
	}
	c := newAPISpecBuilder("ec2")
	c.account, c.region = widgetAccount, "eu-west-1"
	if got := c.bindName("10.0.1.5", apiSpecName{Key: "privateIpAddress"}); got != "{r1}" || c.nameInfo["{r1}"].Domain != "" {
		t.Fatalf("an address is no DNS name: %q %+v", got, c.nameInfo["{r1}"])
	}
}

// A name met as it was asked for, with the slash a hierarchical name starts with (an SSM parameter's), is placed
// as hierarchical: the engine draws it behind a slash. One met in its ARN, without the slash, is not: its shapes
// carry the slash where the name was asked for.
func TestAPISpecHierarchicalName(t *testing.T) {
	b := newAPISpecBuilder("ssm")
	b.account, b.region = widgetAccount, "eu-west-1"
	if got := b.bindName("/"+widgetName+"/param", apiSpecName{Key: "name"}); got != "{r1}" || b.nameInfo["{r1}"] != (apiSpecName{Key: "name", Hierarchical: true}) {
		t.Fatalf("a name asked for with its slash: %q %+v", got, b.nameInfo["{r1}"])
	}
	if got := b.bindName(widgetName+"-param", apiSpecName{Key: "arn", Type: "parameter"}); got != "{r2}" || b.nameInfo["{r2}"] != (apiSpecName{Key: "arn", Type: "parameter"}) {
		t.Fatalf("a name met in its ARN, without the slash: %q %+v", got, b.nameInfo["{r2}"])
	}
}

// An EC2 resource in an ARN can be an id behind a hyphenated type (network-interface/eni-…), and a name behind a
// type the model knows (key-pair/<name>): the name is placed on its own, as a message places it before the ARN
// is read, and no name is bound of its placeholder.
func TestAPISpecARNOfEC2(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	b.account, b.region = widgetAccount, "eu-west-1"
	if got := b.arn("arn:aws:ec2:eu-west-1:" + widgetAccount + ":network-interface/eni-0abcdef012345678"); got != "arn:aws:ec2:{region}:{account}:network-interface/{i1}" ||
		b.idPat["eni-0abcdef012345678"] != (apiSpecID{Prefix: "eni-", Kind: "hex", N: 16}) {
		t.Fatalf("network interface: %q, %v", got, b.idPat)
	}
	b.enum["key-pair"], b.names["team1-key"] = true, "{r1}"
	got := strings.ReplaceAll(b.arn("arn:aws:ec2:eu-west-1:"+widgetAccount+":key-pair/\x00{r1}\x00"), "\x00", "")
	if got != "arn:aws:ec2:{region}:{account}:key-pair/{r1}" || len(b.names) != 1 || len(b.unresolved) != 0 {
		t.Fatalf("key pair: %q, names %v, unresolved %v", got, b.names, b.unresolved)
	}
}

// An organization of AWS Organizations is one for every run: the review replaces its id by the documentation's
// example, and that replacement wins over the id's shape when the ARN names it alone (organization/o-…), so the
// ARNs that name it inside their path (account/o-…/<account>) name the same organization. Without a review entry
// the id is still an id the run draws.
func TestAPISpecARNReviewedTailWinsOverAnID(t *testing.T) {
	b := newAPISpecBuilder("organizations")
	b.account, b.region = widgetAccount, "us-east-1"
	b.review.Text = map[string]string{"o-a1b2c3d4e5": "o-exampleorgid"}
	b.textWords["o"], b.textWords["exampleorgid"] = true, true
	b.types["account"] = true
	if got := b.arn("arn:aws:organizations::" + widgetAccount + ":organization/o-a1b2c3d4e5"); got != "arn:aws:organizations::{account}:organization/o-exampleorgid" || len(b.ids) != 0 {
		t.Fatalf("organization: %q, ids %v", got, b.ids)
	}
	if got := b.arn("arn:aws:organizations::" + widgetAccount + ":account/o-a1b2c3d4e5/" + widgetAccount); got != "arn:aws:organizations::{account}:account/o-exampleorgid/{account}" ||
		len(b.unresolved) != 0 {
		t.Fatalf("account: %q, unresolved %v", got, b.unresolved)
	}
	c := newAPISpecBuilder("organizations")
	c.account, c.region = widgetAccount, "us-east-1"
	if got := c.arn("arn:aws:organizations::" + widgetAccount + ":organization/o-a1b2c3d4e5"); got != "arn:aws:organizations::{account}:organization/{i1}" ||
		c.idPat["o-a1b2c3d4e5"] != (apiSpecID{Prefix: "o-", Kind: "lower", N: 10}) {
		t.Fatalf("organization without review: %q, %v", got, c.idPat)
	}
}

// A record that names the caller's own assumed-role ARN (a launch template's createdBy) names the caller, and a
// bound name is placed before the constants: a private address reads as a version number.
func TestAPISpecCallerARNAndAnAddressThatReadsAsAVersion(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.callerARNs[widgetCIARN] = true
	b.names["10.0.1.5"] = "{r1}"
	if got := b.string("createdBy", widgetCIARN); got != "{caller}" {
		t.Errorf("createdBy: %q", got)
	}
	if got := b.string("privateIpAddress", "10.0.1.5"); got != "{r1}" {
		t.Errorf("a bound address: %q", got)
	}
}

// A record that carries the call's own requestID, a UUID, names the call ({call}); any other UUID is drawn anew.
func TestAPISpecRequestIDOfTheCall(t *testing.T) {
	b := newAPISpecBuilder("ec2")
	b.account, b.region = widgetAccount, "eu-west-1"
	call := widgetRequestID(21)
	if got := b.requestID(map[string]any{"requestID": call}, call); got != "{call}" {
		t.Errorf("the call's own: %v", got)
	}
	if got := b.requestID(map[string]any{"requestID": widgetRequestID(22)}, call); got != nil {
		t.Errorf("another UUID: %v", got)
	}
}

// A record no row lists that carries a call's requestID follows that call, whatever record comes before it in
// time, and keeps the call's requestID ({call}): EC2 has KMS describe the EBS key under the caller's request id,
// and deletes the instance's network interface fifteen seconds after a TerminateInstances call under it.
func TestBuildAPISpecARecordWithTheCallRequestIDFollowsTheCall(t *testing.T) {
	capture, botocore := widgetCapture(t)
	for _, r := range []struct {
		n         int
		requestID string
		at        string
	}{{11, widgetRequestID(11), "2026-11-20T10:03:00Z"}, {12, widgetRequestID(12), "2026-11-20T10:03:05Z"}, {13, widgetRequestID(11), "2026-11-20T10:03:15Z"}} {
		rec := widgetRecord("DescribeWidgets", r.n, r.requestID, r.at, widgetCID, widgetCIARN)
		rec["requestParameters"] = map[string]any{"widgetName": widgetName}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", "DescribeWidgets-"+rec["eventID"].(string)+".json"), string(raw))
	}
	add(t, filepath.Join(capture, "raw", "calls.jsonl"), fmt.Sprintf(`{"op":"DescribeWidgets","variant":"first","who":"admin","outcome":"success","request_id":%q}`+"\n"+
		`{"op":"DescribeWidgets","variant":"second","who":"admin","outcome":"success","request_id":%q}`+"\n", widgetRequestID(11), widgetRequestID(12)))
	add(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), fmt.Sprintf(widgetRequestID(11)+",DescribeWidgets,admin,,yes,1,%s\n"+
		widgetRequestID(12)+",DescribeWidgets,admin,,yes,1,%s\n", widgetEventID(11), widgetEventID(12)))
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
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
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	raw, _ = json.Marshal(APISpecReview{Literals: r.Literals, Text: text, Messages: r.Messages, Numbers: r.Numbers})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Calls) != 5 {
		t.Fatalf("calls: %+v", spec.Calls)
	}
	first, second := spec.Calls[3], spec.Calls[4]
	if first.Op != "DescribeWidgets" || second.Op != "DescribeWidgets" || len(second.After) != 0 || len(first.After) != 1 ||
		!reflect.DeepEqual(first.After[0], apispec.Step{Op: "DescribeWidgets", ReadOnly: true, Count: 1, Params: map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}},
			RequestID: apispec.Parts{apispec.Ref("call")}, Pause: 10, Keys: first.Keys}) {
		t.Fatalf("the read carrying the first call's requestID does not follow it: %+v, %+v", first, second)
	}
}

// add appends text to a file of the capture.
func add(t *testing.T, path, text string) {
	t.Helper()
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	put(t, path, string(old)+text)
}

const (
	widgetRepo      = "team1-repo/app" // a name that is a path: a namespace and a name, as an ECR repository's
	widgetRepoARN   = "arn:aws:widget:eu-west-1:" + widgetAccount + ":repository/" + widgetRepo
	widgetCacheSLR  = "AWSServiceRoleForWidgetCache"
	widgetCacheID   = "AROAEXAMPLE7777777777"
	widgetPublicARN = "arn:aws:widget-public::" + widgetAccount + ":repository/team1-public"
)

// widgetCaptureTwoAPIs is a run that covers two APIs of one service, as ECR's covers its private and public
// registries: calls.jsonl names the API of each call and operations.csv the API of each row. The run also calls
// from the job's own session in another Region under the label west, names a repository by a path, and the
// service's role acts in sessions an SDK names with a random number.
func widgetCaptureTwoAPIs(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"), `{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "service,operation,called,read_only,cloudtrail_logged\n"+
		"widget,CreateRepository,yes,false,yes\nwidget,ReplicateImage,yes,false,yes\nwidget-public,CreateRepository,yes,false,yes\nwidget-public,DeleteRepository,yes,false,yes\n")
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), fmt.Sprintf(
		`{"service":"widget","op":"CreateRepository","variant":"ok","who":"admin","outcome":"success","request_id":%q,"region":"eu-west-1"}`+"\n"+
			`{"service":"widget-public","op":"CreateRepository","variant":"ok","who":"pub","outcome":"success","request_id":%q,"region":"us-east-1"}`+"\n"+
			`{"service":"widget","op":"ReplicateImage","variant":"ok","who":"west","outcome":"success","request_id":%q,"region":"us-west-2"}`+"\n",
		widgetRequestID(1), widgetRequestID(2), widgetRequestID(3)))
	create := widgetRecord("CreateRepository", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["requestParameters"] = map[string]any{"repositoryName": widgetRepo}
	create["responseElements"] = map[string]any{"repository": map[string]any{"repositoryArn": widgetRepoARN, "repositoryName": widgetRepo}}
	public := widgetRecord("CreateRepository", 2, widgetRequestID(2), "2026-11-20T10:00:01Z", widgetCID, widgetCIARN)
	public["eventSource"], public["awsRegion"] = "widget-public.amazonaws.com", "us-east-1"
	public["requestParameters"] = map[string]any{"repositoryName": "team1-public"}
	public["responseElements"] = map[string]any{"repository": map[string]any{"repositoryArn": widgetPublicARN}}
	recs := []map[string]any{create, public}
	for i, session := range []string{"aws-go-sdk-1797732743155103131", "aws-go-sdk-1797732743394433494"} {
		at := fmt.Sprintf("2026-11-20T10:00:0%dZ", 3+i)
		read := widgetRecord("BatchCheckLayerAvailability", 10+i, widgetRequestID(10+i), at, widgetCacheID+":"+session,
			"arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetCacheSLR+"/"+session)
		ident := read["userIdentity"].(map[string]any)
		ident["invokedBy"] = "widget.amazonaws.com"
		ident["sessionContext"] = map[string]any{
			"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetCacheID, "accountId": widgetAccount, "userName": widgetCacheSLR,
				"arn": "arn:aws:iam::" + widgetAccount + ":role/aws-service-role/widget.amazonaws.com/" + widgetCacheSLR},
			"attributes": map[string]any{"creationDate": at, "mfaAuthenticated": "false"}}
		read["sourceIPAddress"], read["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
		read["requestParameters"] = map[string]any{"repositoryName": widgetRepo}
		recs = append(recs, read)
	}
	replicate := widgetRecord("ReplicateImage", 20, widgetRequestID(3), "2026-11-20T10:00:30Z", widgetCID, widgetCIARN)
	replicate["awsRegion"] = "us-west-2"
	replicate["requestParameters"] = map[string]any{"repositoryName": widgetRepo}
	recs = append(recs, replicate)
	for _, rec := range recs {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// The spec of one API keeps that API's calls, operations and records alone; a call from the job's own session in
// another Region (west) is the job's; a repository's path is one name, in its ARN too; and the sessions an SDK
// names with a random number are one session of the run, an id of their shape.
func TestBuildAPISpecKeepsOneAPIOfTwo(t *testing.T) {
	capture, botocore := widgetCaptureTwoAPIs(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	raw, _ := json.Marshal(APISpecReview{Literals: []string{widgetCacheSLR}})
	put(t, review, string(raw))
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"widget-public", "team1", "aws-go-sdk-1797", "DeleteRepository"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.Operations, map[string]apispec.Op{"CreateRepository": {Logged: "yes"}, "ReplicateImage": {Logged: "yes"}}) || len(spec.Calls) != 2 {
		t.Fatalf("operations %+v, %d calls", spec.Operations, len(spec.Calls))
	}
	if !reflect.DeepEqual(spec.Names, map[string]apispec.Name{"r1": {Key: "repositoryName", Type: "repository"}}) {
		t.Errorf("names: %+v", spec.Names)
	}
	if !reflect.DeepEqual(spec.Services, map[string]apispec.Service{"widget.amazonaws.com": {Role: widgetCacheSLR, Session: "{i1}"}}) ||
		!reflect.DeepEqual(spec.IDs, map[string]apispec.ID{"i1": {Prefix: "aws-go-sdk-", Kind: "digits", N: 19}}) {
		t.Errorf("services %+v, ids %+v", spec.Services, spec.IDs)
	}
	create := spec.Calls[0]
	arn := apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":repository/", apispec.Ref("r1")}
	name := apispec.Parts{apispec.Ref("r1")}
	if create.Op != "CreateRepository" || create.Caller != "ci" || len(create.After) != 1 || create.After[0].Count != 2 ||
		!reflect.DeepEqual(create.Response, map[string]any{"repository": map[string]any{"repositoryArn": arn, "repositoryName": name}}) {
		t.Errorf("CreateRepository: %+v", create)
	}
	if replicate := spec.Calls[1]; replicate.Op != "ReplicateImage" || replicate.Caller != "ci" || replicate.Region != "{region2}" {
		t.Errorf("ReplicateImage from west: %+v", replicate)
	}
}

// Logs writes the window of an Insights query as JSON numbers of seconds and many times as milliseconds under a
// member that says when (createdAt, lastModifiedDate, the from and to of an export): times of the run. A number
// of that size under any other member is one to review.
func TestAPISpecEpochSecondsAndTimeMembers(t *testing.T) {
	b := newAPISpecBuilder("logs")
	for key, want := range map[string]any{"startTime": "{epoch-s}", "endTime": "{epoch-s}", "createdAt": "{epoch-ms}", "lastModifiedDate": "{epoch-ms}",
		"from": "{epoch-ms}", "to": "{epoch-ms}", "creationTime": "{epoch-ms}"} {
		n := json.Number("1763932800000")
		if want == "{epoch-s}" {
			n = json.Number("1763932800")
		}
		if got := b.shape("", key, n); got != want {
			t.Errorf("%s: %v, want %v", key, got, want)
		}
	}
	for _, key := range []string{"format", "revision", "toggle", "update"} {
		if got := b.shape("", key, json.Number("1763932800000")); got != json.Number("1763932800000") {
			t.Errorf("%s: %v, want the number to review", key, got)
		}
	}
	if len(b.bigNumbers) != 1 {
		t.Errorf("big numbers %v", b.bigNumbers)
	}
}

// A service acting as itself (userIdentity the type AWSService and invokedBy alone: Logs creating the log stream
// that validates a delivery) follows the call before it as a step with the identity service; a call over another
// client of the job (admin-stream) is the job's own, and its record keeps the host its tlsDetails names when that
// is not the service's own endpoint (Logs' live tail on stream-logs).
func TestBuildAPISpecPlacesTheServiceAsItselfAndACallsHost(t *testing.T) {
	capture, botocore := widgetCapture(t)
	tail := widgetRecord("DescribeWidgets", 11, widgetRequestID(11), "2026-11-20T10:03:00Z", widgetCID, widgetCIARN)
	tail["requestParameters"] = map[string]any{"widgetName": widgetName, "startTime": 1763932800}
	tail["tlsDetails"] = map[string]any{"tlsVersion": "TLSv1.3", "clientProvidedHostHeader": "stream-widget.eu-west-1.amazonaws.com"}
	self := widgetRecord("DescribeWidgets", 12, widgetRequestID(12), "2026-11-20T10:03:20Z", "", "")
	self["userIdentity"] = map[string]any{"type": "AWSService", "invokedBy": "widget.amazonaws.com"}
	self["sourceIPAddress"], self["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	self["requestParameters"] = map[string]any{"widgetName": widgetName}
	for _, rec := range []map[string]any{tail, self} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", "DescribeWidgets-"+rec["eventID"].(string)+".json"), string(raw))
	}
	add(t, filepath.Join(capture, "raw", "calls.jsonl"), fmt.Sprintf(`{"op":"DescribeWidgets","variant":"tail","who":"admin-stream","outcome":"success","request_id":%q}`+"\n", widgetRequestID(11)))
	add(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), fmt.Sprintf(widgetRequestID(11)+",DescribeWidgets,admin-stream,,yes,1,%s\n", widgetEventID(11)))
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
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
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	raw, _ = json.Marshal(APISpecReview{Literals: r.Literals, Text: text, Messages: r.Messages, Numbers: r.Numbers})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Calls) != 4 {
		t.Fatalf("calls: %+v", spec.Calls)
	}
	call := spec.Calls[3]
	if call.Op != "DescribeWidgets" || call.Caller != "ci" || !reflect.DeepEqual(call.Host, apispec.Parts{"stream-widget.", apispec.Ref("region"), ".amazonaws.com"}) ||
		!reflect.DeepEqual(call.Params, map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}, "startTime": apispec.Parts{apispec.Ref("epoch-s")}}) {
		t.Fatalf("the call over the stream client: %+v", call.Step)
	}
	if len(call.After) != 1 || !reflect.DeepEqual(call.After[0], apispec.Step{Op: "DescribeWidgets", Identity: apispec.IdentityService, Via: "widget.amazonaws.com", ReadOnly: true,
		Count: 1, Params: map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}}, Pause: 20, Keys: call.After[0].Keys}) {
		t.Fatalf("the service as itself: %+v", call.After)
	}
}

// A message naming a bound name whole (a scheduled query named after the run's label) keeps it whole: the label's
// prefix the review also names is not bound inside it, so the message places the longer name.
func TestAPISpecMessageKeepsABoundNameWhole(t *testing.T) {
	b := newAPISpecBuilder("logs")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.review.Names = map[string]string{"run": "label", "run-logs": "prefix", "run-logs-q1-sq": "scheduled query", "run-logs-denied": "denied"}
	for _, v := range []string{"run", "run-logs-q1-sq"} {
		b.named[v] = true
		b.bindName(v, apiSpecName{Key: "name"})
	}
	if got := b.bindMessageNames("identifier run-logs-q1-sq not found"); got != "identifier run-logs-q1-sq not found" || len(b.names) != 2 {
		t.Errorf("a prefix bound inside a bound name: %q, names %v", got, b.names)
	}
	if got := strings.ReplaceAll(b.replaceNames("identifier run-logs-q1-sq not found"), "\x00", ""); got != "identifier {r2} not found" {
		t.Errorf("the bound name: %q", got)
	}
	if got := strings.ReplaceAll(b.bindMessageNames("role run-logs-denied"), "\x00", ""); got != "role {r3}" {
		t.Errorf("a name the review names, holding a bound one: %q", got)
	}
}

// An S3 ARN names an object by its key, slashes and all; a key that ends in a slash is a prefix (CloudTrail's
// event selectors name a bucket's folder in startsWith), not a name of the run, as it was before S3's spec.
func TestSpecARNTailS3Prefix(t *testing.T) {
	for arn, want := range map[string]struct {
		tail, typ string
		ok        bool
	}{
		"arn:aws:s3:::bucket1/reports/q1.csv": {"reports/q1.csv", "object", true},
		"arn:aws:s3:::bucket1/data/":          {"data/", "object", false},
		"arn:aws:s3:::bucket1":                {"bucket1", "", true},
	} {
		tail, typ, ok := specARNTail(arn)
		if tail != want.tail || typ != want.typ || ok != want.ok {
			t.Errorf("specARNTail(%s) = %q %q %v, want %+v", arn, tail, typ, ok, want)
		}
	}
}

// A service may log a call under another name than its operation's and on a host outside amazonaws.com: the
// Sign-In API logs CreateOAuth2TokenWithIAM as CreateOAuth2Token, its denial names the logged action, and its
// records name signin.<region>.api.aws or <region>.oauth.signin.aws in tlsDetails. The spec keeps the logged
// name on the call (name), the host with the Region's placeholder (host), and the denial's message as a
// template of the logged action; a call on the service's own endpoint keeps neither.
func TestBuildAPISpecPlacesALoggedNameAndAHost(t *testing.T) {
	capture, botocore := t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"), `{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nListWidgetsWithIAM,yes,true,yes\nDescribeWidgets,yes,true,yes\n")
	var calls, csv strings.Builder
	csv.WriteString("request_id,logged,event_ids\n")
	for i, c := range [][2]string{{"ListWidgetsWithIAM", "admin"}, {"ListWidgetsWithIAM", "denied"}, {"DescribeWidgets", "admin"}} {
		fmt.Fprintf(&calls, `{"op":%q,"variant":"v","who":%q,"region":"eu-west-1","outcome":"","request_id":%q}`+"\n", c[0], c[1], widgetRequestID(i+1))
		fmt.Fprintf(&csv, "%s,yes,%s\n", widgetRequestID(i+1), widgetEventID(i+1))
	}
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), calls.String())
	put(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), csv.String())
	list := widgetRecord("ListWidgets", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	list["tlsDetails"] = widgetTLS("widget.eu-west-1.api.aws")
	denied := widgetRecord("ListWidgets", 2, widgetRequestID(2), "2026-11-20T10:00:01Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN)
	denied["tlsDetails"] = widgetTLS("eu-west-1.oauth.signin.aws")
	denied["errorCode"], denied["errorMessage"] = "AccessDenied", "Authorization denied for action: widget:ListWidgets"
	own := widgetRecord("DescribeWidgets", 3, widgetRequestID(3), "2026-11-20T10:00:02Z", widgetCID, widgetCIARN)
	own["tlsDetails"] = widgetTLS("widget.eu-west-1.amazonaws.com")
	for _, rec := range []map[string]any{list, denied, own} {
		rec["requestParameters"] = map[string]any{"maxResults": 10}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	raw, _ := json.Marshal(APISpecReview{Messages: []string{"Authorization denied for action: {action}"}})
	put(t, review, string(raw))
	if err := (&Config{Log: io.Discard}).BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Calls) != 3 {
		t.Fatalf("%d calls", len(spec.Calls))
	}
	c0, c1, c2 := spec.Calls[0], spec.Calls[1], spec.Calls[2]
	if c0.Op != "ListWidgetsWithIAM" || c0.Name != "ListWidgets" || !reflect.DeepEqual(c0.Host, apispec.Parts{"widget.", apispec.Ref("region"), ".api.aws"}) {
		t.Errorf("the call logged under another name: %+v", c0.Step)
	}
	if c1.Caller != "restricted" || c1.Name != "ListWidgets" || !reflect.DeepEqual(c1.Host, apispec.Parts{apispec.Ref("region"), ".oauth.signin.aws"}) ||
		!reflect.DeepEqual(c1.Message, apispec.Parts{"Authorization denied for action: ", apispec.Ref("action")}) {
		t.Errorf("the denial: %+v", c1.Step)
	}
	if c2.Name != "" || c2.Host != nil {
		t.Errorf("a call on its own endpoint under its own name: %+v", c2.Step)
	}
	// A host outside AWS's domains is not placed.
	denied["tlsDetails"] = widgetTLS("widget.example.com")
	raw, _ = json.Marshal(denied)
	put(t, filepath.Join(capture, "cloudtrail", "ListWidgets-"+widgetEventID(2)+".json"), string(raw))
	if err := (&Config{Log: io.Discard}).BuildAPISpec(capture, botocore, "widget", review, report, out); err == nil {
		t.Error("a host outside AWS's domains was placed")
	}
}

// A record of another service's API the caller made before the run's first call (CloudWatch's run makes the SNS
// topic its alarms notify first) is the caller's own, in the spec's before list, and does not name the spec's
// service: the service is the one its calls' own records name. A map of that record's parameters keyed by a
// name of the run (a tags map no model describes) is keyed by the name's placeholder. A record the service logs
// as a data event (eventCategory Data, managementEvent false: CloudWatch's metric APIs) says so.
func TestBuildAPISpecPlacesARecordBeforeTheFirstCallAndADataEvent(t *testing.T) {
	capture, botocore := widgetCapture(t)
	topic := widgetRecord("CreateTopic", 21, widgetRequestID(21), "2026-11-20T09:59:00Z", widgetCID, widgetCIARN)
	topic["eventSource"] = "notify.amazonaws.com"
	topic["requestParameters"] = map[string]any{"widgetName": widgetName, "tags": map[string]any{widgetName: "ACTIVE"}}
	raw, err := json.Marshal(topic)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(capture, "cloudtrail", "CreateTopic-"+topic["eventID"].(string)+".json"), string(raw))
	path := filepath.Join(capture, "cloudtrail", "DescribeWidgets-"+widgetEventID(3)+".json")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var describe map[string]any
	if err := json.Unmarshal(old, &describe); err != nil {
		t.Fatal(err)
	}
	describe["eventCategory"], describe["managementEvent"] = "Data", false
	raw, err = json.Marshal(describe)
	if err != nil {
		t.Fatal(err)
	}
	put(t, path, string(raw))
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
		t.Fatal("the first pass wrote a spec with nothing reviewed")
	}
	raw, err = os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	raw, _ = json.Marshal(APISpecReview{Literals: r.Literals, Text: text, Messages: r.Messages, Numbers: r.Numbers})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Source != "widget.amazonaws.com" || len(spec.Before) != 1 || len(spec.Calls) != 3 {
		t.Fatalf("spec: source %s, before %+v, %d calls", spec.Source, spec.Before, len(spec.Calls))
	}
	if b := spec.Before[0]; b.Op != "CreateTopic" || b.Caller != "ci" || b.Api != "notify.amazonaws.com" || b.Service != "" || b.Data ||
		!reflect.DeepEqual(b.Params, map[string]any{"widgetName": apispec.Parts{apispec.Ref("r1")}, "tags": map[string]any{"{r1}": "ACTIVE"}}) {
		t.Fatalf("the record before the first call: %+v", b)
	}
	for i, c := range spec.Calls {
		if want := c.Op == "DescribeWidgets"; c.Data != want {
			t.Errorf("call %d (%s): data %v, want %v", i, c.Op, c.Data, want)
		}
	}
}

// widgetCaptureHarness is a run whose harness names its sessions after the clients it used (wid, gadget, and
// wid-np for the role without permissions), sets up a gadget it needs through another service's API (gadget's
// LaunchGadget, and the event that service logs of it) and also calls one of that service's operations
// beside the widget's own: the first record in time is another service's.
func widgetCaptureHarness(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"), `{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged,event_source\n"+
		"SendWidgetKey,yes,false,yes,widget.amazonaws.com\nGetGadgetSetting,yes,true,yes,gadget.amazonaws.com\n")
	callList := [][4]string{{"LaunchGadget", "setup", "gadget", "success"}, {"SendWidgetKey", "valid", "wid", "success"},
		{"GetGadgetSetting", "valid", "gadget", "success"}, {"SendWidgetKey", "denied", "wid-np", "denied"}}
	var calls strings.Builder
	for i, c := range callList {
		fmt.Fprintf(&calls, `{"op":%q,"variant":%q,"who":%q,"outcome":%q,"request_id":%q}`+"\n", c[0], c[1], c[2], c[3], widgetRequestID(i+1))
	}
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), calls.String())
	gadget := func(rec map[string]any) map[string]any {
		rec["eventSource"] = "gadget.amazonaws.com"
		return rec
	}
	launch := gadget(widgetRecord("LaunchGadget", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN))
	launch["requestParameters"] = map[string]any{"gadgetName": "harness-gadget"}
	launched := gadget(widgetRecord("LaunchGadget", 2, "", "2026-11-20T10:00:01Z", "", ""))
	launched["userIdentity"] = map[string]any{"accountId": widgetAccount, "invokedBy": "gadget.amazonaws.com"}
	send := widgetRecord("SendWidgetKey", 3, widgetRequestID(2), "2026-11-20T10:01:00Z", widgetCID, widgetCIARN)
	send["requestParameters"] = map[string]any{"widgetId": widgetID}
	get := gadget(widgetRecord("GetGadgetSetting", 4, widgetRequestID(3), "2026-11-20T10:02:00Z", widgetCID, widgetCIARN))
	get["requestParameters"] = map[string]any{"maxResults": 5}
	refuse := widgetRecord("SendWidgetKey", 5, widgetRequestID(4), "2026-11-20T10:03:00Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN)
	refuse["errorCode"] = "AccessDenied"
	refuse["errorMessage"] = "User: " + widgetNoARN + " is not authorized to perform: widget:SendWidgetKey because no identity-based policy allows the widget:SendWidgetKey action"
	refuse["requestParameters"] = nil
	for _, rec := range []map[string]any{launch, launched, send, get, refuse} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// The review names the spec's caller of each label of the harness's own and the operations of the harness's
// setup: those calls and their records are left out, the spec is the widget's own (its eventSource, Region and
// account from the widget's first record, though the gadget's comes first), and the call to the gadget's API
// keeps that API as its own.
func TestBuildAPISpecPlacesHarnessCallersSetupAndAnotherAPI(t *testing.T) {
	capture, botocore := widgetCaptureHarness(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil || !strings.Contains(err.Error(), "not placed") {
		t.Fatalf("labels of the harness's own and its setup were placed with nothing reviewed: %v", err)
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.Unresolved, "\n"); !strings.Contains(got, "wid  <-  who") || !strings.Contains(got, "LaunchGadget  <-  operations.csv") {
		t.Fatalf("unresolved: %s", got)
	}
	// The denial's template is approved as it reads once wid-np is the caller without permissions: on the first
	// pass, with the label unplaced, the caller's ARN is templated another way.
	denial := "User: {caller} is not authorized to perform: {action} because no identity-based policy allows the {action} action"
	raw, _ = json.Marshal(APISpecReview{Literals: r.Literals, Messages: append(r.Messages, denial),
		Callers: map[string]string{"wid": "ci", "gadget": "ci", "wid-np": "restricted"},
		Setup:   []string{"LaunchGadget"}})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"LaunchGadget", "harness-gadget", "invokedBy"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q of the setup", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Source != "widget.amazonaws.com" || len(spec.Calls) != 3 || len(spec.Before) != 0 {
		t.Fatalf("spec: %+v", spec)
	}
	for i, want := range []struct{ op, caller, api string }{
		{"SendWidgetKey", "ci", ""}, {"GetGadgetSetting", "ci", "gadget.amazonaws.com"}, {"SendWidgetKey", "restricted", ""},
	} {
		c := spec.Calls[i]
		if c.Op != want.op || c.Caller != want.caller || c.Api != want.api || len(c.After) != 0 {
			t.Errorf("call %d: %+v, want %+v", i, c, want)
		}
	}
	if !spec.Calls[1].ReadOnly || spec.Calls[0].ReadOnly {
		t.Errorf("read only: %v %v", spec.Calls[0].ReadOnly, spec.Calls[1].ReadOnly)
	}
	b := newAPISpecBuilder("widget")
	b.review.Callers = map[string]string{"wid": "ci", "wid-np": "restricted"}
	for who, want := range map[string]string{"wid": "ci", "wid-np": "restricted", "other": "", "admin": "ci", "denied": "restricted"} {
		if got := b.caller(who); got != want {
			t.Errorf("caller(%q) = %q, want %q", who, got, want)
		}
	}
}

// A review decision the builder would apply wrongly without a word is refused before anything is built: a caller
// label mapped to anything but ci or restricted (a misspelt "CI"), and a setup entry that names an operation of
// the service's own API, whose calls and records it would drop.
func TestBuildAPISpecRefusesABadCallerOrSetup(t *testing.T) {
	capture, botocore := widgetCaptureHarness(t)
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"operations":{"SendWidgetKey":{}},"shapes":{}}`)
	dir := t.TempDir()
	out := filepath.Join(dir, "widget.json")
	cfg := &Config{Log: io.Discard}
	for _, c := range []struct {
		review APISpecReview
		want   string
	}{
		{APISpecReview{Callers: map[string]string{"wid": "CI", "wid-np": "restricted"}, Setup: []string{"LaunchGadget"}}, `callers: "wid" is "CI", not ci or restricted`},
		{APISpecReview{Callers: map[string]string{"wid": "ci", "wid-np": "user"}}, `callers: "wid-np" is "user", not ci or restricted`},
		{APISpecReview{Callers: map[string]string{"wid": "ci"}, Setup: []string{"LaunchGadget", "SendWidgetKey"}}, "setup: SendWidgetKey is an operation of widget's own API"},
	} {
		review := filepath.Join(dir, "review.json")
		raw, _ := json.Marshal(c.review)
		put(t, review, string(raw))
		err := cfg.BuildAPISpec(capture, botocore, "widget", review, filepath.Join(dir, "report.json"), out)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("review %+v: %v, want an error naming %q", c.review, err, c.want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("a spec was written: %v", err)
		}
	}
}

// Bedrock logs a model invocation twice on a trail with its data selectors: a management record and a data
// record (eventCategory Data, managementEvent false) under the same requestID. The call keeps the management
// copy and the data copy follows it, naming the call's requestID. The model it invokes is a public id behind its
// type in an ARN (foundation-model/vendor.model-v1:0): approved as a literal, it stays whole in the ARN instead
// of being split at its colon into a bound name "0".
func TestBuildAPISpecKeepsADoubleLoggedDataEventAndAPublicModelARN(t *testing.T) {
	capture, botocore := widgetCapture(t)
	const model = "vendor.model-v1:0"
	modelARN := "arn:aws:widget:eu-west-1::foundation-widget/" + model
	invoke := func(n int, data bool) map[string]any {
		rec := widgetRecord("InvokeWidget", n, widgetRequestID(11), "2026-11-20T10:03:00Z", widgetCID, widgetCIARN)
		rec["requestParameters"] = map[string]any{"modelId": model, "modelArn": modelARN}
		if data {
			rec["eventCategory"], rec["managementEvent"] = "Data", false
		} else {
			rec["eventCategory"], rec["managementEvent"] = "Management", true
		}
		return rec
	}
	for _, rec := range []map[string]any{invoke(11, false), invoke(12, true)} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	add(t, filepath.Join(capture, "operations.csv"), "InvokeWidget,yes,true,yes\n")
	add(t, filepath.Join(capture, "raw", "calls.jsonl"), fmt.Sprintf(`{"op":"InvokeWidget","variant":"","who":"admin","outcome":"success","request_id":%q}`+"\n", widgetRequestID(11)))
	add(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), fmt.Sprintf(widgetRequestID(11)+",InvokeWidget,admin,,yes,2,%s|%s\n", widgetEventID(11), widgetEventID(12)))
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", "", report, out); err == nil {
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
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	raw, _ = json.Marshal(APISpecReview{Literals: append(r.Literals, model), Text: text, Messages: r.Messages, Numbers: r.Numbers})
	put(t, review, string(raw))
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"arn:aws:widget:{region}::foundation-widget/`+model+`"`)) {
		t.Fatalf("the model's ARN is not kept whole: %s", raw)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range spec.Names {
		if n.Type == "foundation-widget" || n.Key == "modelArn" {
			t.Fatalf("a name was bound of the model's ARN: %+v", spec.Names)
		}
	}
	call := spec.Calls[len(spec.Calls)-1]
	if call.Op != "InvokeWidget" || call.Data || len(call.After) != 1 {
		t.Fatalf("the invocation's management record: %+v", call)
	}
	if a := call.After[0]; a.Op != "InvokeWidget" || !a.Data || !reflect.DeepEqual(a.RequestID, apispec.Parts{apispec.Ref("call")}) {
		t.Fatalf("the invocation's data record: %+v", a)
	}
	if spec.Calls[0].Data {
		t.Fatalf("a management call: %+v", spec.Calls[0])
	}
}

// widgetCaptureTwoServices is a run that covers two services, as SNS and SQS are covered together: calls.jsonl
// names the service of each call and its caller by that service (widget), operations.csv prefixes each operation
// with its service (widget:CreateWidget). The other service (gadget) delivers to a widget as itself (userIdentity
// the type AWSService and invokedBy alone), a data event the widget service logs; gadget's own call and the record
// gadget logs on its own are gadget's. The create returns a flat ARN and a child of it, as an SNS topic and its
// subscription (topic:subscription-id).
func widgetCaptureTwoServices(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"), `{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\n"+
		"widget:CreateWidget,yes,false,yes\nwidget:ReceiveWidget,yes,true,yes\ngadget:PublishGadget,yes,false,yes\n")
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), fmt.Sprintf(
		`{"service":"widget","op":"CreateWidget","variant":"","who":"widget","outcome":"success","request_id":%q,"region":"eu-west-1"}`+"\n"+
			`{"service":"gadget","op":"PublishGadget","variant":"","who":"gadget","outcome":"success","request_id":%q,"region":"eu-west-1"}`+"\n"+
			`{"service":"widget","op":"ReceiveWidget","variant":"","who":"widget","outcome":"success","request_id":%q,"region":"eu-west-1"}`+"\n",
		widgetRequestID(1), widgetRequestID(2), widgetRequestID(3)))
	topic := "arn:aws:widget:eu-west-1:" + widgetAccount + ":team1-board"
	create := widgetRecord("CreateWidget", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["responseElements"] = map[string]any{"boardArn": topic, "subscriptionArn": topic + ":0f1e2d3c-4b5a-4968-8778-a1b2c3d4e5f6"}
	publish := widgetRecord("PublishGadget", 2, widgetRequestID(2), "2026-11-20T10:00:01Z", widgetCID, widgetCIARN)
	publish["eventSource"] = "gadget.amazonaws.com"
	own := widgetRecord("ListGadgets", 3, widgetRequestID(4), "2026-11-20T10:00:02Z", widgetCID, widgetCIARN)
	own["eventSource"] = "gadget.amazonaws.com"
	deliver := widgetRecord("DeliverWidget", 4, widgetRequestID(5), "2026-11-20T10:00:03Z", "", "")
	deliver["userIdentity"] = map[string]any{"type": "AWSService", "invokedBy": "gadget.amazonaws.com"}
	deliver["sourceIPAddress"], deliver["userAgent"] = "gadget.amazonaws.com", "gadget.amazonaws.com"
	deliver["eventCategory"], deliver["managementEvent"] = "Data", false
	receive := widgetRecord("ReceiveWidget", 5, widgetRequestID(3), "2026-11-20T10:00:30Z", widgetCID, widgetCIARN)
	receive["eventCategory"], receive["managementEvent"] = "Data", false
	for _, rec := range []map[string]any{create, publish, own, deliver, receive} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// The spec of one service of two keeps that service's calls, operations and records; the other service's
// delivery is a record of the service acting as itself and a data event, as is the receive; a flat ARN's child
// (topic:subscription-id) leaves the parent's name a name, not a type.
func TestBuildAPISpecKeepsOneServiceOfTwo(t *testing.T) {
	capture, botocore := widgetCaptureTwoServices(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	put(t, review, `{}`)
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		raw, _ := os.ReadFile(report)
		t.Fatalf("%v\n%s", err, raw)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"PublishGadget", "ListGadgets", "team1-board", widgetAccount} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.Operations, map[string]apispec.Op{"CreateWidget": {Logged: "yes"}, "ReceiveWidget": {ReadOnly: true, Logged: "yes"}}) || len(spec.Calls) != 2 {
		t.Fatalf("operations %+v, %d calls", spec.Operations, len(spec.Calls))
	}
	create, receive := spec.Calls[0], spec.Calls[1]
	if create.Caller != "ci" || create.Data || len(create.After) != 1 || receive.Caller != "ci" || !receive.Data || len(receive.After) != 0 {
		t.Fatalf("calls: %+v", spec.Calls)
	}
	if d := create.After[0]; d.Op != "DeliverWidget" || d.Identity != apispec.IdentityService || d.Via != "gadget.amazonaws.com" || !d.Data || d.Caller != "" || d.Service != "" {
		t.Errorf("the delivery: %+v", d)
	}
	if len(spec.Names) != 1 {
		t.Errorf("names: %+v", spec.Names)
	}
	// A run that names no service keeps every call, and a label of a service is no caller without one.
	calls := []specRawCall{{Op: "A"}, {Op: "B", Service: "widget"}}
	if own, other, sources := specOwnCalls(calls[:1], []string{"widget"}); len(own) != 1 || len(other) != 0 || len(sources) != 0 {
		t.Errorf("one service: %v %v %v", own, other, sources)
	}
	b := &apiSpecBuilder{service: "widget"}
	for who, want := range map[string]string{"widget": "ci", "dwidget": "restricted", "admin": "ci", "gadget": ""} {
		if got := b.caller(who); got != want {
			t.Errorf("caller(%q) = %q, want %q", who, got, want)
		}
	}
}

// DynamoDB's capture shows forms the earlier services did not: a data event (eventCategory Data and
// managementEvent false), a stream label that is a zone-less time ({time-local}, alone or inside a stream's ARN), a
// 52-character base32hex requestID the engine draws itself, the account's own endpoint as the host, DynamoDB
// Streams' operations listed as streams:<Operation>, and a second denied caller variant.
func TestAPISpecDynamoDBForms(t *testing.T) {
	b := newAPISpecBuilder("dynamodb")
	b.source, b.region, b.account = "dynamodb.amazonaws.com", "eu-west-1", widgetAccount
	b.literals["ddb"], b.literals["stream"], b.literals["at"] = true, true, true
	if got := b.string("latestStreamLabel", "2026-11-20T10:00:00.150"); got != "{time-local}" {
		t.Errorf("a stream label: %v", got)
	}
	if got := b.string("creationDateTime", "2026-11-20T10:00:00.150Z"); got == "{time-local}" {
		t.Errorf("a time with its zone is placed as %v", got)
	}
	if got, ok := b.template("arn", "stream/2026-11-20T10:00:00.150"); !ok || got != "stream/{time-local}" {
		t.Errorf("a stream label inside a string: %q %v", got, ok)
	}
	// A zoned time inside a string keeps the form the earlier specs give it (its date placed alone): the
	// zone-less pattern never cuts it short.
	if got, _ := b.template("message", "at 2026-11-20T10:00:00.150Z"); strings.Contains(got, "time-local") || !strings.Contains(got, "{date}T10:00:00.150Z") {
		t.Errorf("a zoned time inside a string: %q", got)
	}
	rid := strings.Repeat("0123456789ABCDEFGHIJKLMNOPQRSTUV", 2)[:52]
	if got := b.requestID(map[string]any{"requestID": rid}, ""); got != nil {
		t.Errorf("DynamoDB's own requestID: %v", got)
	}
	for _, tc := range []struct {
		rec  map[string]any
		want bool
	}{
		{map[string]any{"eventCategory": "Data", "managementEvent": false}, true},
		{map[string]any{"eventCategory": "Management", "managementEvent": true}, false},
		{map[string]any{"eventCategory": "Data"}, false},
	} {
		if got := dataEvent(tc.rec); got != tc.want {
			t.Errorf("dataEvent(%v) = %v", tc.rec, got)
		}
	}
	host := widgetAccount + ".ddb.eu-west-1.amazonaws.com"
	rec := map[string]any{"eventSource": "dynamodb.amazonaws.com", "awsRegion": "eu-west-1", "tlsDetails": widgetTLS(host)}
	if got := b.tlsHost(rec); got != "{account}.ddb.{region}.amazonaws.com" {
		t.Errorf("the account's endpoint: %q", got)
	}
	rec["tlsDetails"] = widgetTLS("dynamodb.eu-west-1.amazonaws.com")
	if got := b.tlsHost(rec); got != "" {
		t.Errorf("the service's own endpoint: %q", got)
	}
	if specCaller("denied-streams") != "restricted" || specCaller("denied") != "restricted" {
		t.Error("a denied caller variant is not the restricted role")
	}
	ops := filepath.Join(t.TempDir(), "operations.csv")
	put(t, ops, "operation,called,read_only,cloudtrail_logged\nCreateTable,yes,false,yes\nstreams:GetRecords,yes,true,yes\n")
	got, _, err := readSpecOps(ops, "dynamodb")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["GetRecords"]; !ok || len(got) != 2 {
		t.Errorf("operations: %+v", got)
	}
}

// Two models of one service name a shape alike (Labels: a structure in one, a map in the other): loaded together,
// each operation reads its members in its own model, and an operation two models have is refused.
func TestAPISpecModelsOfAServiceWhoseAPIIsSeveral(t *testing.T) {
	botocore := t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"operations":{"TagWidget":{"input":{"shape":"TagWidgetRequest"}}},`+
			`"shapes":{"TagWidgetRequest":{"type":"structure","members":{"labels":{"shape":"Labels"}}},"Labels":{"type":"structure","members":{"team":{"shape":"Name"}}},"Name":{"type":"string","enum":["WIDGET_TEAM"]}}}`)
	gzput(t, filepath.Join(botocore, "gadget", "2026-11-01", "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"gadget","signingName":"gadget-auth"},"operations":{"TagGadget":{"input":{"shape":"TagGadgetRequest"}}},`+
			`"shapes":{"TagGadgetRequest":{"type":"structure","members":{"labels":{"shape":"Labels"}}},"Labels":{"type":"map","key":{"shape":"Name"},"value":{"shape":"Name"}},"Name":{"type":"string"}}}`)
	b := newAPISpecBuilder("widgetsuite")
	model, err := b.loadModels(botocore, []string{"widget", "gadget"})
	if err != nil || model != "widget/"+widgetModel+" gadget/2026-11-01" {
		t.Fatalf("model %q, %v", model, err)
	}
	widget, _ := b.model.member(b.model.cursor("TagWidget", "requestParameters"), "labels")
	gadget, _ := b.model.member(b.model.cursor("TagGadget", "requestParameters"), "labels")
	if b.model.isMap(widget) || !b.model.isMap(gadget) || b.model.entry(gadget) != "gadget#Name" {
		t.Fatalf("labels: widget %q (map %v), gadget %q (map %v)", widget, b.model.isMap(widget), gadget, b.model.isMap(gadget))
	}
	if !b.enum["WIDGET_TEAM"] || !b.structural["gadget"] || !b.structural["gadget-auth"] {
		t.Fatalf("enum %v, structural %v", b.enum, b.structural)
	}
	if _, err := newAPISpecBuilder("widgetsuite").loadModels(botocore, []string{"widget", "widget"}); err == nil {
		t.Fatal("two models with one operation loaded")
	}
	// One model of the service's own name keeps its shapes' names and is the model the spec names.
	one := newAPISpecBuilder("widget")
	if model, err := one.loadModels(botocore, []string{"widget"}); err != nil || model != "widget/"+widgetModel || one.model.cursor("TagWidget", "requestParameters") != "TagWidgetRequest" {
		t.Fatalf("one model: %q, %v", model, err)
	}
}

// A service whose API is several logs its calls under several eventSources (IAM Identity Center: sso,
// identitystore): the build names the spec's own, and a call whose record names another carries it as its api,
// its denial's {action} naming that API. A response that names the caller's principalId (who created a group) names
// the caller ({caller-id}); a directory's id (d- and ten hex digits) and a revision of digits alone are ids, and
// a UUID behind a type prefix (tti-) is no name: its UUID is an id, the prefix a reviewed constant.
func TestBuildAPISpecOfAServiceWhoseAPIIsSeveral(t *testing.T) {
	capture, botocore := widgetCapture(t)
	gzput(t, filepath.Join(botocore, "gadget", "2026-11-01", "service-2.json.gz"), `{"metadata":{"endpointPrefix":"gadget","signingName":"gadget"},"shapes":{}}`)
	add(t, filepath.Join(capture, "operations.csv"), "CreateGadget,yes,false,yes\n")
	add(t, filepath.Join(capture, "raw", "calls.jsonl"), fmt.Sprintf(`{"op":"CreateGadget","variant":"valid","who":"admin","outcome":"success","request_id":%q}`+"\n"+
		`{"op":"CreateGadget","variant":"denied","who":"denied","outcome":"denied","request_id":%q}`+"\n", widgetRequestID(31), widgetRequestID(32)))
	add(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), fmt.Sprintf(widgetRequestID(31)+",CreateGadget,admin,,yes,1,%s\n"+
		widgetRequestID(32)+",CreateGadget,denied,denied,yes,1,%s\n", widgetEventID(31), widgetEventID(32)))
	const (
		store   = "d-90670a1b2c"
		issuer  = "tti-0428d478-00f0-703d-69f0-73ba14f7821f"
		gadgetM = "User: " + widgetNoARN + " is not authorized to perform: gadget:CreateGadget"
	)
	create := widgetRecord("CreateGadget", 31, widgetRequestID(31), "2026-11-20T10:05:00Z", widgetCID, widgetCIARN)
	create["eventSource"] = "gadget.amazonaws.com"
	create["requestParameters"] = map[string]any{"storeId": store, "issuerId": issuer}
	create["responseElements"] = map[string]any{"createdBy": widgetCID, "revision": "1763932800000"}
	refuse := widgetRecord("CreateGadget", 32, widgetRequestID(32), "2026-11-20T10:06:00Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN)
	refuse["eventSource"], refuse["errorCode"], refuse["errorMessage"] = "gadget.amazonaws.com", "AccessDenied", gadgetM
	for _, rec := range []map[string]any{create, refuse} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	dir := t.TempDir()
	in := APISpecInput{Capture: capture, Botocore: botocore, Service: "widgetsuite", Models: []string{"widget", "gadget"}, Source: "widget.amazonaws.com",
		Report: filepath.Join(dir, "report.json"), Out: filepath.Join(dir, "widgetsuite.json")}
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpecFrom(in); err == nil {
		t.Fatal("the first pass wrote a spec with nothing reviewed")
	}
	raw, err := os.ReadFile(in.Report)
	if err != nil {
		t.Fatal(err)
	}
	var r APISpecReport
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	raw, _ = json.Marshal(APISpecReview{Literals: append(r.Literals, "tti"), Text: text, Messages: r.Messages, Numbers: r.Numbers})
	in.Review = filepath.Join(dir, "review.json")
	put(t, in.Review, string(raw))
	if err := cfg.BuildAPISpecFrom(in); err != nil {
		t.Fatal(err)
	}
	if raw, err = os.ReadFile(in.Out); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{store, issuer, widgetCID, "1763932800000"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Service != "widgetsuite" || spec.Source != "widget.amazonaws.com" || spec.Model != "widget/"+widgetModel+" gadget/2026-11-01" || len(spec.Calls) != 5 {
		t.Fatalf("spec: %+v", spec)
	}
	made, denied := spec.Calls[3], spec.Calls[4]
	ids := map[string]apispec.ID{}
	for _, ref := range apispec.Refs([]any{made.Params, made.Response}) {
		if apispec.RefKind(ref) == "i" {
			ids[string(ref)] = spec.IDs[string(ref)]
		}
	}
	if made.Op != "CreateGadget" || made.Api != "gadget.amazonaws.com" || spec.Calls[0].Api != "" || !reflect.DeepEqual(made.Response.(map[string]any)["createdBy"], apispec.Parts{apispec.Ref("caller-id")}) ||
		!reflect.DeepEqual(slices.SortedFunc(maps.Values(ids), func(x, y apispec.ID) int { return strings.Compare(x.Prefix+x.Kind, y.Prefix+y.Kind) }),
			[]apispec.ID{{Prefix: "d-", Kind: "hex", N: 10}, {Kind: "digits", N: 13}, {Kind: "uuid"}}) || len(spec.Names) != 1 {
		t.Fatalf("CreateGadget: %+v, ids %v", made, ids)
	}
	if denied.Api != "gadget.amazonaws.com" || !reflect.DeepEqual(denied.Message, apispec.Parts{"User: ", apispec.Ref("caller"), " is not authorized to perform: ", apispec.Ref("action")}) {
		t.Fatalf("the denial: %+v", denied)
	}
	// A source no call's record names is refused.
	in.Source = "nothing.amazonaws.com"
	if err := cfg.BuildAPISpecFrom(in); err == nil || !strings.Contains(err.Error(), "nothing.amazonaws.com") {
		t.Fatalf("a source no call names: %v", err)
	}
}

// widgetCaptureSelf is a run whose service acts as itself and through its service-linked role on other services'
// APIs, as AWS Config does: it assumes the role the caller gave it in STS (userIdentity type AWSService), and its
// service-linked role creates a stack in CloudFormation. The harness switches to the role without permissions
// with an AssumeRole of its own, which no call lists.
func widgetCaptureSelf(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nPutWidget,yes,false,yes\nDeleteWidget,yes,false,yes\n")
	put(t, filepath.Join(capture, "raw", "calls.jsonl"),
		fmt.Sprintf(`{"op":"PutWidget","variant":"valid","who":"admin","outcome":"","request_id":%q}`+"\n"+
			`{"op":"DeleteWidget","variant":"valid","who":"denied","outcome":"AccessDenied","request_id":%q}`+"\n", widgetRequestID(1), widgetRequestID(2)))
	const ciRole, deniedRole = "arn:aws:iam::" + widgetAccount + ":role/ci-oidc", "arn:aws:iam::" + widgetAccount + ":role/widget-smoke-denied"
	withIssuer := func(rec map[string]any, principal, arn string) map[string]any {
		rec["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
			"sessionIssuer": map[string]any{"type": "Role", "principalId": principal, "accountId": widgetAccount, "userName": arn[strings.LastIndex(arn, "/")+1:], "arn": arn},
			"attributes":    map[string]any{"creationDate": "2026-11-20T09:58:00Z", "mfaAuthenticated": "false"}}
		return rec
	}
	put1 := withIssuer(widgetRecord("PutWidget", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN), "ROLEPRINCIPAL00001", ciRole)
	put1["requestParameters"] = map[string]any{"widgetName": widgetName}
	self := widgetRecord("AssumeRole", 21, widgetRequestID(21), "2026-11-20T10:00:02Z", "", "")
	self["userIdentity"] = map[string]any{"type": "AWSService", "invokedBy": "widget.amazonaws.com"}
	self["eventSource"], self["readOnly"] = "sts.amazonaws.com", true
	self["sourceIPAddress"], self["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	const stackSessionARN = "arn:aws:sts::" + widgetAccount + ":assumed-role/" + widgetSLR + "/WidgetWorkflow"
	const stackRoleARN = "arn:aws:iam::" + widgetAccount + ":role/aws-service-role/widget.amazonaws.com/" + widgetSLR
	self["requestParameters"] = map[string]any{"roleArn": stackRoleARN, "roleSessionName": "WidgetWorkflow"}
	self["responseElements"] = map[string]any{"assumedRoleUser": map[string]any{"arn": stackSessionARN}}
	stack := withIssuer(widgetRecord("CreateStack", 22, widgetRequestID(22), "2026-11-20T10:00:03Z", widgetSLRID+":WidgetWorkflow",
		stackSessionARN), widgetSLRID, stackRoleARN)
	stack["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
	stack["eventSource"] = "cloudformation.amazonaws.com"
	stack["sourceIPAddress"], stack["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	switchRole := withIssuer(widgetRecord("AssumeRole", 23, widgetRequestID(23), "2026-11-20T10:00:30Z", widgetCID, widgetCIARN), "ROLEPRINCIPAL00001", ciRole)
	switchRole["eventSource"] = "sts.amazonaws.com"
	switchRole["requestParameters"] = map[string]any{"roleArn": deniedRole, "roleSessionName": "RestrictedCheck"}
	denied := withIssuer(widgetRecord("DeleteWidget", 2, widgetRequestID(2), "2026-11-20T10:01:00Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN), "ROLEPRINCIPAL00002", deniedRole)
	denied["errorCode"] = "AccessDenied"
	for _, rec := range []map[string]any{put1, self, stack, switchRole, denied} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// A service calling as itself is the identity "service" under its name (via) on the other service's API; its
// service-linked role's call to another service's API names that API; the harness's own switch into the role
// without permissions is left to the run, which assumes its callers' roles itself.
func TestBuildAPISpecPlacesAServiceAsItselfAndItsRoleOnAnotherAPI(t *testing.T) {
	capture, botocore := widgetCaptureSelf(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	approved := APISpecReview{Literals: []string{widgetSLR, "WidgetWorkflow", "RestrictedCheck", "ci-oidc", "role", "ci", "oidc", "aws", "service", "widget", "amazonaws", "com"}}
	var r APISpecReport
	var err error
	for range 3 {
		raw, _ := json.Marshal(approved)
		put(t, review, string(raw))
		if err = cfg.BuildAPISpec(capture, botocore, "widget", review, report, out); err == nil {
			break
		}
		raw, _ = os.ReadFile(report)
		if decodeErr := json.Unmarshal(raw, &r); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		approved.Messages = r.Messages
	}
	if err != nil {
		t.Fatalf("%v; unplaced: %q", err, r.Unresolved)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Calls) != 2 || len(spec.Calls[0].After) != 2 || len(spec.Calls[1].After) != 0 {
		t.Fatalf("calls %+v", spec.Calls)
	}
	self, stack := spec.Calls[0].After[0], spec.Calls[0].After[1]
	if self.Op != "AssumeRole" || self.Identity != apispec.IdentityService || self.Via != "widget.amazonaws.com" || self.Api != "sts.amazonaws.com" ||
		self.Service != "" || self.Caller != "" || !self.ReadOnly {
		t.Errorf("the service assuming a role as itself: %+v", self)
	}
	wantResponse := map[string]any{"assumedRoleUser": map[string]any{"arn": apispec.Parts{"arn:aws:sts::", apispec.Ref("account"), ":assumed-role/" + widgetSLR + "/WidgetWorkflow"}}}
	if !reflect.DeepEqual(self.Response, wantResponse) {
		t.Errorf("the service's assumed role response: got %v, want %v", self.Response, wantResponse)
	}
	if stack.Op != "CreateStack" || stack.Service != "widget.amazonaws.com" || stack.Api != "cloudformation.amazonaws.com" || stack.Via != "" {
		t.Errorf("the service-linked role's stack: %+v", stack)
	}
	if !reflect.DeepEqual(spec.Services["widget.amazonaws.com"], apispec.Service{Role: widgetSLR, Session: "WidgetWorkflow"}) {
		t.Errorf("services %+v", spec.Services)
	}
}

// EKS logs a time as a JSON number of seconds with its milliseconds as the fraction, in exponent form
// ({epoch-s-exp}), only under a member that says when; and a cluster's OIDC id is 32 upper-case hex digits (id kind HEX).
func TestAPISpecEpochSecondsAndUpperHex(t *testing.T) {
	b := newAPISpecBuilder("widget")
	for key, want := range map[string]any{"createdAt": "{epoch-s-exp}", "activationExpiry": "{epoch-s-exp}"} {
		if got := b.shape("", key, json.Number("1.79773480825E9")); got != want {
			t.Errorf("%s: %v", key, got)
		}
	}
	if got := b.shape("", "size", json.Number("1.79773480825E9")); got == "{epoch-s-exp}" {
		t.Errorf("a number under a member that says no time is a time: %v", got)
	}
	if got, ok := wholeID("0123456789ABCDEF0123456789ABCDEF"); !ok || got != (apiSpecID{Kind: "HEX", N: 32}) {
		t.Errorf("upper-case hex: %+v, %v", got, ok)
	}
}

// A public address left in a spec is the capture's (the harness's own, as a cluster's publicAccessCidrs logs it);
// private, link-local, unspecified and documentation addresses, and a dotted version, are not.
func TestAPISpecPublicAddress(t *testing.T) {
	for s, want := range map[string]string{
		`{"publicAccessCidrs":["198.18.0.1/32"]}`:                           "198.18.0.1",
		`"[\"198.18.0.1/32\"]"`:                                             "198.18.0.1",
		`{"addresses":"10.0.0.2,198.18.0.1"}`:                               "198.18.0.1",
		`{"cidr":"0.0.0.0/0","svc":"172.20.0.0/16","ns":"10.0.0.2"}`:        "",
		`{"a":"203.0.113.10/32","b":"198.51.100.53","c":"169.254.169.253"}`: "",
		`{"v":"1.2.3.4.5","w":"v1.30.0.6"}`:                                 "",
	} {
		if got := publicIPv4(s); got != want {
			t.Errorf("%s: %q, want %q", s, got, want)
		}
	}
	b := newAPISpecBuilder("widget")
	const testIP = "198.18.0.1"
	if err := b.leak(`{"account":"111111111111","publicAccessCidrs":["` + testIP + `/32"]}`); err == nil || !strings.Contains(err.Error(), "public address") {
		t.Errorf("leak: %v", err)
	} else if strings.Contains(err.Error(), testIP) {
		t.Error("leak diagnostic includes the rejected address")
	}
}

// Route 53's ids (a hosted zone's, a change's, a delegation set's) are capitals and digits mixed: id kind upper;
// a word of capitals alone, or digits alone, is no such id.
func TestAPISpecUpperID(t *testing.T) {
	b := newAPISpecBuilder("route53")
	for _, prefix := range []string{"Z", "C", "N"} {
		id := prefix + "0123456789ABCDEFGHJ"
		if _, ok := b.template("id", "/"+id); !ok {
			t.Fatalf("could not bind %s", id)
		}
		if got, want := b.idPat[id], (apiSpecID{Prefix: prefix, Kind: "upper", N: len(id) - 1}); got != want {
			t.Errorf("%s: %+v, want %+v", id, got, want)
		}
	}
	for _, v := range []string{"ABCDEFGHJKLMNOPQRS", "ABCDEFGHJKLMNO12"} {
		if got, ok := idKind(v); ok && got == "upper" {
			t.Errorf("%s is an upper id", v)
		}
	}
}

// A call Route 53 Domains logs a second time under another event name (pushDomain after PushDomain, with the same
// requestID) is the call's own operation in an after step, with the logged name kept.
func TestBuildAPISpecPlacesALowerCaseEventName(t *testing.T) {
	capture, botocore := widgetCaptureWide(t)
	files, _ := filepath.Glob(filepath.Join(capture, "cloudtrail", "ReplicateWidget-*.json"))
	if len(files) != 1 {
		t.Fatalf("replicate records: %q", files)
	}
	raw, _ := os.ReadFile(files[0])
	var again map[string]any
	if err := json.Unmarshal(raw, &again); err != nil {
		t.Fatal(err)
	}
	again["eventName"], again["eventID"], again["eventTime"] = "replicateWidget", widgetEventID(8), "2026-11-20T10:01:01Z"
	raw, _ = json.Marshal(again)
	put(t, filepath.Join(capture, "cloudtrail", "replicateWidget-"+widgetEventID(8)+".json"), string(raw))
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widget.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	raw, _ = json.Marshal(APISpecReview{Literals: []string{widgetSLR, "ON_DEMAND", "on"}, Names: map[string]string{widgetLabel: "context", "re": "context"}})
	put(t, review, string(raw))
	if err := (&Config{Log: io.Discard}).BuildAPISpec(capture, botocore, "widget", review, report, out); err != nil {
		t.Fatalf("%v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if c := spec.Calls[1]; c.Op != "ReplicateWidget" || len(c.After) != 1 || c.After[0].Op != "ReplicateWidget" || c.After[0].Name != "replicateWidget" {
		t.Errorf("the replicate call: %+v", c)
	}
}

// A service's own text in a response that names the caller (GuardDuty's denial in responseElements.message) names
// it as {caller}, before the caller's session name is read: the ARN ends with it.
func TestAPISpecCallerARNInsideAString(t *testing.T) {
	b := newAPISpecBuilder("widget")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.callerARNs[widgetNoARN] = true
	b.callerSessions["coverage"] = true
	for _, w := range []string{"User", "is", "not", "authorized"} {
		b.literals[w] = true
	}
	got, ok := b.template("message", "User: "+widgetNoARN+" is not authorized")
	if !ok || got != "User: {caller} is not authorized" {
		t.Fatalf("got %q, %v", got, ok)
	}
	if got, ok := b.template("message", "is not authorized"); !ok || got != "is not authorized" {
		t.Fatalf("a text naming no caller: %q, %v", got, ok)
	}
}

// An ARN in a path parameter with its colons URL-encoded (Security Hub's) is placed as the ARN it is, and stays
// encoded; a string that only starts like one, or holds another escape, is not read as an ARN.
func TestAPISpecURLEncodedARN(t *testing.T) {
	b := newAPISpecBuilder("widget")
	b.account, b.region = widgetAccount, "eu-west-1"
	b.literals["widget"] = true
	got, _ := b.string("WidgetArn", "arn%3Aaws%3Awidget%3Aeu-west-1%3A"+widgetAccount+"%3Awidget/w1").(string)
	if !strings.HasPrefix(got, "arn%3Aaws%3Awidget%3A{region}%3A{account}%3Awidget/") || strings.Contains(got, ":") {
		t.Fatalf("got %q", got)
	}
	if other := b.string("WidgetArn", "arn%3Aaws%3Awidget%2Fw1"); other != "arn%3Aaws%3Awidget%2Fw1" || len(b.unresolved) == 0 {
		t.Errorf("a string with another escape was placed: %v, %v", other, b.unresolved)
	}
}

// What a VPC capture shows of AWS acting after a call, placed for the run: an AWS service under its own identity
// (userIdentity.type AWSService: invokedBy alone) calling S3 with S3's own form of request id, which the run draws;
// a service-linked role's own code calling without invokedBy from an address of AWS's, in a session named after an
// id (the run writes AWS Internal as its source); a delivery role of the account another service assumes, in a
// session named after the account; and the harness's AssumeRole into the role without permissions, which the run
// makes itself and the spec leaves out. The spec is of a service whose operations are another API's (Models):
// its model is that API's.
func TestBuildAPISpecPlacesAnAWSServiceADirectServiceRoleAndADeliveryRole(t *testing.T) {
	capture, botocore := widgetCapture(t)
	const (
		via      = "delivery.widget.amazonaws.com"
		slr      = "AWSServiceRoleForWidgetConnect"
		slrPath  = "widget-connect.amazonaws.com"
		delivery = "widget-delivery"
		object   = "arn:aws:s3:::" + widgetName + "/results" // an S3 object's ARN would read bucket/key as type/name
	)
	service := widgetRecord("GetBucketAcl", 21, "ABCDEF0123456789", "2026-11-20T10:00:02Z", "", "")
	service["eventSource"], service["userIdentity"] = "s3.amazonaws.com", map[string]any{"type": "AWSService", "invokedBy": via}
	service["sourceIPAddress"], service["userAgent"], service["requestParameters"] = via, via, map[string]any{"acl": "", "bucketName": widgetName}
	service["tlsDetails"] = map[string]any{"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "clientProvidedHostHeader": widgetName + ".s3.amazonaws.com"}
	direct := widgetRecord("DescribeWidgets", 22, widgetRequestID(22), "2026-11-20T10:00:03Z", "AROAEXAMPLE4444444444:ConnectWidgetENI-wid-0123456789abcdef0",
		"arn:aws:sts::"+widgetAccount+":assumed-role/"+slr+"/ConnectWidgetENI-wid-0123456789abcdef0")
	direct["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAEXAMPLE4444444444",
		"arn": "arn:aws:iam::" + widgetAccount + ":role/aws-service-role/" + slrPath + "/" + slr, "accountId": widgetAccount, "userName": slr}}
	direct["sourceIPAddress"], direct["userAgent"], direct["requestParameters"] = "192.0.2.99", "aws-sdk-java/2.0", map[string]any{"widgetName": widgetName, "results": object}
	session := "flow-logging+" + widgetAccount
	logs := widgetRecord("CreateLogStream", 23, widgetRequestID(23), "2026-11-20T10:00:04Z", "AROAEXAMPLE3333333333:"+session,
		"arn:aws:sts::"+widgetAccount+":assumed-role/"+delivery+"/"+session)
	logs["eventSource"] = "logs.amazonaws.com"
	logs["userIdentity"].(map[string]any)["invokedBy"] = via
	logs["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAEXAMPLE3333333333",
		"arn": "arn:aws:iam::" + widgetAccount + ":role/" + delivery, "accountId": widgetAccount, "userName": delivery}}
	logs["sourceIPAddress"], logs["userAgent"] = via, via
	logs["requestParameters"] = map[string]any{"tags": map[string]any{widgetName: widgetName}} // another API's map: its key is a name
	assume := widgetRecord("AssumeRole", 24, widgetRequestID(24), "2026-11-20T10:01:30Z", widgetCID, widgetCIARN)
	assume["eventSource"] = "sts.amazonaws.com"
	assume["requestParameters"] = map[string]any{"roleArn": "arn:aws:iam::" + widgetAccount + ":role/widget-smoke-denied", "roleSessionName": "widget-denied-session"}
	// The harness's setup in another service before the first call: the spec's source is still the calls' own.
	setup := widgetRecord("ListRoles", 25, widgetRequestID(25), "2026-11-20T09:59:58Z", widgetCID, widgetCIARN)
	setup["eventSource"], setup["requestParameters"] = "iam.amazonaws.com", map[string]any{"maxItems": 1}
	// The caller reads an operation of the same API that the spec's list does not hold.
	unlisted := widgetRecord("DescribeGadgets", 26, widgetRequestID(26), "2026-11-20T10:00:06Z", widgetCID, widgetCIARN)
	unlisted["readOnly"] = true
	for _, rec := range []map[string]any{service, direct, logs, assume, setup, unlisted} {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "widgetnet.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	in := APISpecInput{Capture: capture, Botocore: botocore, Service: "widgetnet", Models: []string{"widget"}, Report: report, Out: out}
	if err := cfg.BuildAPISpecFrom(in); err == nil {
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
	text := map[string]string{}
	for _, v := range r.Text {
		text[v] = "a widget of the test suite"
	}
	text[object] = object                                                                                                // reviewed as it is: the widget's name in it is placed
	delete(text, delivery)                                                                                               // the delivery role is a name of the account's, bound as one
	r.Literals = slices.DeleteFunc(r.Literals, func(v string) bool { return strings.HasPrefix(v, "ConnectWidgetENI-") }) // an id inside: drawn, not kept
	raw, _ = json.Marshal(APISpecReview{Literals: append(r.Literals, slr, "ConnectWidgetENI", "flow", "logging"), Text: text, Messages: r.Messages, Numbers: r.Numbers,
		Names: map[string]string{delivery: "delivery role"}, Roles: map[string]string{delivery: via}})
	put(t, review, string(raw))
	in.Review = review
	if err := cfg.BuildAPISpecFrom(in); err != nil {
		t.Fatal(err)
	}
	if raw, err = os.ReadFile(out); err != nil {
		t.Fatal(err)
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Service != "widgetnet" || spec.Model != "widget/"+widgetModel || spec.Source != "widget.amazonaws.com" {
		t.Fatalf("service %q, model %q, source %q", spec.Service, spec.Model, spec.Source)
	}
	steps := map[string]apispec.Step{} // by operation, and the service-linked role's by its service
	for _, c := range spec.Calls {
		for _, a := range c.After {
			if a.Service == slrPath {
				steps[slrPath] = a
			} else {
				steps[a.Op] = a
			}
		}
	}
	if len(spec.Before) == 0 || spec.Before[0].Op != "ListRoles" || spec.Before[0].Api != "iam.amazonaws.com" {
		t.Errorf("the harness's setup before the first call: %+v", spec.Before)
	}
	if a := steps["DescribeGadgets"]; a.Api != "widget.amazonaws.com" || !a.ReadOnly {
		t.Errorf("the caller's read of an operation the spec does not list: %+v", a)
	}
	if _, kept := steps["AssumeRole"]; kept {
		t.Error("the harness's AssumeRole into the role without permissions is in the spec")
	}
	if !regexp.MustCompile(`"arn:aws:s3:::\{r[0-9]+\}/results"`).Match(raw) || strings.Contains(string(raw), widgetName) {
		t.Error("the reviewed S3 object ARN, or a map key of another API's record, is not placed with the widget's name in it")
	}
	if a := steps["GetBucketAcl"]; a.Identity != "service" || a.Via != via || a.Api != "s3.amazonaws.com" || a.Service != "" || a.RequestID != nil || a.Host != nil {
		t.Errorf("an AWS service under its own identity: %+v", a)
	}
	a := steps[slrPath]
	if a.Op != "DescribeWidgets" || a.Service != slrPath || a.Source != apispec.AWSInternal || a.Via != "" {
		t.Errorf("a service-linked role's own code: %+v", a)
	}
	if s := spec.Services[slrPath]; s.Role != slr || !regexp.MustCompile(`^ConnectWidgetENI-\{i[0-9]+\}$`).MatchString(s.Session) || s.AssumedBy != "" {
		t.Errorf("the service-linked role: %+v", s)
	}
	if a := steps["CreateLogStream"]; a.Service != "logs.amazonaws.com" || a.Via != via {
		t.Errorf("the delivery role's record: %+v", a)
	}
	if s := spec.Services["logs.amazonaws.com"]; s.AssumedBy != via || s.Session != "flow-logging+{account}" {
		t.Errorf("the delivery role: %+v", s)
	}
}

// A caller's session names the caller where a response names it (a launch template's createdBy), unless an
// AssumeRole of the run returned it as a service-linked role's session: that response names the session the
// AssumeRole made (EC2 Instance Connect's CreateCustomerENI-<endpoint>).
func TestAPISpecAnAssumedSessionIsNoCaller(t *testing.T) {
	arn := "arn:aws:sts::" + widgetAccount + ":assumed-role/AWSServiceRoleForWidgetConnect/ConnectWidgetENI"
	b := newAPISpecBuilder("widget")
	b.callerARNs[arn] = true
	if v := b.string("arn", arn); v != "{caller}" {
		t.Errorf("a caller's session: %v", v)
	}
	b.assumed[arn] = true
	if v := b.string("arn", arn); v == "{caller}" {
		t.Error("the session an AssumeRole returned is placed as the caller")
	}
	// The principalId of a caller's session names the caller where a member says who requested a resource (an
	// EC2 Instance Connect Endpoint's network interface in VPC's run: requesterId).
	const id = "AROAEXAMPLE:widget-session"
	b.callerIDs[id] = true
	if v := b.string("requesterId", id); v != "{caller-id}" {
		t.Errorf("a network interface's requester: %v", v)
	}
}

// The harness of the later captures labels its role without permissions noperm; the leak check refuses an address
// of the internet and keeps a private, unspecified or documentation one.
func TestAPISpecNopermCallerAndRoutableAddresses(t *testing.T) {
	if specCaller("noperm") != "restricted" || specCaller("denied") != "restricted" {
		t.Error("the role without permissions")
	}
	b := newAPISpecBuilder("widget")
	if err := b.leak(`{"publicIp":"203.0.113.10","cidr":"10.250.0.0/16","any":"0.0.0.0/0","v6":"2001:db8:1234:1a00::/56"}`); err != nil {
		t.Errorf("an address no network routes: %v", err)
	}
	for _, s := range []string{`{"publicIp":"9.9.9.9"}`, `{"ipv6CidrBlock":"2600:1f18:aaaa:bb00::/56"}`} {
		if err := b.leak(s); err == nil || !strings.Contains(err.Error(), "address") { // a public IPv4 one, or another a network routes
			t.Errorf("leak(%s) = %v", s, err)
		}
	}
	if arnPartition("not an arn") != "" || arnPartition("arn:aws-cn:iam::1:role/x") != "arn:aws-cn" {
		t.Error("arnPartition")
	}
}

// An ARN whose resource ends in a revision (a task definition's family:2) or a counter (/0) names the resource
// before it: the number is no name.
func TestAPISpecARNRevisionIsNoName(t *testing.T) {
	for arn, want := range map[string][2]string{
		"arn:aws:ecs:eu-west-1:" + widgetAccount + ":task-definition/widget-family:2":                  {"widget-family", "task-definition"},
		"arn:aws:ecs:eu-west-1:" + widgetAccount + ":daemon-deployment/widget-cluster/widget-daemon/0": {"widget-daemon", "daemon-deployment"},
		"arn:aws:ecs:eu-west-1:" + widgetAccount + ":cluster/widget-cluster":                           {"widget-cluster", "cluster"},
	} {
		if tail, typ, ok := specARNTail(arn); !ok || tail != want[0] || typ != want[1] {
			t.Errorf("%s: %q %q %v", arn, tail, typ, ok)
		}
	}
}

// A long base64 run percent-encoded in a URL's query (the cell number of the data channel ECS opens for a task)
// is the same id as the run it decodes to, and is placed as plain base64.
func TestAPISpecPercentEncodedB64Run(t *testing.T) {
	b := newAPISpecBuilder("widget")
	const run = "AAEAAVSkDOVviXUdqzIzA8kapFBNB8D7JurspAKnWrxv5YZK/ey/tO/NSehIcHDt2OC8"
	enc := strings.ReplaceAll(run, "/", "%2F")
	plain := b.replaceB64Runs("wss://x/v1?cell-number="+run+"&role=p", "streamUrl")
	encoded := b.replaceB64Runs("wss://x/v1?cell-number="+enc+"&role=p", "streamUrl")
	if plain != "wss://x/v1?cell-number=\x00{i1}\x00&role=p" || encoded != plain || b.idPat[run] != (apiSpecID{Kind: "b64", N: len(run)}) {
		t.Errorf("plain %q, encoded %q, %+v", plain, encoded, b.idPat)
	}
}

// A reviewed text kept as captured has its long hex and digit ids drawn (ECS's events naming a deployment's
// number and a task's id), and they are no tokens elsewhere; a word of twelve characters stays text.
func TestAPISpecKeptTextIDs(t *testing.T) {
	const task, deployment = "d365eac0d2fb40d2abd5eeb9d625b4d6", "1111111111118591676"
	text := "(deployment ecs-svc/" + deployment + ") has started (task " + task + ") aaaaaaaaaaaa."
	b := newAPISpecBuilder("widget")
	b.review.Text = map[string]string{text: text, "captured": "made up 0123456789abcdef0123456789abcdef"}
	for captured, r := range b.review.Text {
		for _, w := range specWord.FindAllString(r, -1) {
			if _, isID := b.keptTextID(captured, r, w); !isID {
				b.textWords[w] = true
			}
		}
	}
	got := strings.ReplaceAll(b.placement(text), "\x00", "")
	if got != "(deployment ecs-svc/{i1}) has started (task {i2}) aaaaaaaaaaaa." || b.textWords[task] || b.textWords[deployment] ||
		!b.textWords["aaaaaaaaaaaa"] || b.idPat[deployment] != (apiSpecID{Kind: "digits", N: 19}) {
		t.Errorf("placement %q, tokens %v", got, b.textWords)
	}
	if got := b.placement("made up 0123456789abcdef0123456789abcdef"); got != "made up 0123456789abcdef0123456789abcdef" { // the reviewer's own text
		t.Errorf("a replacement that is not the captured text: %q", got)
	}
}

// The session of ECS's check of a task's role is a UUID behind the text that names it: the UUID is drawn, the
// prefix a literal of the review.
func TestAPISpecRoleCheckerSession(t *testing.T) {
	b := newAPISpecBuilder("widget")
	b.literals["ECSIAMRoleChecker"] = true
	if got := b.string("roleSessionName", "ECSIAMRoleChecker-1a309f74-27e5-4bb2-a465-72c0adaba3c9"); got != "ECSIAMRoleChecker-{i1}" || len(b.unresolved) != 0 {
		t.Errorf("got %v, unresolved %v", got, b.unresolved)
	}
}

// The two roles ECS assumes for a task both read SSM: each stands under the key the review gives it (the service
// and the role's what) with SSM as its source, the task as its scope and its session; the execution role on a
// second task is the same role in another session, and a record over the task's data channel (the scope alone)
// stands under the role the task's address names.
func TestAPISpecPlacesATasksRoles(t *testing.T) {
	b := newAPISpecBuilder("ecs")
	b.account, b.region, b.source = widgetAccount, "eu-west-1", "ecs.amazonaws.com"
	b.review.Roles = map[string]string{"widget-exec": "ecs.amazonaws.com/task-execution-role", "widget-task": "ecs.amazonaws.com/task-role"}
	rec := func(role, taskID, ip string) map[string]any {
		rid := "AROAEXAMPLE" + strings.ToUpper(role[7:]) + "00001"
		return map[string]any{"eventSource": "ssm.amazonaws.com", "eventName": "GetParameters", "sourceIPAddress": ip, "userAgent": "aws-sdk-js",
			"userIdentity": map[string]any{"type": "AssumedRole", "principalId": rid + ":" + taskID,
				"arn": "arn:aws:sts::" + widgetAccount + ":assumed-role/" + role + "/" + taskID,
				"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "principalId": rid, "userName": role,
					"arn": "arn:aws:iam::" + widgetAccount + ":role/" + role}},
				"inScopeOf": map[string]any{"issuerType": "AWS::ECS::Task",
					"credentialsIssuedTo": "arn:aws:ecs:eu-west-1:" + widgetAccount + ":task/widget-cluster/" + taskID}}}
	}
	const task1, task2 = "d365eac0d2fb40d2abd5eeb9d625b4d6", "0b40e851da7d4bc6879d98b23d8583c6"
	for _, w := range []string{"AWS::ECS::Task", "task", "widget", "cluster"} {
		b.literals[w] = true
	}
	for i, r := range []map[string]any{rec("widget-exec", task1, "10.0.0.1"), rec("widget-task", task1, "10.0.0.1"), rec("widget-exec", task2, "10.0.0.2")} {
		a := specAfter{Op: "GetParameters"}
		a.Service = b.placeFunction(r, &a)
		if i == 2 && a.session == b.functions["ecs.amazonaws.com/task-execution-role"].Session {
			t.Errorf("the second task's record keeps the first task's session %q", a.session)
		}
		b.before = append(b.before, a)
	}
	scope := specAfter{Op: "OpenDataChannel"}
	b.placeScope(map[string]any{"eventSource": "ssm.amazonaws.com", "sourceIPAddress": "10.0.0.1", "userAgent": "ssm.amazonaws.com"}, &scope)
	b.before = append(b.before, scope)
	b.placeServices(nil)
	exec, role := b.services["ecs.amazonaws.com/task-execution-role"], b.services["ecs.amazonaws.com/task-role"]
	if len(b.unresolved) != 0 || exec.AssumedBy != "ecs.amazonaws.com" || exec.Source != "ssm.amazonaws.com" || exec.InScopeOf == "" ||
		role.Source != "ssm.amazonaws.com" || role.InScopeOf != exec.InScopeOf || exec.Role == role.Role {
		t.Fatalf("unresolved %v, services %+v", b.unresolved, b.services)
	}
	want := []string{"ecs.amazonaws.com/task-execution-role", "ecs.amazonaws.com/task-role", "ecs.amazonaws.com/task-execution-role", "ecs.amazonaws.com/task-role"}
	for i, a := range b.before {
		if a.Service != want[i] {
			t.Errorf("record %d stands under %q, want %q", i, a.Service, want[i])
		}
	}
}

// The credentials an AssumeRole returns expire a lifetime after the record: an expiration 900 seconds to 36 hours
// after the record's own time, in whole seconds, is {time+N}; any other time, or a time under another member, is
// a moment the run draws.
func TestAPISpecCredentialsExpiration(t *testing.T) {
	b := newAPISpecBuilder("ecs")
	if got := b.shape("", "expiration", "2026-11-20T10:15:00Z"); got != "{time}" {
		t.Errorf("an expiration with no record's time: %v", got)
	}
	at, _ := time.Parse(time.RFC3339, "2026-11-20T10:00:00Z")
	b.now = float64(at.Unix())
	for v, want := range map[string]string{
		"2026-11-20T10:15:00Z": "{time+900}", "2026-11-20T16:00:00Z": "{time+21600}", "2026-11-20T10:00:00Z": "{time}",
		"2026-11-20T10:10:00Z": "{time}", "2026-11-22T10:00:00Z": "{time}", "2026-11-20T10:15:00.5Z": "{time}",
	} {
		if got := b.shape("", "expiration", v); got != want {
			t.Errorf("expiration %s: %v, want %s", v, got, want)
		}
	}
	if got := b.shape("", "uploadDate", "2026-11-20T10:15:00Z"); got != "{time}" {
		t.Errorf("another member: %v", got)
	}
}

// An STS session a caller asked for must expire the lifetime it asked for after its record (durationSeconds, else
// the API's default): otherwise the expiration would be placed as {time}, credentials that expired as they were
// issued, and the build fails. A service's own AssumeRole and a failed call are not held to it.
func TestAPISpecSTSSessionLifetime(t *testing.T) {
	rec := func(op, exp string, params map[string]any, ident string) map[string]any {
		return map[string]any{"eventSource": "sts.amazonaws.com", "eventName": op, "eventTime": "2026-11-20T10:00:00Z",
			"userIdentity": map[string]any{"type": ident}, "requestParameters": params,
			"responseElements": map[string]any{"credentials": map[string]any{"expiration": exp}}}
	}
	for _, c := range []struct {
		r    map[string]any
		fail bool
	}{
		{rec("AssumeRole", "2026-11-20T10:15:00Z", map[string]any{"durationSeconds": json.Number("900")}, "AssumedRole"), false},
		{rec("AssumeRole", "2026-11-20T11:00:00Z", map[string]any{}, "AssumedRole"), false},
		{rec("GetSessionToken", "2026-11-20T22:00:00Z", nil, "IAMUser"), false},
		{rec("GetFederationToken", "2026-11-20T10:30:00Z", map[string]any{"durationSeconds": json.Number("1800")}, "IAMUser"), false},
		{rec("AssumeRole", "2026-11-20T16:00:00Z", map[string]any{}, "AWSService"), false},
		{rec("AssumeRole", "2026-11-20T10:00:00Z", map[string]any{"durationSeconds": json.Number("900")}, "AssumedRole"), true},
		{rec("GetSessionToken", "2026-11-20T11:00:00Z", nil, "IAMUser"), true},
	} {
		b := newAPISpecBuilder("sts")
		b.checkSession(c.r)
		if failed := len(b.unresolved) > 0; failed != c.fail {
			t.Errorf("%s expiring %v: failed %v, want %v", c.r["eventName"], c.r["responseElements"], failed, c.fail)
		}
	}
}
