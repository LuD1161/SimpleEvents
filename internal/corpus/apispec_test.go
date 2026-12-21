package corpus

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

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
	create["responseElements"] = map[string]any{"widgetArn": widgetARN, "widgetId": widgetID, "auditId": widgetAuditID, "createdAt": "2026-11-20T10:00:01Z", "lastModifiedTime": 1763932800}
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
			"createdAt": apispec.Parts{apispec.Ref("time")}, "lastModifiedTime": int64(1763932800)}) ||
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
	for who, want := range map[string]string{"admin": "ci", "admin-usw2": "ci", "denied": "restricted", "actor": "user", "nobody": ""} {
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
	if got := b.message("The integration ["+id+"] could not be found in the current AWS Region.", "ci", "DescribeIntegrations"); got != template ||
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
	if got := b.message("You are not authorized to perform this operation. Encoded authorization failure message: "+blob, "ci", "DeleteKeyPair"); got != template ||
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

// The ids of ECS: a service deployment's (twenty-one characters of the base64url alphabet in mixed case, its
// hyphen read as part of it, while a name of twenty-one letters is a word), the session of its check of a task's
// role (a UUID behind the text that names it), and a deployment's number (the account and seven digits more: a
// number of digits, not a hex run). A revision stays in an ARN after the family, and the number that ends a
// service revision's ARN is an id after the service's name.
func TestAPISpecIDsOfECS(t *testing.T) {
	b := newAPISpecBuilder("ecs")
	b.account, b.region, b.source = widgetAccount, "eu-west-1", "ecs.amazonaws.com"
	for _, w := range []string{"service", "revision", "task", "definition"} {
		b.typeWords[w] = true
	}
	number := widgetAccount + "7239390"
	for i, tc := range []struct {
		key, v string
		want   apiSpecID
	}{
		{"deploymentId", "Z2FhA3B4c5D6e7F8g9H01", apiSpecID{Kind: "b64url", N: 21}},
		{"roleSessionName", "ECSIAMRoleChecker-" + widgetSession1, apiSpecID{Prefix: "ECSIAMRoleChecker-", Kind: "uuid"}},
		{"text", number, apiSpecID{Kind: "digits", N: 19}},
	} {
		if got, ok := wholeID(tc.v); !ok || got != tc.want {
			t.Errorf("%s: wholeID = %+v, %v", tc.key, got, ok)
		}
		if s := b.string(tc.key, tc.v); s != fmt.Sprintf("{i%d}", i+1) || b.idPat[tc.v] != tc.want {
			t.Errorf("%s: placed as %q, %+v", tc.key, s, b.idPat[tc.v])
		}
	}
	if _, ok := wholeID("AWSServiceRoleForECS"); ok {
		t.Error("a name of twenty-one letters is placed as an id")
	}
	b.bindName(widgetName, apiSpecName{Key: "clusterName", Type: "cluster"})
	b.bindName(widgetName+"-svc", apiSpecName{Key: "serviceName", Type: "service"})
	b.bindName(widgetName+"-daemon", apiSpecName{Key: "family", Type: "daemon-task-definition"})
	rev := "arn:aws:ecs:eu-west-1:" + widgetAccount + ":service-revision/" + widgetName + "/" + widgetName + "-svc/" + number
	if tail, typ, ok := specARNTail(rev); !ok || tail != widgetName+"-svc" || typ != "service-revision" {
		t.Errorf("specARNTail = %q, %q, %v", tail, typ, ok)
	}
	if got := b.arn(rev); got != "arn:aws:ecs:{region}:{account}:service-revision/{r1}/{r2}/{i3}" {
		t.Errorf("a service revision's ARN: %q", got)
	}
	def := "arn:aws:ecs:eu-west-1:" + widgetAccount + ":task-definition/" + widgetName + "-daemon:1"
	if got := b.arn(def); got != "arn:aws:ecs:{region}:{account}:task-definition/{r3}:1" {
		t.Errorf("a task definition's ARN: %q", got)
	}
}

// A role's id left in the spec (a review that keeps it, with its session name, as a constant) is a leak, as an
// account is, and the message does not repeat it.
func TestAPISpecLeakFindsAnIAMID(t *testing.T) {
	b := newAPISpecBuilder("ecs")
	b.account, b.region = widgetAccount, "eu-west-1"
	for text, leak := range map[string]bool{`"assumedRoleId":"` + widgetSLRID + `:ECS_STS_Session"`: true, "AWSServiceRoleForECS:ecs-eni-provisioning": false} {
		err := b.leak(text)
		if (err != nil) != leak {
			t.Errorf("leak(%q) = %v, want a leak: %v", text, err, leak)
		}
		if err != nil && strings.Contains(err.Error(), widgetSLRID) {
			t.Errorf("the message repeats the id: %v", err)
		}
	}
}

// A reviewed replacement may name an id of the capture (a service's message naming its deployment's number): the
// id is drawn, as template would draw one. A word inside an encoded text (a certificate's line, split at its
// slashes and plus signs) and a word of lowercase letters and digits (22autoscaling, of a percent-encoded policy
// document) are kept.
func TestAPISpecReviewedTextNamesAnID(t *testing.T) {
	b := newAPISpecBuilder("ecs")
	b.account, b.region = widgetAccount, "eu-west-1"
	number := widgetAccount + "7239390"
	line := "AbCdEf01Gh23Ij45+/0123456789abcdef0123456789abcdef+/Kl67Mn89OpQrStUv"
	if got := b.replaceTextIDs("ECS deployment ecs-svc/" + number + " in progress."); got != "ECS deployment ecs-svc/\x00{i1}\x00 in progress." ||
		b.idPat[number] != (apiSpecID{Kind: "digits", N: 19}) {
		t.Errorf("the number a message names: %q, %+v", got, b.idPat[number])
	}
	if got := b.replaceTextIDs("certificate: " + line + " policy: 22autoscaling"); got != "certificate: "+line+" policy: 22autoscaling" || len(b.ids) != 1 {
		t.Errorf("an encoded text and a word of lowercase letters and digits are kept: %q, ids %d", got, len(b.ids))
	}
}

// A stream URL's token, percent-encoded in the capture (%2F for a slash, %20 for a space), is one run read as
// it decodes: the id bound is the plain base64 of the token without its spaces.
func TestAPISpecPercentEncodedB64Run(t *testing.T) {
	b := newAPISpecBuilder("ecs")
	b.account, b.region = widgetAccount, "eu-west-1"
	token := strings.Repeat("qW/eR+tYu6Io5Pa3Sd2Fg", 4)
	encoded := strings.ReplaceAll(strings.ReplaceAll(token, "/", "%2F"), "+", "%2B")
	encoded = encoded[:40] + "%20" + encoded[40:]
	if got := b.replaceB64Runs("?cell-number="+encoded+"&X=1", "streamUrl"); got != "?cell-number=\x00{i1}\x00&X=1" ||
		b.idPat[token] != (apiSpecID{Kind: "b64", N: len(token)}) {
		t.Errorf("the encoded run: %q, %+v", got, b.idPat[token])
	}
}

const (
	widgetCluster    = "team1-ctcov-widget-cluster"
	widgetService    = "team1-ctcov-widget-service"
	widgetExecRole   = widgetName + "-exec" // the two roles the service assumes for a task
	widgetExecID     = "AROAEXAMPLE7777777777"
	widgetTaskRole   = widgetName + "-task"
	widgetTaskRoleID = "AROAEXAMPLE8888888888"
	widgetTask1      = "11111111-2222-4333-8444-555555555555"
	widgetTask2      = "66666666-7777-4888-9999-aaaaaaaaaaaa"
	widgetTaskIP     = "192.0.2.20"
	widgetTaskARN    = "arn:aws:widget:eu-west-1:" + widgetAccount + ":task/" + widgetTask1
	widgetDeployment = "Z2FhA3B4c5D6e7F8g9H01" // a service deployment's id: twenty-one of the base64url alphabet
	widgetNumber     = widgetAccount + "7239390"
	widgetNoRoleARN  = "arn:aws:iam::" + widgetAccount + ":role/widget-smoke-denied"
	widgetLinkedSLR  = "widget-provisioning"                          // the session of the service's own role
	widgetCalledVia  = "aws-called-via-override.widget.amazonaws.com" // the host IAM names as invokedBy, source address and user agent of the CreateServiceLinkedRole the service asked for
)

// widgetCaptureTasks is a run of a service that runs tasks in roles of the account, as ECS does: the capture begins
// with another service's records (the EC2 network the harness set up, and an event EC2 logs as a service), the
// service assumes a role in its own name before it acts, the two roles of a task read SSM from the task's address
// with the task as their scope and session (the execution role on a second task too), its own linked role reads
// EC2, IAM logs the service-linked role's creation as made through the service from the caller's own address, a
// service message names a deployment's number, and the job's own AssumeRole into the role without permissions
// precedes the denied call.
func widgetCaptureTasks(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "widget", widgetModel, "service-2.json.gz"),
		`{"metadata":{"endpointPrefix":"widget","signingName":"widget"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nCreateTask,yes,false,yes\nDescribeTasks,yes,true,yes\nDeleteTask,yes,false,yes\n")
	var calls strings.Builder
	for i, c := range [][4]string{{"CreateTask", "valid", "admin", ""}, {"DescribeTasks", "valid", "admin", ""}, {"DeleteTask", "denied", "denied", "denied"}} {
		fmt.Fprintf(&calls, `{"op":%q,"variant":%q,"who":%q,"outcome":%q,"request_id":%q}`+"\n", c[0], c[1], c[2], c[3], widgetRequestID(i+1))
	}
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), calls.String())
	put(t, filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"), "request_id,op,who,outcome,logged,n_records,event_ids\n"+
		widgetRequestID(1)+",CreateTask,admin,,yes,1,"+widgetEventID(1)+"\n"+widgetRequestID(2)+",DescribeTasks,admin,,yes,1,"+widgetEventID(2)+"\n"+
		widgetRequestID(3)+",DeleteTask,denied,denied,yes,1,"+widgetEventID(3)+"\n")
	vpc := "vpc-0123456789abcdef0"
	network := widgetRecord("CreateVpc", 11, "", "2026-11-20T09:59:00Z", widgetCID, widgetCIARN) // the harness's own network, before the first call
	network["eventSource"] = "ec2.amazonaws.com"
	network["requestParameters"], network["responseElements"] = map[string]any{"cidrBlock": "10.77.0.0/16"}, map[string]any{"vpc": map[string]any{"vpcId": vpc}}
	event := widgetRecord("CreateVpcResourceCreation", 12, "", "2026-11-20T09:59:30Z", "", "") // which EC2 logs as its own event
	event["eventSource"], event["eventType"] = "ec2.amazonaws.com", "AwsServiceEvent"
	event["userIdentity"] = map[string]any{"accountId": widgetAccount, "invokedBy": "ec2.amazonaws.com"}
	event["sourceIPAddress"], event["userAgent"] = "ec2.amazonaws.com", "ec2.amazonaws.com"
	event["serviceEventDetails"] = map[string]any{"version": "1.0", "vpcId": vpc}
	create := widgetRecord("CreateTask", 1, widgetRequestID(1), "2026-11-20T10:00:00Z", widgetCID, widgetCIARN)
	create["requestParameters"] = map[string]any{"clusterName": widgetCluster, "serviceName": widgetService}
	create["responseElements"] = map[string]any{"tasks": []any{map[string]any{"taskArn": widgetTaskARN}}}
	assume := widgetRecord("AssumeRole", 13, "", "2026-11-20T10:00:30Z", "", "") // the service assumes a task's role in its own name
	assume["eventSource"] = "sts.amazonaws.com"
	assume["userIdentity"] = map[string]any{"type": "AWSService", "principalId": "-", "accountId": widgetAccount, "invokedBy": "widget.amazonaws.com"}
	assume["sourceIPAddress"], assume["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	assume["requestParameters"] = map[string]any{"roleArn": "arn:aws:iam::" + widgetAccount + ":role/" + widgetExecRole, "roleSessionName": widgetTask1}
	tasked := func(event string, n int, at, role, id, task string) map[string]any { // a role of the task, from the task's address
		rec := widgetRecord(event, n, "", at, id+":"+task, "arn:aws:sts::"+widgetAccount+":assumed-role/"+role+"/"+task)
		rec["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
			"sessionIssuer": map[string]any{"type": "Role", "principalId": id, "accountId": widgetAccount, "userName": role, "arn": "arn:aws:iam::" + widgetAccount + ":role/" + role},
			"attributes":    map[string]any{"creationDate": at, "mfaAuthenticated": "false"}}
		rec["userIdentity"].(map[string]any)["inScopeOf"] = map[string]any{"issuerType": "AWS::ECS::Task",
			"credentialsIssuedTo": "arn:aws:ecs:eu-west-1:" + widgetAccount + ":task/" + task}
		rec["sourceIPAddress"] = widgetTaskIP
		return rec
	}
	reads := []map[string]any{tasked("GetParameter", 14, "2026-11-20T10:01:00Z", widgetExecRole, widgetExecID, widgetTask1),
		tasked("GetParameters", 15, "2026-11-20T10:01:30Z", widgetTaskRole, widgetTaskRoleID, widgetTask1),
		tasked("GetParameter", 18, "2026-11-20T10:03:30Z", widgetExecRole, widgetExecID, widgetTask2)}
	for _, rec := range reads { // the roles read SSM: the service the credentials were issued to is the scope
		rec["eventSource"], rec["readOnly"] = "ssm.amazonaws.com", true
		rec["requestParameters"] = map[string]any{"name": widgetParam}
	}
	linked := widgetRecord("DescribeInstances", 16, "", "2026-11-20T10:02:00Z", widgetSLRID+":"+widgetLinkedSLR,
		"arn:aws:sts::"+widgetAccount+":assumed-role/"+widgetSLR+"/"+widgetLinkedSLR) // the service's own role reads EC2
	linked["eventSource"], linked["readOnly"] = "ec2.amazonaws.com", true
	linked["userIdentity"].(map[string]any)["invokedBy"] = "widget.amazonaws.com"
	linked["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
		"sessionIssuer": map[string]any{"type": "Role", "principalId": widgetSLRID, "accountId": widgetAccount, "userName": widgetSLR,
			"arn": "arn:aws:iam::" + widgetAccount + ":role/aws-service-role/widget.amazonaws.com/" + widgetSLR},
		"attributes": map[string]any{"creationDate": "2026-11-20T10:02:00Z", "mfaAuthenticated": "false"}}
	linked["sourceIPAddress"], linked["userAgent"] = "widget.amazonaws.com", "widget.amazonaws.com"
	linked["requestParameters"] = map[string]any{"instanceIds": []any{widgetInstance}}
	slave := widgetRecord("CreateServiceLinkedRole", 17, "", "2026-11-20T10:02:30Z", widgetCID, widgetCIARN) // IAM logs it as made through a host that names the service, in the caller's own session
	slave["eventSource"] = "iam.amazonaws.com"
	slave["userIdentity"].(map[string]any)["invokedBy"] = widgetCalledVia
	slave["sourceIPAddress"], slave["userAgent"] = widgetCalledVia, widgetCalledVia
	slave["requestParameters"] = map[string]any{"awsServiceName": "widget.amazonaws.com"}
	describe := widgetRecord("DescribeTasks", 2, widgetRequestID(2), "2026-11-20T10:03:00Z", widgetCID, widgetCIARN)
	describe["requestParameters"] = map[string]any{"cluster": widgetCluster}
	describe["responseElements"] = map[string]any{"tasks": []any{map[string]any{"taskArn": widgetTaskARN, "deploymentId": widgetDeployment,
		"serviceRevisionArn": "arn:aws:widget:eu-west-1:" + widgetAccount + ":service-revision/" + widgetCluster + "/" + widgetService + "/" + widgetNumber,
		"events":             []any{map[string]any{"message": "ECS deployment ecs-svc/" + widgetNumber + " in progress."}}}}}
	job := widgetRecord("AssumeRole", 19, "", "2026-11-20T10:04:00Z", widgetCID, widgetCIARN) // the job's own AssumeRole into the role without permissions
	job["eventSource"] = "sts.amazonaws.com"
	job["requestParameters"] = map[string]any{"roleArn": widgetNoRoleARN}
	refuse := widgetRecord("DeleteTask", 3, widgetRequestID(3), "2026-11-20T10:04:30Z", "ROLEPRINCIPAL00002:coverage", widgetNoARN)
	refuse["errorCode"], refuse["requestParameters"] = "AccessDenied", nil
	refuse["userIdentity"].(map[string]any)["sessionContext"] = map[string]any{
		"sessionIssuer": map[string]any{"type": "Role", "principalId": "ROLEPRINCIPAL00002", "accountId": widgetAccount, "userName": "widget-smoke-denied", "arn": widgetNoRoleARN}}
	refuse["errorMessage"] = "User: " + widgetNoARN + " is not authorized to perform: widget:DeleteTask on resource: " + widgetTaskARN +
		" because no identity-based policy allows the widget:DeleteTask action"
	for _, rec := range append([]map[string]any{network, event, create, assume}, append(reads[:2], linked, slave, describe, reads[2], job, refuse)...) {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", rec["eventName"].(string)+"-"+rec["eventID"].(string)+".json"), string(raw))
	}
	return capture, botocore
}

// The builder places a capture that begins with another service's records under that service's API, with the
// spec's source the service's own; a service event of another service with its API; a service principal's own
// call; the two roles the service assumes for a task under the keys the review gives them, with the task as
// their scope and session, the same role on a second task, and the session on each record; the service's own
// role reading another service's API; IAM's record logged through the service from the caller's address; a
// deployment's id and number in an ARN and in a message; and the job's own AssumeRole left out.
func TestBuildAPISpecPlacesTheRolesOfATaskAServicePrincipalAndAnotherServicesEvent(t *testing.T) {
	capture, botocore := widgetCaptureTasks(t)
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
	if unplaced := strings.Join(r.Unresolved, "\n"); !strings.Contains(unplaced, widgetExecRole+"  <-  role") {
		t.Fatalf("the report does not ask who assumes the task's role: %q", r.Unresolved)
	}
	message := "ECS deployment ecs-svc/" + widgetNumber + " in progress."
	var err error
	for range 3 { // the messages are approved as the review lets the builder read them
		approved := APISpecReview{Literals: []string{widgetSLR, widgetLinkedSLR, "widget.amazonaws.com", widgetCalledVia, "AWS::ECS::Task"},
			Messages: r.Messages, Text: map[string]string{message: message},
			Roles: map[string]string{widgetExecRole: "widget.amazonaws.com/task-execution-role", widgetTaskRole: "widget.amazonaws.com/task-role"},
			Names: map[string]string{widgetExecRole: "task execution role of the run", widgetTaskRole: "task role of the run"}}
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
	for _, s := range []string{"ctcov", widgetID, widgetExecRole, widgetTaskRole, widgetExecID, widgetTaskRoleID, widgetSLRID, widgetTask1, widgetTask2, widgetDeployment,
		widgetNumber, widgetNoRoleARN, widgetTaskIP} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	for what, re := range leaks {
		if what == "arn" || what == "ipv4" {
			continue // the shapes keep the ARN's service and resource type; the network's block is reviewed text
		}
		if loc := re.FindStringIndex(string(raw)); loc != nil {
			t.Errorf("the spec contains a %s: %q", what, raw[loc[0]:loc[1]])
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Source != "widget.amazonaws.com" || spec.Model != "widget/"+widgetModel ||
		!reflect.DeepEqual(spec.Services, map[string]apispec.Service{
			"widget.amazonaws.com":                     {Role: widgetSLR, Session: widgetLinkedSLR},
			"widget.amazonaws.com/task-execution-role": {Role: "{r3}", Session: "{i3}", AssumedBy: "widget.amazonaws.com", Source: "ssm.amazonaws.com", InScopeOf: "s8"},
			"widget.amazonaws.com/task-role":           {Role: "{r6}", Session: "{i3}", AssumedBy: "widget.amazonaws.com", Source: "ssm.amazonaws.com", InScopeOf: "s8"}}) ||
		!reflect.DeepEqual(spec.Names, map[string]apispec.Name{"r1": {Key: "clusterName"}, "r2": {Key: "serviceName", Type: "service-revision"},
			"r3": {Key: "roleArn", Type: "role", What: "task execution role of the run"}, "r4": {Key: "name", Hierarchical: true},
			"r5": {Key: "roleArn", Type: "role"}, "r6": {Key: "role", What: "task role of the run"}}) ||
		!reflect.DeepEqual(spec.IDs, map[string]apispec.ID{"i1": {Kind: "digits", N: 19}, "i2": {Prefix: "vpc-", Kind: "hex", N: 17}, "i3": {Kind: "uuid"},
			"i4": {Prefix: "i-", Kind: "hex", N: 17}, "i5": {Kind: "b64url", N: 21}, "i6": {Kind: "uuid"}}) || len(spec.Calls) != 3 {
		t.Fatalf("spec: source %q, services %+v, names %+v, ids %+v, %d calls", spec.Source, spec.Services, spec.Names, spec.IDs, len(spec.Calls))
	}
	vpc, session := apispec.Parts{apispec.Ref("i2")}, apispec.Parts{apispec.Ref("i3")}
	taskARN := apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":task/", apispec.Ref("i3")}
	scopeARN := apispec.Parts{"arn:aws:ecs:", apispec.Ref("region"), ":", apispec.Ref("account"), ":task/", apispec.Ref("i3")}
	roleARN := apispec.Parts{"arn:aws:iam::", apispec.Ref("account"), ":role/", apispec.Ref("r3")}
	shapes := map[string]any{
		"s1":  map[string]any{"cidrBlock": "10.77.0.0/16"},
		"s2":  map[string]any{"vpc": map[string]any{"vpcId": vpc}},
		"s3":  map[string]any{"version": "1.0", "vpcId": vpc},
		"s4":  map[string]any{"clusterName": apispec.Parts{apispec.Ref("r1")}, "serviceName": apispec.Parts{apispec.Ref("r2")}},
		"s5":  map[string]any{"tasks": []any{map[string]any{"taskArn": taskARN}}},
		"s6":  map[string]any{"roleArn": roleARN, "roleSessionName": session},
		"s7":  map[string]any{"name": apispec.Parts{apispec.Ref("r4")}},
		"s8":  map[string]any{"credentialsIssuedTo": scopeARN, "issuerType": "AWS::ECS::Task"},
		"s9":  map[string]any{"instanceIds": []any{apispec.Parts{apispec.Ref("i4")}}},
		"s10": map[string]any{"awsServiceName": "widget.amazonaws.com"},
		"s11": map[string]any{"cluster": apispec.Parts{apispec.Ref("r1")}},
		"s12": map[string]any{"tasks": []any{map[string]any{"taskArn": taskARN, "deploymentId": apispec.Parts{apispec.Ref("i5")},
			"serviceRevisionArn": apispec.Parts{"arn:aws:widget:", apispec.Ref("region"), ":", apispec.Ref("account"), ":service-revision/", apispec.Ref("r1"), "/", apispec.Ref("r2"), "/", apispec.Ref("i1")},
			"events":             []any{map[string]any{"message": apispec.Parts{"ECS deployment ecs-svc/", apispec.Ref("i1"), " in progress."}}}}}},
	}
	if !reflect.DeepEqual(spec.Shapes, shapes) {
		t.Fatalf("shapes: %+v", spec.Shapes)
	}
	before := spec.Before
	if len(before) != 2 ||
		!reflect.DeepEqual(before[0], apispec.Step{Op: "CreateVpc", Caller: "ci", Api: "ec2.amazonaws.com", Count: 1, Keys: before[0].Keys,
			Params: shapes["s1"], Response: shapes["s2"]}) ||
		!reflect.DeepEqual(before[1], apispec.Step{Op: "CreateVpcResourceCreation", Service: "ec2.amazonaws.com", Api: "ec2.amazonaws.com", Via: "ec2.amazonaws.com",
			Event: "AwsServiceEvent", Details: shapes["s3"], Pause: 30, Count: 1, Keys: before[1].Keys}) {
		t.Fatalf("the records before the first call, under the API of the service that logged them: %+v", before)
	}
	create, describe, remove := spec.Calls[0], spec.Calls[1], spec.Calls[2]
	if !reflect.DeepEqual(create.Step, apispec.Step{Op: "CreateTask", Caller: "ci", Pause: 30, Keys: create.Keys, Params: shapes["s4"], Response: shapes["s5"]}) || len(create.After) != 5 {
		t.Fatalf("CreateTask: %+v, %d records after", create.Step, len(create.After))
	}
	assume, exec, roles, linked, slave := create.After[0], create.After[1], create.After[2], create.After[3], create.After[4]
	if !reflect.DeepEqual(assume, apispec.Step{Op: "AssumeRole", Principal: "widget.amazonaws.com", Api: "sts.amazonaws.com", Pause: 30, Count: 1,
		Keys: assume.Keys, Params: shapes["s6"]}) || slices.Contains(spec.Keysets[assume.Keys], "tlsDetails") {
		t.Errorf("the service principal's own call: %+v, keys %v", assume, spec.Keysets[assume.Keys])
	}
	if !reflect.DeepEqual(exec, apispec.Step{Op: "GetParameter", Service: "widget.amazonaws.com/task-execution-role", Session: "{i3}", ReadOnly: true, Pause: 30,
		Count: 1, Keys: exec.Keys, Params: shapes["s7"]}) ||
		!reflect.DeepEqual(roles, apispec.Step{Op: "GetParameters", Service: "widget.amazonaws.com/task-role", ReadOnly: true, Pause: 30, Count: 1,
			Keys: roles.Keys, Params: shapes["s7"]}) {
		t.Errorf("the two roles of the task reading SSM, the session on each record: %+v, %+v", exec, roles)
	}
	if !reflect.DeepEqual(linked, apispec.Step{Op: "DescribeInstances", Service: "widget.amazonaws.com", Api: "ec2.amazonaws.com", ReadOnly: true, Pause: 30,
		Count: 1, Keys: linked.Keys, Params: shapes["s9"]}) {
		t.Errorf("the service's own role reading EC2: %+v", linked)
	}
	if !reflect.DeepEqual(slave, apispec.Step{Op: "CreateServiceLinkedRole", Api: "iam.amazonaws.com", Via: widgetCalledVia,
		Pause: 30, Count: 1, Keys: slave.Keys, Params: shapes["s10"]}) {
		t.Errorf("IAM's record of the service-linked role, logged as made through the host that names the service: %+v", slave)
	}
	if !reflect.DeepEqual(describe.Step, apispec.Step{Op: "DescribeTasks", Caller: "ci", ReadOnly: true, Pause: 30, Keys: describe.Keys, Params: shapes["s11"], Response: shapes["s12"]}) ||
		len(describe.After) != 1 ||
		!reflect.DeepEqual(describe.After[0], apispec.Step{Op: "GetParameter", Service: "widget.amazonaws.com/task-execution-role", Session: "{i6}", ReadOnly: true,
			Pause: 30, Count: 1, Keys: describe.After[0].Keys, Params: shapes["s7"]}) {
		t.Errorf("DescribeTasks, and the execution role's read on a second task: %+v, %+v", describe.Step, describe.After)
	}
	if !reflect.DeepEqual(remove.Step, apispec.Step{Op: "DeleteTask", Caller: "restricted", Error: "AccessDenied", Pause: 60, Keys: remove.Keys,
		Message: apispec.Parts{"User: ", apispec.Ref("caller"), " is not authorized to perform: ", apispec.Ref("action"), " on resource: arn:aws:widget:",
			apispec.Ref("region"), ":", apispec.Ref("account"), ":task/", apispec.Ref("i3"), " because no identity-based policy allows the ", apispec.Ref("action"), " action"}}) ||
		len(remove.After) != 0 {
		t.Errorf("the denied call, the job's own AssumeRole before it left out: %+v, %d records after", remove.Step, len(remove.After))
	}
}
