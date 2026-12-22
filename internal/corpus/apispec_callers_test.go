package corpus

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

// A coverage run of a made-up service whose calls are made by more than the job and the role without
// permissions, as STS's are: an IAM user with its key, the same user with temporary credentials, a session of a
// role the user assumed (carrying a source identity), and a SAML user. The run also calls the service's global
// endpoint, and another Region's endpoint in the same second as its first call.

const (
	badgeUser      = "badgeOperator"
	badgeUserID    = "AIDAEXAMPLE6666666666"
	badgeUserKey   = "AKIAEXAMPLE555555555"
	badgeTempKey   = "ASIAEXAMPLE777777777"
	badgeRoleID    = "AROAEXAMPLE3333333333"
	badgeRoleKey   = "ASIAEXAMPLE444444444"
	badgeSession   = "sess-one"
	badgeSource    = "src-one"
	badgeMail      = "person@example.com"
	badgeProvider  = "cHJvdmlkZXItaGFzaC10d2VudHk=" // a SHA-1 digest in base64: 27 characters and one equals sign
	badgeRoleARN   = "arn:aws:iam::" + widgetAccount + ":role/RoleA"
	badgeSessARN   = "arn:aws:sts::" + widgetAccount + ":assumed-role/RoleA/" + badgeSession
	badgeDeniedMsg = "User: " + badgeSessARN + " is not authorized to perform: badge:GetBadge on resource: arn:aws:iam::" + widgetAccount + ":role/RoleC. Go to the console."
)

// badgeToken is an encoded authorization failure message as a parameter: one base64url token.
var badgeToken = strings.Repeat("Ab3_xY9-", 10)

func badgeRecord(event string, n int, at, region, host string, ident map[string]any) map[string]any {
	ident["accountId"] = widgetAccount
	if ident["type"] == "SAMLUser" {
		delete(ident, "accountId")
	}
	return map[string]any{
		"eventVersion": "1.11", "userIdentity": ident, "eventTime": at, "eventSource": "badge.amazonaws.com", "eventName": event,
		"awsRegion": region, "sourceIPAddress": "192.0.2.1", "userAgent": "aws-sdk-go", "eventID": widgetEventID(n),
		"requestID": widgetRequestID(n), "eventType": "AwsApiCall", "recipientAccountId": widgetAccount, "tlsDetails": widgetTLS(host),
	}
}

func badgeCapture(t *testing.T) (capture, botocore string) {
	t.Helper()
	capture, botocore = t.TempDir(), t.TempDir()
	gzput(t, filepath.Join(botocore, "badge", widgetModel, "service-2.json.gz"), `{"metadata":{"endpointPrefix":"badge","signingName":"badge"},"shapes":{}}`)
	put(t, filepath.Join(capture, "operations.csv"), "operation,called,read_only,cloudtrail_logged\nGetBadge,yes,true,yes\nIssueBadge,yes,true,yes\nFederateBadge,yes,true,yes\n")
	ci := func() map[string]any {
		return map[string]any{"type": "AssumedRole", "principalId": widgetCID, "arn": widgetCIARN}
	}
	user := map[string]any{"type": "IAMUser", "principalId": badgeUserID, "arn": "arn:aws:iam::" + widgetAccount + ":user/" + badgeUser,
		"accessKeyId": badgeUserKey, "userName": badgeUser}
	token := map[string]any{"type": "IAMUser", "principalId": badgeUserID, "arn": "arn:aws:iam::" + widgetAccount + ":user/" + badgeUser,
		"accessKeyId": badgeTempKey, "userName": badgeUser,
		"sessionContext": map[string]any{"attributes": map[string]any{"creationDate": "2026-11-20T10:00:05Z", "mfaAuthenticated": "false"}}}
	role := map[string]any{"type": "AssumedRole", "principalId": badgeRoleID + ":" + badgeSession, "arn": badgeSessARN, "accessKeyId": badgeRoleKey,
		"sessionContext": map[string]any{
			"sessionIssuer":  map[string]any{"type": "Role", "principalId": badgeRoleID, "arn": badgeRoleARN, "accountId": widgetAccount, "userName": "RoleA"},
			"attributes":     map[string]any{"creationDate": "2026-11-20T10:00:04Z", "mfaAuthenticated": "false"},
			"sourceIdentity": badgeSource}}
	saml := map[string]any{"type": "SAMLUser", "principalId": badgeProvider + ":" + badgeMail, "userName": badgeMail, "identityProvider": badgeProvider}

	// The first two calls share a second, and the other Region's record sorts first by its event id.
	own := badgeRecord("GetBadge", 2, "2026-11-20T10:00:00Z", "us-east-1", "badge.us-east-1.amazonaws.com", ci())
	west := badgeRecord("GetBadge", 1, "2026-11-20T10:00:00Z", "us-west-2", "badge.us-west-2.amazonaws.com", ci())
	global := badgeRecord("GetBadge", 3, "2026-11-20T10:00:01Z", "us-east-1", "badge.amazonaws.com", ci())
	issue := badgeRecord("IssueBadge", 4, "2026-11-20T10:00:02Z", "us-east-1", "badge.us-east-1.amazonaws.com", user)
	issue["requestParameters"] = map[string]any{"roleArn": badgeRoleARN, "roleSessionName": badgeSession, "sourceIdentity": badgeSource,
		"incomingNonTransitiveTags": map[string]any{"cost-tag": "example"}}
	issue["responseElements"] = map[string]any{"assumedRoleUser": map[string]any{"arn": badgeSessARN, "assumedRoleId": badgeRoleID + ":" + badgeSession},
		"credentials": map[string]any{"accessKeyId": badgeRoleKey}, "sourceIdentity": badgeSource}
	denied := badgeRecord("GetBadge", 5, "2026-11-20T10:00:04Z", "us-east-1", "badge.us-east-1.amazonaws.com", role)
	denied["errorCode"], denied["errorMessage"] = "AccessDenied", badgeDeniedMsg
	mine := badgeRecord("GetBadge", 6, "2026-11-20T10:00:05Z", "us-east-1", "badge.us-east-1.amazonaws.com", token)
	federate := badgeRecord("FederateBadge", 7, "2026-11-20T10:00:06Z", "us-east-1", "badge.us-east-1.amazonaws.com", saml)
	federate["requestParameters"] = map[string]any{"roleSessionName": badgeMail, "encodedMessage": badgeToken}
	federate["responseElements"] = map[string]any{"nameQualifier": badgeProvider, "subject": badgeMail}
	callers := []struct {
		rec map[string]any
		who string
	}{{own, "admin"}, {west, "admin"}, {global, "admin"}, {issue, "actor-op"}, {denied, "role-one"}, {mine, "actor-token"}, {federate, "saml"}}
	var calls strings.Builder
	for _, c := range callers {
		n := c.rec["eventID"].(string)
		fmt.Fprintf(&calls, `{"op":%q,"variant":"v","who":%q,"outcome":"success","region":%q,"request_id":%q}`+"\n",
			c.rec["eventName"], c.who, c.rec["awsRegion"], c.rec["requestID"])
		raw, err := json.Marshal(c.rec)
		if err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(capture, "cloudtrail", c.rec["eventName"].(string)+"-"+n+".json"), string(raw))
	}
	put(t, filepath.Join(capture, "raw", "calls.jsonl"), calls.String())
	return capture, botocore
}

// The builder places each caller by what its records show, keeps the capture's own Region as its first call's,
// names the global endpoint a call used, and reads the hash of a SAML provider, an email address and an encoded
// message as what they are.
func TestBuildAPISpecOtherCallers(t *testing.T) {
	capture, botocore := badgeCapture(t)
	dir := t.TempDir()
	out, report, review := filepath.Join(dir, "badge.json"), filepath.Join(dir, "report.json"), filepath.Join(dir, "review.json")
	cfg := &Config{Log: io.Discard}
	if err := cfg.BuildAPISpec(capture, botocore, "badge", "", report, out); err == nil {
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
	// The names the review binds are numbered first, so the message templates are read again from the second
	// pass's report, as a review of a real capture is.
	for pass := 0; ; pass++ {
		raw, _ = json.Marshal(APISpecReview{Literals: []string{"example"}, Messages: r.Messages, Names: map[string]string{badgeSource: "sourceidentity", "cost-tag": "tagkey"}})
		put(t, review, string(raw))
		err := cfg.BuildAPISpec(capture, botocore, "badge", review, report, out)
		if err == nil {
			break
		}
		raw, _ = os.ReadFile(report)
		if pass == 1 {
			t.Fatalf("%v\n%s", err, raw)
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
	}
	raw, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{badgeUser, badgeSession, badgeSource, "person@", badgeProvider, badgeToken, badgeRoleID, "RoleC"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the spec keeps %q", s)
		}
	}
	spec, err := apispec.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Calls) != 7 {
		t.Fatalf("calls: %+v", spec.Calls)
	}
	// The run's own Region is its first call's: the other Region's record of the same second is {region2}.
	if spec.Calls[0].Region != "" || spec.Calls[1].Region != "{region2}" || spec.Calls[2].Region != "" {
		t.Errorf("regions: %q, %q, %q", spec.Calls[0].Region, spec.Calls[1].Region, spec.Calls[2].Region)
	}
	if spec.Calls[0].Host != nil || spec.Calls[1].Host != nil || spec.Calls[2].Host != "badge.amazonaws.com" {
		t.Errorf("hosts: %v, %v, %v", spec.Calls[0].Host, spec.Calls[1].Host, spec.Calls[2].Host)
	}
	byKind := map[string]apispec.User{}
	for label, u := range spec.Users {
		byKind[u.Kind] = u
		want := map[string]string{"actor-op": "", "actor-token": "token", "role-one": "role", "saml": "saml"}[label]
		if u.Kind != want {
			t.Errorf("user %s: kind %q, want %q", label, u.Kind, want)
		}
	}
	if len(spec.Users) != 4 || byKind[""].Name != byKind["token"].Name || byKind[""].ID != byKind["token"].ID || byKind[""].AccessKey == byKind["token"].AccessKey {
		t.Errorf("an IAM user and its temporary credentials: %+v", spec.Users)
	}
	role := byKind["role"]
	if role.Session == "" || role.SourceIdentity == "" || spec.Names[role.Name].Type != "role" || spec.IDs[role.ID].Prefix != "AROA" || spec.IDs[role.AccessKey].Prefix != "ASIA" ||
		spec.Names[role.SourceIdentity].What != "sourceidentity" {
		t.Errorf("role session: %+v", role)
	}
	// The AssumeRole-like call names the session it made with the placeholders the session's own records carry.
	issue := spec.Calls[3]
	if got := apispec.Refs(issue.Response); !reflect.DeepEqual(issueRefs(got), map[string]bool{"account": true, role.Name: true, role.Session: true, role.ID: true, role.AccessKey: true, role.SourceIdentity: true}) {
		t.Errorf("IssueBadge response names %v", got)
	}
	// A tag key the review names keys a block the model does not describe: the key is a name of the run.
	tags, _ := issue.Params.(map[string]any)["incomingNonTransitiveTags"].(map[string]any)
	for k, v := range tags {
		if r, ok := apispec.KeyRef(k); !ok || spec.Names[string(r)].What != "tagkey" || v != "example" {
			t.Errorf("tags: %v", tags)
		}
	}
	if len(tags) != 1 {
		t.Errorf("tags: %v", tags)
	}
	saml := byKind["saml"]
	if spec.Names[saml.Name].Mail != "example.com" || spec.IDs[saml.ID] != (apispec.ID{Kind: "b64", N: 27}) || saml.AccessKey != "" {
		t.Errorf("SAML user: %+v, name %+v, id %+v", saml, spec.Names[saml.Name], spec.IDs[saml.ID])
	}
	var token apispec.ID
	for _, r := range apispec.Refs(spec.Calls[6].Params) {
		if id, ok := spec.IDs[string(r)]; ok {
			token = id
		}
	}
	if token != (apispec.ID{Kind: "b64url", N: len(badgeToken)}) {
		t.Errorf("encoded message: %+v", token)
	}
	// The full stop after the ARN a message ends a sentence with is the message's.
	msg, _ := spec.Calls[4].Message.(apispec.Parts)
	if n := len(msg); n < 2 || msg[n-1] != ". Go to the console." || apispec.RefKind(msg[n-2].(apispec.Ref)) != "r" {
		t.Errorf("message: %#v", spec.Calls[4].Message)
	}
}

func issueRefs(refs []apispec.Ref) map[string]bool {
	out := map[string]bool{}
	for _, r := range refs {
		out[string(r)] = true
	}
	return out
}

// A caller label the builder does not know is reported, and an identity that is not what its kind holds is too.
func TestBuildAPISpecCallerChecks(t *testing.T) {
	for who, want := range map[string]string{"admin": "ci", "admin-w2": "ci", "denied": "restricted", "actor": "user", "actor-noperm": "actor-noperm",
		"role-a2": "role-a2", "saml": "saml", "robot": "", "role-": ""} {
		if got := specCaller(who); got != want {
			t.Errorf("specCaller(%q) = %q, want %q", who, got, want)
		}
	}
	b := newAPISpecBuilder("badge")
	b.account, b.region = widgetAccount, "us-east-1"
	if u := b.placeRoleSession("arn:aws:sts::"+widgetAccount+":assumed-role/RoleA", map[string]any{}); u.Name != "" || len(b.unresolved) == 0 {
		t.Errorf("a session ARN without a session: %+v", u)
	}
	b = newAPISpecBuilder("badge")
	b.account = widgetAccount
	if u := b.placeSAMLUser(map[string]any{"type": "SAMLUser", "principalId": "x:y"}); u.Name != "" || len(b.unresolved) == 0 {
		t.Errorf("a SAML user without its NameID: %+v", u)
	}
	b = newAPISpecBuilder("badge")
	b.account = widgetAccount
	b.placeUser("actor-token", map[string]any{"type": "IAMUser", "principalId": badgeUserID, "arn": "arn:aws:iam::" + widgetAccount + ":user/" + badgeUser,
		"accountId": widgetAccount, "accessKeyId": badgeUserKey, "userName": badgeUser, "sessionContext": map[string]any{"attributes": map[string]any{"mfaAuthenticated": "true"}}})
	if len(b.unresolved) == 0 {
		t.Error("a user session with MFA and a long-lived key is placed")
	}
	if !mixedToken("Ab3") || mixedToken("abc-def") {
		t.Error("mixedToken")
	}
}
