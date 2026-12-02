package sinks

import (
	"strings"
	"testing"
	"testing/synctest"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Each source gets the sourcetype its Splunk add-on documents; GCP by audit log, Workspace by application.
func TestHECSourcetypePerSource(t *testing.T) {
	for _, c := range []struct {
		src, log, line, want string
	}{
		{KindAWS, "", `{"eventSource":"s3.amazonaws.com"}`, "aws:cloudtrail"},
		{KindOkta, "", `{}`, "OktaIM2:log"},
		{KindGitHub, "", `{}`, "github:cloud:audit"},
		{KindGCP, "cloudaudit.googleapis.com%2Factivity", `{}`, "google:gcp:pubsub:audit:admin_activity"},
		{KindGCP, "cloudaudit.googleapis.com%2Fdata_access", `{}`, "google:gcp:pubsub:audit:data_access"},
		{KindGCP, "cloudaudit.googleapis.com%2Fsystem_event", `{}`, "google:gcp:pubsub:audit:system_event"},
		{KindGCP, "cloudaudit.googleapis.com%2Fpolicy", `{}`, "google:gcp:pubsub:audit:policy_denied"},
		{KindGCP, "cloudaudit.googleapis.com%2Fother", `{}`, ""},
		{KindWorkspace, "", `{"id":{"applicationName":"login"}}`, "gws:reports:login"},
		{KindWorkspace, "", `{"id":{"applicationName":"admin"}}`, "gws:reports:admin"},
		{KindWorkspace, "", `{"id":{"applicationName":"user_accounts"}}`, ""}, // no documented sourcetype
		{"example.log", "", `{}`, ""},
	} {
		if got := hecSourcetype(c.src, c.log, []byte(c.line)); got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.src, c.log, c.line, got, c.want)
		}
	}
}

// replay has no event metadata: the source comes from the record's own fields.
func TestInferSourceFromRecord(t *testing.T) {
	for _, c := range []struct{ line, src, log string }{
		{`{"eventVersion":"1.10","eventSource":"iam.amazonaws.com","eventName":"CreateUser"}`, KindAWS, ""},
		{`{"version":"0","detail-type":"AWS API Call via CloudTrail","detail":{"eventSource":"s3.amazonaws.com","eventName":"PutObject"}}`, KindAWS, ""},
		{`{"insertId":"x","logName":"projects/p/logs/cloudaudit.googleapis.com%2Factivity","protoPayload":{}}`, KindGCP, "projects/p/logs/cloudaudit.googleapis.com%2Factivity"},
		{`{"kind":"admin#reports#activity","id":{"applicationName":"login"}}`, KindWorkspace, ""},
		{`{"displayMessage":"User login to Okta","eventType":"user.session.start"}`, KindOkta, ""},
		{`{"_document_id":"abc","action":"repo.create","actor":"a"}`, KindGitHub, ""},
		{`{"a":1}`, "", ""},
		{`not json at all`, "", ""},
	} {
		src, log := inferSource([]byte(c.line))
		if src != c.src || log != c.log {
			t.Errorf("%s: (%q, %q), want (%q, %q)", c.line, src, log, c.src, c.log)
		}
	}
	if jsonString([]byte(`{"a":"x\"y"}`), `"a":`) != "" || jsonString([]byte(`{"a":"xy"}`), `"a":`) != "xy" || jsonString([]byte(`{"a":1}`), `"a":`) != "" {
		t.Fatal("jsonString")
	}
}

// The envelope carries the sourcetype; precedence is --hec-sourcetype, then the configured one, then the built-in.
func TestHECEnvelopeSourcetypePrecedence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		send := func(o HTTPOptions, e *core.Ev, line string) string {
			rec := &recorder{}
			s, stop := newTestSink(t, rec, 10, FormatSplunkHEC, o)
			defer stop()
			var err error
			if e != nil {
				err = s.Write(e, []byte(line))
			} else {
				err = s.WriteLine([]byte(line + "\n"))
			}
			if err != nil || s.Close() != nil {
				t.Fatal(err)
			}
			bodies, _ := rec.snapshot()
			return bodies[0]
		}
		aws := &core.Ev{TS: 1700000000, Source: KindAWS}
		rec := `{"eventSource":"s3.amazonaws.com","eventName":"GetObject"}`
		if got := send(HTTPOptions{}, aws, rec); got != `{"time":1700000000,"sourcetype":"aws:cloudtrail","event":`+rec+"}\n" {
			t.Fatalf("built-in: %s", got)
		}
		if got := send(HTTPOptions{}, nil, rec); got != `{"sourcetype":"aws:cloudtrail","event":`+rec+"}\n" {
			t.Fatalf("replay inference: %s", got)
		}
		cfg := map[string]string{KindAWS: "my:cloudtrail"}
		if got := send(HTTPOptions{HECSourcetypes: cfg}, aws, rec); !strings.Contains(got, `"sourcetype":"my:cloudtrail"`) {
			t.Fatalf("config: %s", got)
		}
		if got := send(HTTPOptions{HECSourcetypes: cfg, HECSourcetype: "one:for:all"}, nil, `{"a":1}`); !strings.Contains(got, `"sourcetype":"one:for:all"`) {
			t.Fatalf("flag: %s", got)
		}
		if got := send(HTTPOptions{}, nil, `{"a":1}`); strings.Contains(got, "sourcetype") {
			t.Fatalf("unknown record has no sourcetype: %s", got)
		}
	})
}
