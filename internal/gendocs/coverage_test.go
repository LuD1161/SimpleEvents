package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// The coverage table names what the brief promises for each source: the API coverage replays apart from the
// everyday AWS traffic, the four Cloud Audit Logs streams, and the scenario counts the registry holds.
func TestCoverageTable(t *testing.T) {
	tbl, err := CoverageTable(core.Default)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| Source | `--sources` | Everyday traffic | Planted scenarios | Event names | Scenarios |",
		"API coverage replays: `access-analyzer`, `aoss`, `bedrock`, `cloudformation`, `cloudtrail`, `config`, `dynamodb`, `ec2`, `ec2-instance-connect`, `ecr`, `ecs`, `eks`, `events`, `firehose`, `guardduty`, `iam`, `identitystore`, `kms`, `lambda`, `logs`, `monitoring`, `organizations`, `rds`, `route53`, `route53domains`, `route53resolver`, `s3`, `s3express`, `secretsmanager`, `securityhub`, `signin`, `sns`, `sqs`, `ssm`, `sso`, `sso-oauth`, `sts`",
		"Audit log streams: Admin Activity, Data Access, System Event, Policy Denied",
		"`container.googleapis.com`", "`run.googleapis.com`", "`cloudfunctions.googleapis.com`", "`sts.googleapis.com`",
		"`okta`", "`github`", "`workspace`", "cross-source stor",
	} {
		if !strings.Contains(tbl, want) {
			t.Errorf("coverage table lacks %q:\n%s", want, tbl)
		}
	}
	scn := len(core.Default.Scenarios())
	if !strings.Contains(tbl, "\n"+itoa(scn)+" scenarios in all") {
		t.Errorf("coverage table total is not %d:\n%s", scn, tbl)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A record's family is read the way each source names its services, a raw protoPayload included; an unknown
// source falls back to the first part of its event name, and a record without one has no family.
func TestFamily(t *testing.T) {
	for _, c := range []struct {
		source string
		rec    map[string]any
		want   string
	}{
		{"aws.cloudtrail", map[string]any{"eventSource": "s3.amazonaws.com"}, "s3"},
		{"gcp.audit", map[string]any{"protoPayload": map[string]any{"serviceName": "iam.googleapis.com"}}, "iam.googleapis.com"},
		{"gcp.audit", map[string]any{"protoPayload": json.RawMessage(`{"serviceName":"run.googleapis.com"}`)}, "run.googleapis.com"},
		{"gcp.audit", map[string]any{"protoPayload": json.RawMessage(`not json`)}, ""},
		{"google.workspace", map[string]any{"id": map[string]any{"applicationName": "login"}}, "login"},
		{"okta.system_log", map[string]any{"eventType": "user.session.start"}, "user.*"},
		{"unknown.test", map[string]any{"eventName": "Nope"}, ""},
	} {
		if got := family(c.source, c.rec); got != c.want {
			t.Errorf("family(%s, %v) = %q, want %q", c.source, c.rec, got, c.want)
		}
	}
	if s := gcpStream(map[string]any{"logName": "projects/p/logs/cloudaudit.googleapis.com%2Fpolicy"}); s != "policy" {
		t.Errorf("gcpStream = %q", s)
	}
	if set(map[string]bool{"": true}) != "none" {
		t.Error("an empty family set must render as none")
	}
}

// oddStreamSource emits a Cloud Audit Logs record in a stream the table cannot name.
type oddStreamSource struct{ unknownSource }

func (oddStreamSource) Kind() string { return "gcp.audit" }
func (oddStreamSource) Baseline(_ *core.Ctx, ts float64) core.Ev {
	return core.Ev{TS: ts, Source: "gcp.audit", Record: map[string]any{"logName": "projects/p/logs/cloudaudit.googleapis.com%2Fnew_stream"}}
}
func (oddStreamSource) Scenarios() []core.Scenario { return nil }

func TestCoverageTableRejectsUnknownStream(t *testing.T) {
	reg := &core.Registry{}
	reg.Register(oddStreamSource{})
	if _, err := CoverageTable(reg); err == nil || !strings.Contains(err.Error(), "new_stream") {
		t.Fatalf("CoverageTable = %v", err)
	}
}
