package fixtures

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

func built(t *testing.T) []Fixture {
	t.Helper()
	fs, err := Build(core.Default, Specs)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestSetIsValidAndComplete(t *testing.T) {
	fs := built(t)
	if len(fs) < 15 {
		t.Fatalf("%d fixtures, want at least 15", len(fs))
	}
	dir := t.TempDir()
	if err := Write(dir, fs); err != nil {
		t.Fatal(err)
	}
	if err := Validate(dir); err != nil {
		t.Fatalf("generated set breaks the synthetic-data rules:\n%v", err)
	}
	if err := Verify(dir, fs); err != nil {
		t.Fatal(err)
	}
	// Every case the task asks for is present.
	have := map[string]bool{}
	for _, f := range fs {
		have[f.Name] = true
	}
	for _, n := range []string{"sso_console_login", "sso_cli_write_not_managed", "gha_oidc_assume_role", "gha_oidc_followup_put_role_policy",
		"iam_user_key_describe", "terraform_ci_role_write", "root_console_login", "sso_delete_trail", "s3_put_bucket_policy_public",
		"aws_service_assume_role", "aws_account_cross_account_assume", "asg_run_instances", "clickops_console_write"} {
		if !have[n] {
			t.Errorf("missing fixture %s", n)
		}
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	a, b := built(t), built(t)
	for i := range a {
		if string(a[i].Record) != string(b[i].Record) || string(a[i].Sidecar) != string(b[i].Sidecar) {
			t.Fatalf("%s differs between two builds", a[i].Name)
		}
	}
}

func TestSidecarsMatchLabelsAndRecords(t *testing.T) {
	for _, f := range built(t) {
		var rec map[string]any
		var sc Sidecar
		if err := json.Unmarshal(f.Record, &rec); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(f.Sidecar, &sc); err != nil {
			t.Fatal(err)
		}
		if rec["eventID"] != sc.EventID {
			t.Errorf("%s: sidecar event id %s, record %v", f.Name, sc.EventID, rec["eventID"])
		}
		if rec["eventType"] == "AwsApiCall" && sc.Write == rec["readOnly"].(bool) {
			t.Errorf("%s: label write=%v but readOnly=%v", f.Name, sc.Write, rec["readOnly"])
		}
		if sc.Actor.Kind == "none" && (sc.Actor.Value != nil || sc.Confidence != "none") {
			t.Errorf("%s: kind none must have a null value and confidence none", f.Name)
		}
		if sc.Clickops && sc.Write && rec["sessionCredentialFromConsole"] != "true" {
			t.Errorf("%s: clickops without a console session", f.Name)
		}
	}
}

func TestSpecThatMatchesNothingFails(t *testing.T) {
	_, err := Build(core.Default, []Spec{{Name: "x", Scenario: "baseline", Event: "NoSuchEvent"}})
	if err == nil || !strings.Contains(err.Error(), `"x"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildErrors(t *testing.T) {
	if _, err := Build(&core.Registry{}, Specs); err == nil {
		t.Fatal("empty registry must fail")
	}
}

func TestVersionAtLeast(t *testing.T) {
	for v, want := range map[string]bool{"1.08": true, "1.10": true, "1.9": true, "1.07": false, "1.0": false, "2.0": true, "x": false, "1.x": false, "a.1": false, "": false} {
		if got := versionAtLeast(v, 1, 8); got != want {
			t.Errorf("versionAtLeast(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestCheckRecordCatchesRealData(t *testing.T) {
	good := `{"eventVersion":"1.08","sourceIPAddress":"203.0.113.9","recipientAccountId":"111111111111","userIdentity":{"arn":"arn:aws:iam::222222222222:user/a","userName":"a@example.com"},"userAgent":"Chrome/130.0.0.0"}`
	if bad := checkRecord([]byte(good)); len(bad) != 0 {
		t.Fatalf("good record flagged: %v", bad)
	}
	for name, rec := range map[string]string{
		"old version": `{"eventVersion":"1.05","sourceIPAddress":"203.0.113.9"}`,
		"account":     `{"eventVersion":"1.10","sourceIPAddress":"203.0.113.9","recipientAccountId":"123456789012"}`,
		"arn account": `{"eventVersion":"1.10","sourceIPAddress":"203.0.113.9","x":"arn:aws:s3::123456789012:b"}`,
		"email":       `{"eventVersion":"1.10","sourceIPAddress":"203.0.113.9","userName":"a@corp.io"}`,
		"ua email":    `{"eventVersion":"1.10","sourceIPAddress":"203.0.113.9","userAgent":"x a@corp.io"}`,
		"ip":          `{"eventVersion":"1.10","sourceIPAddress":"8.8.8.8"}`,
		"inner ip":    `{"eventVersion":"1.10","sourceIPAddress":"203.0.113.9","x":"10.0.0.1"}`,
		"no ip":       `{"eventVersion":"1.10"}`,
		"dns":         `{"eventVersion":"1.10","sourceIPAddress":"evil.example.org"}`,
		"not json":    `{`,
	} {
		if bad := checkRecord([]byte(rec)); len(bad) == 0 {
			t.Errorf("%s: not flagged", name)
		}
	}
	if bad := checkRecord([]byte(`{"eventVersion":"1.10","sourceIPAddress":"autoscaling.amazonaws.com"}`)); len(bad) != 0 {
		t.Errorf("service DNS name flagged: %v", bad)
	}
}

func TestValidateAndVerifyFindProblems(t *testing.T) {
	if err := Validate(t.TempDir()); err == nil {
		t.Error("empty dir must fail")
	}
	if err := Validate(filepath.Join(t.TempDir(), "[")); err == nil {
		t.Error("bad glob must fail")
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ok := `{"eventVersion":"1.10","sourceIPAddress":"203.0.113.9"}`
	write("a.json", ok) // no sidecar
	write("b.json", ok) // sidecar missing keys
	write("b.expected.json", `{"confidence":"sure"}`)
	write("c.json", ok) // sidecar not JSON
	write("c.expected.json", `{`)
	write("orphan.expected.json", `{}`)
	err := Validate(dir)
	if err == nil {
		t.Fatal("expected problems")
	}
	for _, want := range []string{"a.json: no sidecar", "lacks key actor", `confidence "sure"`, "does not parse", "orphan.expected.json: sidecar has no record"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%v", want, err)
		}
	}
	fs := built(t)
	if err := Verify(dir, fs); err == nil {
		t.Error("Verify must fail on an unrelated dir")
	}
	good := t.TempDir()
	if err := Write(good, fs); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(good, fs[0].Name+".json")
	if err := os.WriteFile(p, append(fs[0].Record, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Verify(good, fs); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Errorf("hand edit not caught: %v", err)
	}
}

func TestWriteFailsOnBadDir(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(f, "sub"), nil); err == nil {
		t.Error("mkdir under a file must fail")
	}
	if err := Write(f, built(t)[:1]); err == nil {
		t.Error("writing into a file path must fail")
	}
}

func TestFixtureRejectsIncompleteLabel(t *testing.T) {
	s := Spec{Name: "x"}
	if _, err := s.fixture(map[string]any{}, &core.Label{}); err == nil {
		t.Error("label without attribution must fail")
	}
	id, w := "id", true
	l := &core.Label{EventID: &id, Write: &w, Attribution: &core.Attribution{Kind: "none"}}
	if _, err := s.fixture(map[string]any{"eventID": "other"}, l); err == nil {
		t.Error("mismatched event id must fail")
	}
}
