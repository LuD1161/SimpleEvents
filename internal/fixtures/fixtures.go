// Package fixtures picks a curated set of CloudTrail records out of a pinned SimpleEvents run and pairs each
// with a sidecar holding the ground-truth attribution, so a consumer can test against realistic,
// synthetic records without importing this repository.
//
// Nothing here writes a record by hand: every record and every label value comes from the generator. The
// specs below only say which generated event to keep and what to call the file.
package fixtures

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/engine"
)

// Pinned generator inputs. Changing any of them changes every fixture, so they are constants and the README
// of the consumer repo records them.
const (
	Seed  = 1
	Count = 3000
	End   = "2026-11-01T00:00:00Z"
	Days  = 7
	Per   = 3 // incidents per scenario
)

// Spec says which generated event becomes a fixture: the first event in delivery order that matches Scenario,
// Incident (when set) and Match (when set).
type Spec struct {
	Name     string // file name without extension
	Why      string // what the record shows, for the README
	Scenario string
	Incident string // exact incident id, "" for any
	Event    string // eventName
	Match    func(rec map[string]any, l *core.Label) bool
}

// Sidecar is the expected attribution for one fixture, mapped from the generator's label.
type Sidecar struct {
	EventID          string   `json:"event_id"`
	Scenario         string   `json:"scenario"`
	Why              string   `json:"why"`
	Write            bool     `json:"write"`
	Actor            Actor    `json:"actor"`
	Confidence       string   `json:"confidence"`
	Clickops         bool     `json:"clickops"`
	PlannedInCode    *bool    `json:"planned_in_code"`
	ActorIsPlatform  bool     `json:"actor_is_platform"`
	Via              []string `json:"via,omitempty"`
	SessionName      string   `json:"session_name,omitempty"`
	AmbiguousBetween []string `json:"ambiguous_between,omitempty"`
	Detections       []string `json:"detections"`
}

// Actor is who a perfect system names. Value is null when Kind is none.
type Actor struct {
	Kind  string  `json:"kind"`
	Value *string `json:"value"`
}

// Fixture is one selected record with its sidecar.
type Fixture struct {
	Name    string
	Record  []byte // indented JSON, newline-terminated
	Sidecar []byte
}

func str(m map[string]any, path ...string) string {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	s, _ := cur.(string)
	return s
}

func issuer(rec map[string]any) string {
	return str(rec, "userIdentity", "sessionContext", "sessionIssuer", "userName")
}

func idType(rec map[string]any) string { return str(rec, "userIdentity", "type") }

func ssoRole(prefix string) func(map[string]any, *core.Label) bool {
	return func(r map[string]any, _ *core.Label) bool {
		return idType(r) == "AssumedRole" && strings.HasPrefix(issuer(r), prefix)
	}
}

func issuerIs(name string) func(map[string]any, *core.Label) bool {
	return func(r map[string]any, _ *core.Label) bool { return issuer(r) == name }
}

func typeIs(t string) func(map[string]any, *core.Label) bool {
	return func(r map[string]any, _ *core.Label) bool { return idType(r) == t }
}

// Specs is the curated set, in file-name order.
var Specs = []Spec{
	{Name: "asg_run_instances", Scenario: "baseline", Event: "RunInstances", Match: issuerIs("AWSServiceRoleForAutoScaling"),
		Why: "EC2 RunInstances made by Auto Scaling through its service-linked role (invokedBy and sourceIPAddress name the service, no tlsDetails): an AWS service, not a person"},
	{Name: "aws_account_cross_account_assume", Scenario: "baseline", Event: "AssumeRole", Match: typeIs("AWSAccount"),
		Why: "Another account assumes a role here: userIdentity type AWSAccount names only that account and a principal id, so nobody can be attributed from this record"},
	{Name: "aws_service_assume_role", Scenario: "baseline", Event: "AssumeRole", Match: typeIs("AWSService"),
		Why: "An AWS service principal (Lambda or ECS tasks) assumes its workload role: type AWSService, no tlsDetails; a service, not a person"},
	{Name: "clickops_console_signin", Scenario: "clickops_managed_resource", Event: "ConsoleLogin", Match: ssoRole("AWSReservedSSO_"),
		Why: "SSO console sign-in (tlsDetails present) that precedes the ClickOps change"},
	{Name: "clickops_console_write", Scenario: "clickops_managed_resource", Event: "AuthorizeSecurityGroupIngress", Match: ssoRole("AWSReservedSSO_"),
		Why: "Console session (sessionCredentialFromConsole true) opens a security group that Terraform manages"},
	{Name: "gha_oidc_assume_role", Scenario: "ci_terraform_apply", Incident: "ci_terraform_apply-1", Event: "AssumeRoleWithWebIdentity",
		Why: "GitHub Actions assumes the CI role over OIDC; the subject names the repo and ref"},
	{Name: "gha_oidc_followup_put_role_policy", Scenario: "ci_terraform_apply", Incident: "ci_terraform_apply-1", Event: "PutRolePolicy",
		Why: "Follow-up write made with the OIDC-assumed CI role, on a Terraform-managed role"},
	{Name: "gha_oidc_followup_update_function_configuration", Scenario: "ci_terraform_apply", Incident: "ci_terraform_apply-1", Event: "UpdateFunctionConfiguration20150331v2",
		Why: "Second follow-up write from the same CI session, on a Terraform-managed function"},
	{Name: "iam_user_key_create_access_key", Scenario: "iam_privilege_escalation", Incident: "iam_privilege_escalation-1", Event: "CreateAccessKey",
		Why: "A long-lived IAM user key mints another key"},
	{Name: "iam_user_key_create_user", Scenario: "iam_privilege_escalation", Incident: "iam_privilege_escalation-1", Event: "CreateUser",
		Why: "A long-lived IAM user key creates a new IAM user"},
	{Name: "iam_user_key_describe", Scenario: "baseline", Event: "DescribeInstances", Match: typeIs("IAMUser"),
		Why: "Read-only call signed by an IAM user access key"},
	{Name: "iam_user_key_put_parameter_unattributed", Scenario: "unattributed_change", Event: "PutParameter",
		Why: "An untagged service IAM user changes an SSM parameter: there is nobody to attribute it to"},
	{Name: "platform_remediation", Scenario: "platform_remediation", Event: "PutBucketPublicAccessBlock",
		Why: "The remediation tool under test blocks public access with its own role: attribute to the platform, never alert"},
	{Name: "role_chaining_write", Scenario: "role_chaining", Event: "UpdateFunctionCode20150331v2",
		Why: "Write by the second role in a chain; sessionIssuer shows only that role, the person is found by walking the earlier AssumeRole calls"},
	{Name: "root_console_login", Scenario: "root_account_used", Event: "ConsoleLogin",
		Why: "Root console sign-in"},
	{Name: "root_create_access_key", Scenario: "root_account_used", Event: "CreateAccessKey",
		Why: "Root creates an access key"},
	{Name: "s3_delete_public_access_block", Scenario: "s3_bucket_made_public", Event: "DeleteBucketPublicAccessBlock",
		Why: "Public access block removed from a bucket by an SSO administrator on the CLI"},
	{Name: "s3_put_bucket_policy_public", Scenario: "s3_bucket_made_public", Event: "PutBucketPolicy",
		Why: "Bucket policy with Principal \"*\" granting s3:GetObject"},
	{Name: "sso_cli_describe", Scenario: "baseline", Event: "DescribeVpcs", Match: ssoRole("AWSReservedSSO_ReadOnlyAccess"),
		Why: "Read-only Describe call from an SSO ReadOnlyAccess CLI session"},
	{Name: "sso_cli_write_not_managed", Scenario: "baseline", Event: "PutBucketTagging", Match: ssoRole("AWSReservedSSO_PowerUserAccess"),
		Why: "Write from an SSO CLI session (aws-cli user agent, no console flag) on a resource Terraform does not manage"},
	{Name: "sso_console_login", Scenario: "baseline", Event: "ConsoleLogin", Match: ssoRole("AWSReservedSSO_"),
		Why: "SSO console sign-in; carries tlsDetails"},
	{Name: "sso_stop_logging", Scenario: "cloudtrail_logging_disabled", Event: "StopLogging",
		Why: "An SSO administrator stops the organisation trail"},
	{Name: "terraform_ci_role_write", Scenario: "baseline", Event: "PutParameter", Match: issuerIs("github-actions-terraform"),
		Why: "Terraform apply through the CI role on a managed resource, outside an incident"},
	{Name: "username_session_write", Scenario: "username_session", Event: "UpdateFunctionCode20150331v2",
		Why: "AssumedRole session named like a username with no mapping to a person: do not guess"},
}

func plan() (engine.Plan, error) {
	end, err := time.Parse(time.RFC3339, End)
	if err != nil {
		return engine.Plan{}, fmt.Errorf("parse end: %w", err)
	}
	e := float64(end.UnixNano()) / 1e9
	return engine.Plan{Count: Count, Start: e - Days*86400, End: e,
		Mix: []core.Weighted{{Name: "aws", Weight: 1}}, PerScenario: Per}, nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Build runs the pinned generation and returns one fixture per spec. It fails when a spec matches nothing, so
// a generator change that drops a case is loud rather than silent.
func Build(reg *core.Registry, specs []Spec) ([]Fixture, error) {
	p, err := plan()
	if err != nil {
		return nil, err
	}
	p.Scenarios = reg.Selectable(map[string]bool{"aws": true})
	events, err := engine.Generate(reg, core.NewCtx(Seed), p)
	if err != nil {
		return nil, fmt.Errorf("generate: %w", err)
	}
	found := make([]*Fixture, len(specs))
	for _, e := range events {
		if e.NoEvent {
			continue
		}
		var rec map[string]any
		raw, err := json.Marshal(e.Record)
		if err != nil {
			return nil, fmt.Errorf("marshal record: %w", err)
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("unmarshal record: %w", err)
		}
		for i, s := range specs {
			if found[i] != nil || !s.matches(rec, &e.Label) {
				continue
			}
			f, err := s.fixture(rec, &e.Label)
			if err != nil {
				return nil, err
			}
			found[i] = f
		}
	}
	out := make([]Fixture, 0, len(specs))
	for i, f := range found {
		if f == nil {
			return nil, fmt.Errorf("spec %q matched no generated event", specs[i].Name)
		}
		out = append(out, *f)
	}
	return out, nil
}

func (s Spec) matches(rec map[string]any, l *core.Label) bool {
	if l.Scenario != s.Scenario || str(rec, "eventName") != s.Event {
		return false
	}
	if s.Incident != "" && (l.Incident == nil || *l.Incident != s.Incident) {
		return false
	}
	return s.Match == nil || s.Match(rec, l)
}

func (s Spec) fixture(rec map[string]any, l *core.Label) (*Fixture, error) {
	if l.Attribution == nil || l.EventID == nil || l.Write == nil {
		return nil, fmt.Errorf("%s: label lacks attribution, event id or write flag", s.Name)
	}
	a := l.Attribution
	sc := Sidecar{
		EventID: *l.EventID, Scenario: l.Scenario, Why: s.Why, Write: *l.Write,
		Actor:      Actor{Kind: a.Kind},
		Confidence: a.Confidence, Clickops: l.Clickops, PlannedInCode: l.PlannedInCode,
		ActorIsPlatform: l.ActorIsPlatform, Via: a.Via, SessionName: a.SessionName,
		AmbiguousBetween: a.AmbiguousBetween, Detections: append([]string{}, l.Detections...),
	}
	if a.Value != "" {
		v := a.Value
		sc.Actor.Value = &v
	}
	if got := str(rec, "eventID"); got != sc.EventID {
		return nil, fmt.Errorf("%s: label event id %s does not match record %s", s.Name, sc.EventID, got)
	}
	r, err := marshal(rec)
	if err != nil {
		return nil, err
	}
	side, err := marshal(sc)
	if err != nil {
		return nil, err
	}
	return &Fixture{Name: s.Name, Record: r, Sidecar: side}, nil
}

// Write puts <name>.json and <name>.expected.json for every fixture into dir, creating it when needed. Files
// not belonging to the set are left alone.
func Write(dir string, fs []Fixture) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	var errs []error
	for _, f := range fs {
		errs = append(errs,
			os.WriteFile(filepath.Join(dir, f.Name+".json"), f.Record, 0o644),
			os.WriteFile(filepath.Join(dir, f.Name+".expected.json"), f.Sidecar, 0o644))
	}
	return errors.Join(errs...)
}
