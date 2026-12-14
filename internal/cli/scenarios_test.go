package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

const scenarioTestdata = "../scenario/testdata"

func TestScenariosCheck(t *testing.T) {
	ok := filepath.Join(scenarioTestdata, "valid", "ex2_revoked_key_used.scenario.yaml")
	tele := filepath.Join(t.TempDir(), "tele.json")
	r := run(t, "scenarios", "check", ok, "--telemetry", tele)
	if r.code != 0 || !strings.Contains(r.out, "ok (revoked_key_used)") || !strings.Contains(r.out, "MaxSpan 30m0s") {
		t.Fatalf("check of a valid file: %+v", r)
	}
	b, err := os.ReadFile(tele)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string][]map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || len(doc["scenario_check"]) != 1 || doc["scenario_check"][0]["phase_us"] == nil {
		t.Fatalf("telemetry: %v %s", err, b)
	}
	bad := filepath.Join(scenarioTestdata, "mutations", "S-STATE-003_1.scenario.yaml")
	r = run(t, "scenarios", "check", bad)
	if r.code != 1 || !strings.Contains(r.out, "error[S-STATE-003]") || !strings.Contains(r.out, "S-STATE-003_1.scenario.yaml:") {
		t.Fatalf("check of a bad file: %+v", r)
	}
	frag := filepath.Join(scenarioTestdata, "valid", "assume_role.fragment.yaml")
	if r := run(t, "scenarios", "check", frag); r.code != 0 || !strings.Contains(r.out, "fragment parsed") {
		t.Fatalf("check of a fragment: %+v", r)
	}
	if r := run(t, "scenarios", "check", filepath.Join(t.TempDir(), "missing.scenario.yaml")); r.code != 1 {
		t.Fatalf("check of a missing file: %+v", r)
	}
}

func TestScenariosCheckUnverified(t *testing.T) {
	f := filepath.Join(scenarioTestdata, "valid_unverified", "r3_case04_role_chain_expiry_reassume.scenario.yaml")
	if r := run(t, "scenarios", "check", f); r.code != 1 || !strings.Contains(r.out, "plan: ") || !strings.Contains(r.out, "S-STATE-011") {
		t.Fatalf("without the switch: %+v", r)
	}
	if r := run(t, "scenarios", "check", "--allow-unverified-outcomes", f); r.code != 0 {
		t.Fatalf("with the switch: %+v", r)
	}
	// the configuration key decides when the flag is not given
	cfg := filepath.Join(t.TempDir(), "allow.yaml")
	src := strings.Replace(string(config.DefaultYAML()), "allow_unverified_outcomes: false", "allow_unverified_outcomes: true", 1)
	if err := os.WriteFile(cfg, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "scenarios", "check", "--config", cfg, f); r.code != 0 {
		t.Fatalf("with the configuration key: %+v", r)
	}
	if r := run(t, "scenarios", "check", "--config", filepath.Join(t.TempDir(), "missing.yaml"), f); r.code == 0 {
		t.Fatalf("a missing configuration: %+v", r)
	}
}

func TestScenariosListSchemaPlan(t *testing.T) {
	r := run(t, "scenarios", "check", "--list")
	for _, want := range []string{"aws schema 1", "aws.s3.bucket", "public_read", "AWS IAM Identity Center", "github schema 1", "aws.iam.ListUsers", "[no generator renders it yet]"} {
		if !strings.Contains(r.out, want) {
			t.Fatalf("check --list lacks %q", want)
		}
	}
	if r := run(t, "scenarios", "check", "--list", "x"); r.code != 2 {
		t.Fatalf("check --list FILE: %+v", r)
	}
	if r := run(t, "scenarios", "check"); r.code != 2 {
		t.Fatalf("check without a file: %+v", r)
	}
	r = run(t, "scenarios", "schema")
	if r.code != 0 || !strings.Contains(r.out, `"$schema": "https://json-schema.org/draft/2020-12/schema"`) {
		t.Fatalf("schema: code %d", r.code)
	}
	out := filepath.Join(t.TempDir(), "s.json")
	if r := run(t, "scenarios", "schema", "--out", out); r.code != 0 {
		t.Fatalf("schema --out: %+v", r)
	}
	if b, err := os.ReadFile(out); err != nil || !json.Valid(b) {
		t.Fatalf("schema --out wrote no JSON: %v", err)
	}
	if r := run(t, "scenarios", "schema", "x"); r.code != 2 {
		t.Fatalf("schema x: %+v", r)
	}
	if r := run(t, "scenarios", "plan", "f.scenario.yaml"); r.code != 2 || !strings.Contains(r.err, "lifecycle M2") {
		t.Fatalf("plan: %+v", r)
	}
	if r := run(t, "scenarios", "plan"); r.code != 2 {
		t.Fatalf("plan without a file: %+v", r)
	}
}
