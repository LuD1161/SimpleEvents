package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// writeConfig writes the built-in default, optionally edited, to a temp file.
func writeConfig(t *testing.T, edit func(string) string) string {
	t.Helper()
	s := string(config.DefaultYAML())
	if edit != nil {
		s = edit(s)
	}
	p := filepath.Join(t.TempDir(), "company.yaml")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigDefaultPrintsTheEmbeddedFile(t *testing.T) {
	r := run(t, "config", "default")
	if r.code != 0 || r.out != string(config.DefaultYAML()) {
		t.Fatalf("code %d, %d bytes", r.code, len(r.out))
	}
}

// Passing the default file explicitly must give exactly the output of passing nothing: the same golden runs,
// all sources, with labels.
func TestExplicitDefaultEqualsBuiltin(t *testing.T) {
	path := writeConfig(t, nil)
	base := []string{"generate", "-n", "2000", "--seed", "7", "--days", "1", "--end", fixed, "--per-scenario", "1",
		"--duplicates", "0.02", "--late", "0.03", "-q"}
	for _, extra := range [][]string{nil, {"--sources", "aws=1,gcp=1,okta=1,github=1,workspace=1"}, {"--profile", "spiky"}} {
		args := append(append([]string{}, base...), extra...)
		l1, l2 := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
		a := run(t, append(args, "--labels", l1)...)
		b := run(t, append(args, "--labels", l2, "--config", path)...)
		la, _ := os.ReadFile(l1)
		lb, _ := os.ReadFile(l2)
		if a.code != 0 || b.code != 0 || a.out != b.out || string(la) != string(lb) || len(la) == 0 {
			t.Fatalf("%v: explicit default differs from built-in (codes %d %d)", extra, a.code, b.code)
		}
	}
	d1, d2 := t.TempDir(), t.TempDir()
	if run(t, "world", "-o", d1).code != 0 || run(t, "world", "-o", d2, "--config", path).code != 0 {
		t.Fatal("world failed")
	}
	w1, _ := os.ReadFile(filepath.Join(d1, "world.json"))
	w2, _ := os.ReadFile(filepath.Join(d2, "world.json"))
	if len(w1) == 0 || string(w1) != string(w2) {
		t.Fatal("world.json differs")
	}
}

func TestConfigLineOnStderr(t *testing.T) {
	r := run(t, "generate", "-n", "50", "--end", fixed, "--scenarios", "none")
	if r.code != 0 || !strings.HasPrefix(r.err, "simple-events: config: built-in default (sha256 ") {
		t.Fatalf("%+v", r)
	}
	path := writeConfig(t, nil)
	r = run(t, "generate", "-n", "50", "--end", fixed, "--scenarios", "none", "--config", path)
	if r.code != 0 || !strings.HasPrefix(r.err, "simple-events: config: "+path+" (sha256 ") {
		t.Fatalf("%+v", r)
	}
	// Quiet keeps warnings (at -n 50 a week the planned changes do not fit, and the run says so) but not the
	// config line.
	if r := run(t, "generate", "-n", "50", "--end", fixed, "--scenarios", "none", "-q"); strings.Contains(r.err, "config:") {
		t.Fatalf("quiet run wrote %q", r.err)
	}
}

func TestConfigShowAndCheck(t *testing.T) {
	r := run(t, "config", "show")
	if r.code != 0 || !strings.Contains(r.out, "handle: priya.sharma") {
		t.Fatalf("%+v", r)
	}
	shown := filepath.Join(t.TempDir(), "shown.yaml")
	if err := os.WriteFile(shown, []byte(r.out), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := run(t, "config", "check", shown); r.code != 0 || !strings.Contains(r.out, ": ok (sha256 ") {
		t.Fatalf("show output does not check: %+v", r)
	}
	bad := writeConfig(t, func(s string) string { return strings.Replace(s, "domain: example.com", "domian: example.com", 1) })
	for _, args := range [][]string{{"config", "check", bad}, {"config", "show", "--config", bad}, {"generate", "--config", bad}, {"world", "--config", bad}} {
		r := run(t, args...)
		if r.code != 1 || !strings.Contains(r.err, bad+":") || !strings.Contains(r.err, `unknown key "domian" in company (did you mean "domain"?)`) {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	if r := run(t, "config", "check", filepath.Join(t.TempDir(), "missing.yaml")); r.code != 1 {
		t.Fatalf("%+v", r)
	}
	for _, args := range [][]string{{"config"}, {"config", "nope"}, {"config", "check"}, {"config", "default", "--config", bad}} {
		if r := run(t, args...); r.code != 2 {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	real := writeConfig(t, func(s string) string { return strings.Replace(s, "domain: example.com", "domain: acme.io", 1) })
	if r := run(t, "config", "check", real); r.code != 1 || !strings.Contains(r.err, "--allow-real-values") {
		t.Fatalf("%+v", r)
	}
	if r := run(t, "config", "check", real, "--allow-real-values"); r.code != 0 {
		t.Fatalf("%+v", r)
	}
}

// A source whose section is left out is unavailable: out of the default mix, and an error when named.
func TestLeftOutSectionMakesSourceUnavailable(t *testing.T) {
	noGCP := writeConfig(t, func(s string) string {
		i, j := strings.Index(s, "# GCP Cloud Audit Logs."), strings.Index(s, "# Okta System Log.")
		return s[:i] + s[j:]
	})
	r := run(t, "generate", "-n", "300", "--end", fixed, "--config", noGCP, "-q")
	if r.code != 0 || strings.Contains(r.out, "gcp.audit") || strings.Contains(r.out, "protoPayload") {
		t.Fatalf("default mix without gcp: %d", r.code)
	}
	r = run(t, "generate", "-n", "300", "--end", fixed, "--config", noGCP, "--sources", "gcp=1")
	if r.code != 1 || !strings.Contains(r.err, `source "gcp" is not available`) {
		t.Fatalf("%+v", r)
	}
}

// A configuration written before the gcp source knew Secret Manager, VPC networks and GKE (default.yaml of aed104f,
// edited; internal/config/testdata) still runs every scenario: the scenarios whose resources it does not configure
// plant nothing instead of failing, and the others plant as usual.
func TestOldGCPConfigRunsAllScenarios(t *testing.T) {
	path := filepath.Join("..", "config", "testdata", "gcp-aed104f.yaml")
	labels := filepath.Join(t.TempDir(), "labels.jsonl")
	r := run(t, "generate", "-n", "5000", "--seed", "1", "--days", "7", "--end", fixed, "--sources", "gcp=1",
		"--scenarios", "all", "--per-scenario", "1", "-q", "--config", path, "--labels", labels)
	if r.code != 0 {
		t.Fatalf("exit %d:\n%s", r.code, r.err)
	}
	b, err := os.ReadFile(labels)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, name := range []string{"gcp_secrets_bulk_access", "gcp_vpc_flow_logs_disabled", "gcp_gke_control_plane_open_to_world",
		"gcp_gke_legacy_abac_enabled"} {
		if strings.Contains(got, `"`+name+`"`) {
			t.Errorf("%s planted without its resources configured", name)
		}
	}
	if !strings.Contains(got, `"gcs_bucket_made_public"`) {
		t.Error("the configured scenarios planted nothing")
	}
}
