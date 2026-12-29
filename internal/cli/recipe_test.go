package cli

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// The role-session recipe in docs/configuration.md does what it says: thousands of pod sessions, about one in ten
// of which makes a change. It runs at a twelfth of the documented length and count.
func TestRoleSessionRecipe(t *testing.T) {
	doc, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(doc), "<!-- recipe: role-sessions")
	_, rest, found2 := strings.Cut(rest, "```yaml\n")
	recipe, _, found3 := strings.Cut(rest, "```")
	if !found || !found2 || !found3 {
		t.Fatal("no role-sessions recipe in docs/configuration.md")
	}
	generated, baseline, ok := strings.Cut(recipe, "  baseline:\n")
	generated, isAWS := strings.CutPrefix(generated, "aws:\n")
	events, eks, ok2 := strings.Cut(baseline, "    eks:\n")
	if !ok || !ok2 || !isAWS {
		t.Fatalf("the recipe has another layout:\n%s", recipe)
	}
	// the edits the page describes, made to the default configuration
	const anchor = "  # Routine CloudTrail traffic: what fills the slots"
	const oldEvents = "    events:                        # what a routine event is (sum to 1)\n      reads: 1                     # read-only calls; real CloudTrail is read-heavy\n"
	const sets = "    permission_sets:  "
	def := string(config.DefaultYAML())
	for _, a := range []string{anchor, oldEvents, sets} {
		if strings.Count(def, a) != 1 {
			t.Fatalf("the default configuration has %q %d times", a, strings.Count(def, a))
		}
	}
	yaml := strings.NewReplacer(anchor, generated+anchor, oldEvents, events, sets, "    eks:\n"+eks+sets).Replace(def)
	dir := t.TempDir()
	cfg, out, truth := filepath.Join(dir, "c.yaml"), filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "t.jsonl")
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runDefault(t, t.Context(), nil, "generate", "--config", cfg, "--sources", "aws=1", "--seed", "1", "-n", "50000", "-q",
		"--start", "2026-12-14T00:00:00Z", "--end", "2026-12-14T06:00:00Z", "-o", out, "--timeline-truth", truth); r.code != 0 {
		t.Fatalf("generate: code %d: %s", r.code, r.err)
	}
	lines := func(path string, visit func(map[string]any)) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Fatal(err)
			}
			visit(m)
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	changed := map[any]bool{}
	lines(truth, func(m map[string]any) { changed[m["source_event_id"]] = true })
	opened, withChange := map[any]bool{}, map[any]bool{}
	lines(out, func(m map[string]any) {
		if m["eventName"] == "AssumeRoleWithWebIdentity" {
			opened[m["responseElements"].(map[string]any)["credentials"].(map[string]any)["accessKeyId"]] = true
		} else if u, _ := m["userIdentity"].(map[string]any); changed[m["eventID"]] && opened[u["accessKeyId"]] {
			withChange[u["accessKeyId"]] = true
		}
	})
	share := float64(len(withChange)) / float64(len(opened))
	if len(opened) < 5000 || share < 0.08 || share > 0.12 {
		t.Fatalf("%d sessions, %.3f with a change; the recipe says one in ten", len(opened), share)
	}
}
