package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
)

// The badges carry the registry's counts, the numbers `simple-events scenarios` and the coverage table show.
func TestBadges(t *testing.T) {
	b := Badges(core.Default)
	ns, nsc := len(core.Default.Sources()), len(core.Default.Scenarios())
	for _, want := range []string{
		fmt.Sprintf("badge/log%%20sources-%d-", ns), fmt.Sprintf("alt=\"%d log sources\"", ns),
		fmt.Sprintf("badge/scenarios-%d-", nsc), fmt.Sprintf("alt=\"%d scenarios\"", nsc),
	} {
		if !strings.Contains(b, want) {
			t.Errorf("badges lack %q:\n%s", want, b)
		}
	}
}

// scenarioCounts are the numbers the prose of README.md and docs/scenarios.md quotes about the scenarios.
type scenarioCounts struct {
	total      int // every scenario `simple-events scenarios` lists
	optIn      int // planted only when named: `--scenarios all` leaves them out
	changes    int // the change stories, names starting "change."
	defaultAll int // what `--scenarios all` plants with the built-in source mix
	optSources int // what `--scenarios all` adds once the opt-in sources are in --sources
}

func countScenarios(t *testing.T, reg *core.Registry) scenarioCounts {
	t.Helper()
	mix := config.Default().Mix
	weight := map[string]float64{"aws": mix.AWS, "gcp": mix.GCP, "okta": mix.Okta, "github": mix.GitHub, "workspace": mix.Workspace}
	inDefault := map[string]bool{}
	for _, src := range reg.Sources() {
		w, ok := weight[src.Name()]
		if !ok {
			t.Fatalf("source %q has no weight in the default mix; extend this test", src.Name())
		}
		inDefault[src.Kind()] = w > 0
	}
	var c scenarioCounts
	for _, s := range reg.Scenarios() {
		c.total++
		if strings.HasPrefix(s.Name, "change.") {
			c.changes++
		}
		if s.OptIn {
			c.optIn++
			continue
		}
		all := true
		for _, k := range strings.Split(s.Source, "+") {
			all = all && inDefault[k]
		}
		if all {
			c.defaultAll++
		} else {
			c.optSources++
		}
	}
	return c
}

// The scenario counts written in prose must agree with the registry, as the generated badges and tables do. A
// sentence rewritten so that a phrase below no longer appears fails here too: update the phrase with it.
func TestProseScenarioCounts(t *testing.T) {
	c := countScenarios(t, core.Default)
	root := filepath.Join("..", "..")
	for file, phrases := range map[string][]string{
		"README.md": {
			fmt.Sprintf("- %d scenarios you can plant", c.total),
			fmt.Sprintf("plants three incidents in each of the %d scenarios", c.defaultAll),
		},
		"docs/scenarios.md": {
			fmt.Sprintf("%d scenarios across all five sources", c.total),
			fmt.Sprintf("a default run plants %d of the %d scenarios", c.defaultAll, c.total),
			fmt.Sprintf("the %d GitHub and Workspace ones", c.optSources),
			fmt.Sprintf("The other %d scenarios are opt-in", c.optIn),
			fmt.Sprintf("the %d change stories", c.changes),
		},
	} {
		b, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		doc := strings.Join(strings.Fields(string(b)), " ") // a phrase may wrap across lines
		for _, p := range phrases {
			if !strings.Contains(doc, p) {
				t.Errorf("%s: no %q; fix the count in the text (counts: %+v)", file, p, c)
			}
		}
	}
	if c.total != c.optIn+c.defaultAll+c.optSources {
		t.Fatalf("counts do not add up: %+v", c)
	}
}
