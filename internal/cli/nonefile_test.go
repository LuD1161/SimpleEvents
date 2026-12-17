package cli

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/engine"
)

// A scenario file the caller named fails the run when it plants no incident: every incident left out, or the file
// dropped from the plan. Some left out is only a warning.
func TestNoneOfFile(t *testing.T) {
	t.Parallel()
	out := func(sc string, n int) []engine.LeftOut {
		var l []engine.LeftOut
		for range n {
			l = append(l, engine.LeftOut{Scenario: sc, Reason: "no_subject"})
		}
		return l
	}
	plan := engine.Plan{Scenarios: []string{"builtin", "file_a", "file_b"}, PerScenario: 3}
	cases := []struct {
		name    string
		files   []string
		plan    engine.Plan
		left    []engine.LeftOut
		failing string
	}{
		{"all planted", []string{"file_a"}, plan, nil, ""},
		{"some left out", []string{"file_a"}, plan, out("file_a", 2), ""},
		{"a built-in all left out", []string{"file_a"}, plan, out("builtin", 3), ""},
		{"every incident left out", []string{"file_a", "file_b"}, plan, out("file_b", 3), "file_b"},
		{"dropped from the plan", []string{"file_c"}, plan, nil, "file_c"},
		{"no incidents per scenario", []string{"file_a"}, engine.Plan{Scenarios: plan.Scenarios}, nil, "file_a"},
		{"no files", nil, plan, out("builtin", 3), ""},
	}
	// a scenario named in --scenarios is held to the same rule, under its own name
	if err := noneOfFile("scenario", []string{"builtin"}, plan, engine.Placement{LeftOut: out("builtin", 3)}); err == nil || !strings.HasPrefix(err.Error(), "scenario builtin planted no incident") {
		t.Errorf("named scenario with every incident left out: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := noneOfFile("scenario file", tc.files, tc.plan, engine.Placement{LeftOut: tc.left})
			switch {
			case tc.failing == "" && err != nil:
				t.Fatalf("want no error, got %v", err)
			case tc.failing != "" && (err == nil || !strings.Contains(err.Error(), "scenario file "+tc.failing+" planted no incident")):
				t.Fatalf("want %s named as planting nothing, got %v", tc.failing, err)
			}
		})
	}
}
