package aws

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

// The README's "AWS API coverage" table names every service with a captured run, once, with the number of
// operations its spec covers and the calls a run replays (the records the replay marks as a call's own, not
// those AWS logs after one). A new service, or a spec that gains or loses a call, fails here until the README
// says so too.
func TestReadmeAPICoverageTable(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(raw), "\n## AWS API coverage\n")
	if !ok {
		t.Fatal(`README has no "## AWS API coverage" section`)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	seen := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 4 || !strings.Contains(cells[1], ".amazonaws.com") {
			continue
		}
		source := strings.Trim(strings.TrimSpace(cells[1]), "`")
		// The run is found by the eventSource its spec logs: CloudWatch's (monitoring.amazonaws.com) is not its
		// service's name.
		service, spec, ok := "", (*apispec.Spec)(nil), false
		for name, s := range apiSpecSet() {
			if s.Source == source {
				service, spec, ok = name, s, true
			}
		}
		if !ok {
			t.Errorf("README lists %s, which has no API run", source)
			continue
		}
		if seen[service] {
			t.Errorf("README lists %s twice", source)
		}
		seen[service] = true
		calls := 0
		for _, st := range apiSteps(spec) {
			if st.call {
				calls++
			}
		}
		for _, c := range []struct {
			what string
			cell string
			want int
		}{{"operations", cells[2], len(spec.Operations)}, {"calls replayed per run", cells[3], calls}} {
			if got, err := strconv.Atoi(strings.TrimSpace(c.cell)); err != nil || got != c.want {
				t.Errorf("README %s %s: %q, the spec has %d", source, c.what, strings.TrimSpace(c.cell), c.want)
			}
		}
	}
	for _, service := range apiServices() {
		if !seen[service] {
			t.Errorf("README AWS API coverage table lacks %s", apiSpecSet()[service].Source)
		}
	}
}
