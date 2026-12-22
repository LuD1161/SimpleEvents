package aws

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The README's "AWS API coverage" table names every service with a captured run, once, with the event sources
// of its calls (the spec's own first: a service whose API is several, as IAM Identity Center's, lists each), the
// number of operations its spec covers and the calls a run replays (the records the replay marks as a call's own,
// not those AWS logs after one). A new service, or a spec that gains or loses a call, fails here until the README
// says so too. A row is a spec's by its first event source and its
// service's name: two specs may share an event source (VPC's operations are EC2's API), and the name tells them
// apart.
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
		// The run is found by the eventSource its spec logs: CloudWatch's (monitoring.amazonaws.com) is not its
		// service's name.
		var sources []string
		for _, s := range strings.Split(cells[1], ",") {
			sources = append(sources, strings.Trim(strings.TrimSpace(s), "`"))
		}
		service := readmeSpec(strings.TrimSpace(cells[0]), sources[0])
		if _, ok := apiSpecSet()[service]; !ok {
			t.Errorf("README lists %s (%s), which has no API run", sources[0], strings.TrimSpace(cells[0]))
			continue
		}
		if seen[service] {
			t.Errorf("README lists %s twice", sources[0])
		}
		seen[service] = true
		spec := apiSpecSet()[service]
		calls := 0
		var own []string // the event sources of the calls, the spec's own first
		for _, st := range apiSteps(spec) {
			if st.call {
				calls++
				if src := apiStepSource(spec, st); !slices.Contains(own, src) && src != spec.Source {
					own = append(own, src)
				}
			}
		}
		slices.Sort(own)
		own = append([]string{spec.Source}, own...)
		if !slices.Equal(sources, own) {
			t.Errorf("README %s event sources %v, the spec's calls go to %v", service, sources, own)
		}
		for _, c := range []struct {
			what string
			cell string
			want int
		}{{"operations", cells[2], len(spec.Operations)}, {"calls replayed per run", cells[3], calls}} {
			if got, err := strconv.Atoi(strings.TrimSpace(c.cell)); err != nil || got != c.want {
				t.Errorf("README %s %s: %q, the spec has %d", service, c.what, strings.TrimSpace(c.cell), c.want)
			}
		}
	}
	for _, service := range apiServices() {
		if !seen[service] {
			t.Errorf("README AWS API coverage table lacks %s (%s)", apiServiceNames[service], apiSpecSet()[service].Source)
		}
	}
}

// readmeSpec is the service of the spec a row of the README's table names: the one whose event source is the
// row's and whose console name ends with the row's name (the README may drop the AWS before it); "" for none.
func readmeSpec(name, source string) string {
	for _, service := range apiServices() {
		if apiSpecSet()[service].Source == source && name != "" && strings.HasSuffix(apiServiceNames[service], name) {
			return service
		}
	}
	return ""
}
