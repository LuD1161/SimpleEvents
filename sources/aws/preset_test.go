package aws

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// monday is 2026-10-26 18:00 UTC, a busy hour.
const monday = end - 6*86400 + 18*3600

// The large-company preset looks like a large account at the volume it is set for (1.2 million events a day):
// hundreds of calls and roles, about 98% reads, and most writes from agents and pipelines, which change nothing.
func TestLargeCompanyShape(t *testing.T) {
	t.Parallel()
	w, err := sdktest.LargeCompanyWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := sdktest.Ctx(3)
	c.World = w
	const n = 100000
	it, err := sdktest.Generate(c, sdktest.Plan{Count: n, Start: monday, End: monday + 2*3600, Mix: []sdktest.Weighted{{Name: "aws", Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	calls, roles := map[string]bool{}, map[string]bool{}
	var events, reads, noise float64
	for _, e := range it {
		if e.NoEvent || e.Source != Kind {
			continue
		}
		r := rec(*e)
		events++
		calls[str(r, "eventSource")+":"+str(r, "eventName")] = true
		if arn := str(sub(sub(sub(r, "userIdentity"), "sessionContext"), "sessionIssuer"), "arn"); arn != "" {
			roles[arn] = true
		}
		if ro, _ := r["readOnly"].(bool); ro {
			reads++
		} else if len(e.Changes) == 0 {
			noise++
			if name := str(r, "eventName"); e.Label.Write != nil && *e.Label.Write && truthExempt[name] == "" && e.Label.Lookalike != "api_run" {
				t.Errorf("%s changes something but has no truth row", name)
			}
		}
	}
	t.Logf("%.0f events, %d calls, %d roles, read-only %.4f, %.3f of writes change nothing", events, len(calls), len(roles), reads/events, noise/(events-reads))
	if len(calls) < 300 {
		t.Errorf("%d different calls, want at least 300", len(calls))
	}
	if len(roles) < 250 {
		t.Errorf("%d calling roles, want at least 250", len(roles))
	}
	if s := reads / events; s < 0.97 || s > 0.99 {
		t.Errorf("read-only share %.4f, want about 0.98", s)
	}
	if s := noise / (events - reads); s <= 0.5 {
		t.Errorf("%.3f of writes change nothing, want more than half", s)
	}
}
