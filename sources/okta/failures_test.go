package okta

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// Failed sign-ins in the default baseline: employees mistype their password now and then (a small share of their
// sign-ins, not a quarter), and a trickle of failures for company addresses comes from outside the company's
// networks (credential stuffing and password spraying noise every internet-facing Okta org receives). Those are
// background, not incidents: scenario baseline, no detection, no attribution to the employee whose address was
// tried, and marked noise credential_stuffing so a scorer treats an alert on them as neither hit nor false alarm.
// Nothing else carries the mark.
func TestDefaultFailedSignIns(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(3)
	var company []netip.Prefix // the networks employees work from
	for _, n := range []string{"people", "vpn", "carrier", "hotels"} {
		p, _ := c.World.ByName(n)
		company = append(company, p)
	}
	inCompany := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		return err == nil && slices.ContainsFunc(company, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	var starts, employeeFails, outsideFails int
	for _, e := range runBaseline(c, 20000, 30) {
		r := rec(e)
		if r["eventType"] != "user.session.start" {
			if e.Label.Noise != "" {
				t.Fatalf("%s marked noise", r["eventType"])
			}
			continue
		}
		starts++
		if at(r, "outcome.result") != "FAILURE" {
			continue
		}
		ip, _ := at(r, "client.ipAddress").(string)
		if inCompany(ip) {
			employeeFails++
			if e.Label.Noise != "" {
				t.Fatalf("an employee's own failed sign-in is marked noise: %+v", e.Label)
			}
			continue
		}
		if e.Label.Noise != NoiseCredentialStuffing {
			t.Fatalf("outside failure noise %q, want %q", e.Label.Noise, NoiseCredentialStuffing)
		}
		outsideFails++
		if e.Label.Scenario != "baseline" || e.Label.Incident != nil || len(e.Label.Detections) > 0 {
			t.Fatalf("outside failure is labelled: %+v", e.Label)
		}
		if a := e.Label.Attribution; a == nil || a.Kind != "none" {
			t.Fatalf("outside failure attributed to %+v, want kind none", a)
		}
		if !strings.HasSuffix(at(r, "actor.alternateId").(string), "@"+c.World.Domain) {
			t.Fatalf("outside failure for %v, want a company address", at(r, "actor.alternateId"))
		}
		if r["device"] != nil {
			t.Fatalf("outside failure reports the employee's device: %v", r["device"])
		}
	}
	if starts == 0 {
		t.Fatal("no user.session.start in the baseline")
	}
	if share := float64(employeeFails) / float64(starts); share > 0.10 {
		t.Errorf("%d of %d sign-ins (%.1f%%) are failures by employees from company addresses, want at most 10%%", employeeFails, starts, 100*share)
	}
	if outsideFails == 0 {
		t.Errorf("no failed sign-in from outside the company's networks in %d sign-ins", starts)
	}
}
