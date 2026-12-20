package gcp

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// busyStreams is a world whose System Event and Policy Denied sequences come often, so a few weeks show each.
func busyStreams(edit func(c *cfg.Config)) *sdk.World {
	return worldWith(func(c *cfg.Config) {
		r := 20.0
		s := c.GCP.AuditStreams
		s.SystemEvent.Rate = cfg.Rate{PerWeek: &r}
		s.SystemEvent.Calls = []cfg.Weighted{{Call: seMigrate, Weight: 1}, {Call: seHostError, Weight: 1}}
		s.Policy.CIDenials.Rate = cfg.Rate{PerWeek: &r}
		s.Policy.OrgPolicyDry.Rate = cfg.Rate{PerWeek: &r}
		if edit != nil {
			edit(c)
		}
	})
}

// streamLog is the audit log type of e: activity, data_access, system_event or policy.
func streamLog(e sdk.Ev) string {
	_, typ, _ := strings.Cut(e.Log, "%2F")
	return typ
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// conforms fails t when the record does not decode into Google's LogEntry and AuditLog types, unknown fields rejected.
func conforms(t *testing.T, e sdk.Ev) {
	t.Helper()
	b, err := json.Marshal(e.Record)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range conformance.GCP(b) {
		t.Fatalf("%s: %s\n%s", v.Check, v.Detail, b)
	}
}

// System Event entries: a host event on a configured instance, by Google's system principal, severity INFO, no
// change; a host error is followed by the automatic restart of the same instance.
func TestSystemEventEntries(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(41, busyStreams(nil))
	evs := weeks(c, 20000, 240)
	instances := map[string]bool{}
	for _, r := range c.World.Res("google_compute_instance", sdk.Query{}) {
		instances[r.ARN] = true
	}
	n := map[string]int{}
	pending := map[string]int{} // host errors not yet followed by their restart, per instance
	for _, e := range evs {
		if streamLog(e) != streamSystemEvent {
			continue
		}
		conforms(t, e)
		p, rec := payload(t, e), e.Record.(map[string]any)
		m, rn := p["methodName"].(string), p["resourceName"].(string)
		n[m]++
		if !instances[rn] || rec["severity"] != "INFO" || get(p, "authenticationInfo.principalEmail") != systemPrincipal ||
			get(rec, "resource.type") != "gce_instance" || p["authorizationInfo"] != nil || p["request"] != nil ||
			get(p, "requestMetadata.callerIp") != nil {
			t.Fatalf("system event %s: %v", m, rec)
		}
		l := e.Label
		if *l.Write || l.Attribution.Kind != "gcp_service" || l.Attribution.Value != systemPrincipal || len(e.Changes) != 0 || l.Lookalike != "" {
			t.Fatalf("system event label %+v, changes %v", l, e.Changes)
		}
		switch m {
		case seHostError:
			pending[rn]++
		case seRestart:
			if pending[rn] == 0 {
				t.Fatalf("automatic restart of %s without a host error before it", rn)
			}
			pending[rn]--
		}
	}
	if n[seMigrate] == 0 || n[seHostError] == 0 || n[seRestart] != n[seHostError] {
		t.Fatalf("system events %v", n)
	}
	for m := range n {
		if !slices.Contains(systemEventMethods, m) {
			t.Fatalf("system event method %s", m)
		}
	}
}

// Policy Denied entries: VPC Service Controls denials on the prod project, by CI (the lookalike), and organization
// policy dry-run violations, each in its documented shape, refused, never a change.
func TestPolicyDeniedEntries(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(43, busyStreams(nil))
	evs := weeks(c, 20000, 240)
	num := c.World.GCPProjects[c.World.GCPProd]
	perimeter := "accessPolicies/123456789/servicePerimeters/prod_perimeter"
	var vpcsc, dry int
	for _, e := range evs {
		if streamLog(e) != streamPolicy {
			continue
		}
		conforms(t, e)
		p, rec := payload(t, e), e.Record.(map[string]any)
		l := e.Label
		if *l.Write || len(e.Changes) != 0 || len(l.Detections) != 0 || get(p, "status.code") != float64(7) ||
			get(rec, "resource.type") != "audited_resource" || get(rec, "resource.labels.method") != p["methodName"] ||
			get(rec, "resource.labels.service") != p["serviceName"] || p["authorizationInfo"] != nil {
			t.Fatalf("policy entry %v, label %+v", rec, l)
		}
		switch get(p, "metadata.@type") {
		case vpcscType:
			vpcsc++
			uid := get(p, "metadata.vpcServiceControlsUniqueId").(string)
			if rec["severity"] != "ERROR" || p["resourceName"] != "projects/"+num || e.Account != c.World.GCPProd ||
				get(p, "status.message") != vpcscMessage+uid || len(uid) != 54 ||
				get(p, "status.details.0.@type") != "type.googleapis.com/google.rpc.PreconditionFailure" ||
				get(p, "status.details.0.violations.0.type") != "VPC_SERVICE_CONTROLS" || get(p, "status.details.0.violations.0.description") != uid ||
				get(p, "metadata.violationReason") != "NO_MATCHING_ACCESS_LEVEL" ||
				get(p, "metadata.securityPolicyInfo.servicePerimeterName") != perimeter ||
				get(p, "metadata.securityPolicyInfo.organizationId") != "111111111111" ||
				get(p, "metadata.ingressViolations.0.servicePerimeter") != perimeter ||
				get(p, "metadata.ingressViolations.0.targetResource") != "projects/"+num {
				t.Fatalf("VPC-SC denial %v", rec)
			}
			// The benign denials are the CI lookalike: Terraform through workload identity from the CI network.
			if l.Lookalike != "vpc_sc_ci_denial" || l.Attribution.Kind != "repo" ||
				get(p, "authenticationInfo.serviceAccountDelegationInfo.0.principalSubject") == nil {
				t.Fatalf("baseline VPC-SC denial label %+v", l)
			}
		case orgDryRunType:
			dry++
			if rec["severity"] != "WARNING" || p["methodName"] != orgDryRunMethod || p["serviceName"] != orgDryRunService ||
				!strings.HasPrefix(p["resourceName"].(string), "projects/example-") || get(p, "status.message") != "PERMISSION_DENIED" ||
				len(get(p, "authenticationInfo").(map[string]any)) != 0 || get(p, "metadata.liveResult") != "ALLOWED" ||
				get(p, "metadata.dryRunResult") != "DENIED" || get(p, "metadata.constraint") != "constraints/gcp.restrictServiceUsage" ||
				get(p, "metadata.checkedValue") != orgDryRunService || l.Attribution.Kind != "none" {
				t.Fatalf("dry-run violation %v %+v", rec, l)
			}
		default:
			t.Fatalf("policy entry with metadata %v", get(p, "metadata"))
		}
	}
	if vpcsc == 0 || dry == 0 {
		t.Fatalf("VPC-SC denials %d, dry-run violations %d", vpcsc, dry)
	}
}

// The planted probe: a stolen key of a prod service account, from an unfamiliar network, denied on every call, each
// denial labelled with the detection; the lookalike comes from the CI network instead.
func TestPerimeterProbeScenario(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(45, worldWith(nil))
	pp := c.World.GCP.AuditStreams.Policy.PerimeterProbe
	for i := range 5 {
		evs := sdk.GenerateIncident(c, perimeterProbeScenario, ts0+float64(i)*3600, "gcp_vpc_sc_perimeter_probe-x")
		if len(evs) < pp.Attempts.Min || len(evs) > pp.Attempts.Max {
			t.Fatalf("%d attempts", len(evs))
		}
		key := ""
		for j, e := range evs {
			conforms(t, e)
			p, l := payload(t, e), e.Label
			who := get(p, "authenticationInfo.principalEmail").(string)
			k := get(p, "authenticationInfo.serviceAccountKeyName").(string)
			if j == 0 {
				key = k
			}
			if k != key || !strings.HasPrefix(k, "//iam.googleapis.com/projects/"+c.World.GCPProd+"/serviceAccounts/"+who+"/keys/") ||
				!c.World.Net.Unfamiliar.Contains(mustAddr(t, get(p, "requestMetadata.callerIp").(string))) ||
				streamLog(e) != streamPolicy || get(p, "metadata.@type") != vpcscType || *l.Write || len(e.Changes) != 0 ||
				!slices.Equal(l.Detections, []string{"gcp_vpc_sc_perimeter_probe"}) || l.Scenario != "gcp_vpc_sc_perimeter_probe" ||
				l.Attribution.Kind != "service" || l.Attribution.Value != who || l.Attribution.Confidence != "low" {
				t.Fatalf("probe step %d: %v %+v", j, p, l)
			}
			if j > 0 && (e.TS-evs[j-1].TS < pp.GapSeconds.Min || e.TS-evs[j-1].TS > pp.GapSeconds.Max) {
				t.Fatalf("probe gap %.1f", e.TS-evs[j-1].TS)
			}
		}
	}
	if sc, ok := sdk.ScenarioByName("gcp_vpc_sc_perimeter_probe"); !ok || sc.Class != sdk.ClassAttack || sc.Attack != "T1078.004" {
		t.Fatalf("scenario %+v", sc)
	}
}

// Only a successful Admin Activity write (or a DATA_WRITE change: Cloud SQL users) is a change: every one carries
// exactly one timeline truth row, and no Data Access read, System Event or Policy Denied entry, and no refused call, carries any.
func TestOnlyWritesHaveTruth(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(47, busyStreams(nil))
	evs := weeks(c, 20000, 240)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1")...)
	}
	n := map[string]int{}
	for _, e := range evs {
		lt := streamLog(e)
		n[lt]++
		write := *e.Label.Write
		dataWrite := sqlDataWrite[fmt.Sprint(payload(t, e)["methodName"])]
		changeLog := lt == "activity" || dataWrite && lt == "data_access"
		switch {
		case write && (!changeLog || len(e.Changes) != 1):
			t.Fatalf("write in %s with %d truth rows: %v", lt, len(e.Changes), payload(t, e)["methodName"])
		case !write && len(e.Changes) != 0:
			t.Fatalf("%s entry %v that is no write has truth rows %v", lt, payload(t, e)["methodName"], e.Changes)
		case lt == "data_access" && write && !dataWrite:
			t.Fatalf("a Data Access read labelled a write: %v", payload(t, e)["methodName"])
		}
	}
	for _, lt := range []string{"activity", "data_access", streamSystemEvent, streamPolicy} {
		if n[lt] == 0 {
			t.Fatalf("no %s entries: %v", lt, n)
		}
	}
}

// A change by Google's system principal would be Google's: its truth row names system@google.com and links no person.
func TestSystemPrincipalIsNoPerson(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(49, worldWith(nil))
	inst := c.World.Res("google_compute_instance", sdk.Query{})[0]
	x := call{project: inst.Account, method: "v1.compute.instances.setLabels", resourceName: inst.ARN, rtype: "gce_instance",
		labels: map[string]string{"zone": inst.Region, "instance_id": inst.Extra["instance_id"]}, write: true,
		request: mustStruct(map[string]any{"labels": []any{}})}
	ch := truthChanges(c, systemActor(), x)
	if len(ch) != 1 || ch[0].ActorRaw != systemPrincipal || ch[0].ActorEntity != "" || actorPerson(systemActor()) != "" {
		t.Fatalf("system change %+v", ch)
	}
}

// Rates of zero, or no section in the world, plan nothing; without gcp.secret_manager no Secret Manager call is
// denied.
func TestStreamKnobs(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) { c.GCP.AuditStreams = nil })
	if streamSpecs(w, nil) != nil {
		t.Fatal("no section must plan nothing")
	}
	zero := 0.0
	w = worldWith(func(c *cfg.Config) {
		s := c.GCP.AuditStreams
		s.SystemEvent.Rate, s.Policy.CIDenials.Rate, s.Policy.OrgPolicyDry.Rate = cfg.Rate{PerWeek: &zero}, cfg.Rate{PerWeek: &zero}, cfg.Rate{PerWeek: &zero}
	})
	for _, e := range weeks(sdk.NewCtx(51, w), 6000, 600) {
		if lt := streamLog(e); lt == streamSystemEvent || lt == streamPolicy {
			t.Fatalf("%s entry at rate 0", lt)
		}
	}
	w = busyStreams(func(c *cfg.Config) {
		c.GCP.SecretManager = nil
		var reads []cfg.Weighted
		for _, r := range c.GCP.Baseline.Reads {
			if r.Call != smAccess {
				reads = append(reads, r)
			}
		}
		c.GCP.Baseline.Reads = reads
		c.GCP.AuditStreams.Policy.Calls = []cfg.Weighted{{Call: smAccess, Weight: 1}}
	})
	c := sdk.NewCtx(53, w)
	evs := weeks(c, 6000, 600)
	evs = append(evs, sdk.GenerateIncident(c, perimeterProbeScenario, ts0, "p-1")...)
	denied := 0
	for _, e := range evs {
		if streamLog(e) == streamPolicy && get(payload(t, e), "metadata.@type") == vpcscType {
			denied++
			if payload(t, e)["serviceName"] == secretService {
				t.Fatal("a Secret Manager denial without gcp.secret_manager")
			}
		}
	}
	if denied == 0 {
		t.Fatal("no denials: the storage calls must stand in")
	}
}

// The stream rules accept generated entries and reject broken ones.
func TestStreamSanityRules(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(55, busyStreams(nil))
	evs := weeks(c, 8000, 600)
	evs = append(evs, sdk.GenerateIncident(c, perimeterProbeScenario, ts0, "p-1")...)
	rules := gcpRuleMap(t)
	env := sanity.NewEnv(c.World, 0, 0, false)
	seen := map[string]bool{}
	for i := range evs {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		seen[streamLog(evs[i])] = true
		for _, id := range []string{"gcp.system_event", "gcp.policy_denied", "gcp.stream_severity", "gcp.resource_name_method", "gcp.log_name_type"} {
			if v := rules[id].Event(env, r); len(v) != 0 {
				t.Fatalf("%s rejects a generated entry: %v", id, v)
			}
		}
	}
	if !seen[streamSystemEvent] || !seen[streamPolicy] {
		t.Fatalf("streams seen %v", seen)
	}
}
