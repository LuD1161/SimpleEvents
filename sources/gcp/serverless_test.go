package gcp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// serverlessEntry reports whether a payload is a Cloud Run or Cloud Functions entry (their planned writes follow
// gcp.serverless, not the deploy and hand-change kinds: TestServerlessPlannedWrites).
func serverlessEntry(p map[string]any) bool {
	return p["serviceName"] == runService || p["serviceName"] == fnService
}

// serverlessEntries is eight weeks of baseline and the public invoker scenario, Cloud Run and Functions entries only.
func serverlessEntries(t *testing.T) []sdk.Ev {
	t.Helper()
	c := sdk.NewCtx(31, worldWith(nil))
	evs := weeks(c, 20000, 240)
	evs = append(evs, sdk.GenerateIncident(c, publicInvokerScenario, ts0, "gcp_cloud_run_public_invoker-1")...)
	var out []sdk.Ev
	for _, e := range evs {
		if serverlessEntry(payload(t, e)) {
			out = append(out, e)
		}
	}
	return out
}

// Every entry has its method's permission, monitored resource and labels, a resourceName of the method's form, a
// typed request, a write label, one truth row of the documented action, and passes conformance and the sanity rules.
func TestServerlessRecords(t *testing.T) {
	t.Parallel()
	want := map[string]struct{ perm, req, action, rtype string }{
		runCreate: {"run.services.create", "google.cloud.run.v2.CreateServiceRequest", "create", runRType},
		runUpdate: {"run.services.update", "google.cloud.run.v2.UpdateServiceRequest", "update", runRType},
		runDelete: {"run.services.delete", "google.cloud.run.v2.DeleteServiceRequest", "delete", runRType},
		runSetIam: {"run.services.setIamPolicy", "google.iam.v1.SetIamPolicyRequest", "update", runRType},
		fnCreate:  {"cloudfunctions.functions.create", "google.cloud.functions.v2.CreateFunctionRequest", "create", fnRType},
		fnUpdate:  {"cloudfunctions.functions.update", "google.cloud.functions.v2.UpdateFunctionRequest", "update", fnRType},
		fnDelete:  {"cloudfunctions.functions.delete", "google.cloud.functions.v2.DeleteFunctionRequest", "delete", fnRType},
		fnSetIam:  {"cloudfunctions.functions.setIamPolicy", "google.iam.v1.SetIamPolicyRequest", "update", fnRType},
	}
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(worldWith(nil), ts0-3600, ts0+86400*60, false)
	seen := map[string]int{}
	life := map[string]string{}
	for _, e := range serverlessEntries(t) {
		p := payload(t, e)
		rec := e.Record.(map[string]any)
		m := p["methodName"].(string)
		w, ok := want[m]
		if !ok {
			t.Fatalf("unexpected method %s", m)
		}
		seen[m]++
		rn := p["resourceName"].(string)
		if get(rec, "resource.type") != w.rtype || get(p, "authorizationInfo.0.permission") != w.perm ||
			get(p, "request.@type") != "type.googleapis.com/"+w.req || !*e.Label.Write ||
			!strings.HasSuffix(rec["logName"].(string), "%2Factivity") {
			t.Fatalf("%s: %v %v", m, rec["resource"], p)
		}
		name := rn[strings.LastIndexByte(rn, '/')+1:]
		if w.rtype == runRType && (get(rec, "resource.labels.service_name") != name || !strings.Contains(rn, "/locations/"+get(rec, "resource.labels.location").(string)+"/")) ||
			w.rtype == fnRType && (get(rec, "resource.labels.function_name") != name || e.Region != get(rec, "resource.labels.region")) {
			t.Fatalf("%s labels %v for %s", m, rec["resource"], rn)
		}
		if len(e.Changes) != 1 {
			t.Fatalf("%s: %d truth rows", m, len(e.Changes))
		}
		ch := e.Changes[0]
		if ch.Action != w.action || ch.Subject != rn || ch.Entity != "gcp:"+rn || ch.SourceAction != m {
			t.Fatalf("%s truth %+v", m, ch)
		}
		if ch.Action == "create" {
			life[ch.Entity] = ch.Lifetime
		} else if l, ok := life[ch.Entity]; ok && l != ch.Lifetime {
			t.Fatalf("%s lifetime %s, created as %s", ch.Entity, ch.Lifetime, l)
		}
		if m == runSetIam || m == fnSetIam {
			d := get(p, "serviceData.policyDelta.bindingDeltas.0")
			if len(ch.Paths) != 1 || ch.Paths[0].Path != "bindings" || ch.Paths[0].Op != strings.ToLower(get(d, "action").(string)) {
				t.Fatalf("%s paths %+v for %v", m, ch.Paths, d)
			}
		}
		b, _ := json.Marshal(rec)
		for _, v := range conformance.GCP(b) {
			t.Fatalf("%s: %s: %s\n%s", m, v.Check, v.Detail, b)
		}
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"gcp.resource_name_method", "gcp.project_consistency", "gcp.log_name_type", "gcp.principal_email"} {
			if msgs := rules[id].Event(x, r); len(msgs) != 0 {
				t.Fatalf("%s: %s: %v", m, id, msgs)
			}
		}
	}
	for m := range want {
		if seen[m] == 0 {
			t.Errorf("no %s entry in eight weeks and the scenario", m)
		}
	}
}

// The sanity rule keys Cloud Functions' bare SetIamPolicy by its service: a function name passes there and fails as
// a project grant, and a project name fails on the function's service.
func TestServerlessMethodKey(t *testing.T) {
	t.Parallel()
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(worldWith(nil), ts0-3600, ts0+86400*60, false)
	c := sdk.NewCtx(2, worldWith(nil))
	f := functionsIn(c.World, prod(c))[0]
	e := fnSetIamEv(c, ts0, ciActor(c, prod(c), nil), f, "group:x@example.com", false)
	r, err := sanity.Decode(&e)
	if err != nil {
		t.Fatal(err)
	}
	if msgs := rules["gcp.resource_name_method"].Event(x, r); len(msgs) != 0 {
		t.Fatal(msgs)
	}
	pp := r.M["protoPayload"].(map[string]any)
	pp["resourceName"] = "projects/" + prod(c)
	if msgs := rules["gcp.resource_name_method"].Event(x, r); len(msgs) == 0 {
		t.Fatal("a function SetIamPolicy naming the project passed")
	}
}

// Deploys are federated CI writes to managed targets with a new image or source each time; hand changes are console
// writes that move the memory limit; grants never repeat a policy; preview services are created public and deleted,
// all marked as the lookalike; temporary functions are created and deleted by one person.
func TestServerlessPlannedWrites(t *testing.T) {
	t.Parallel()
	evs := serverlessEntries(t)
	managed := map[string]bool{}
	w := worldWith(nil)
	for _, p := range []string{w.GCPProd, w.GCPStaging} {
		for _, s := range servicesIn(w, p) {
			managed[s.rn()] = s.managed
		}
		for _, f := range functionsIn(w, p) {
			managed[f.rn()] = f.managed
		}
	}
	var deploys, hands, previews, temps int
	lastReq := map[string]string{}
	for _, e := range evs {
		p := payload(t, e)
		m, rn, l := p["methodName"].(string), p["resourceName"].(string), e.Label
		if l.Scenario != "baseline" {
			continue
		}
		b, _ := json.Marshal(p["request"])
		if string(b) == lastReq[rn] {
			t.Fatalf("%s on %s repeats the request %s", m, rn, b)
		}
		lastReq[rn] = string(b)
		ua := get(p, "requestMetadata.callerSuppliedUserAgent")
		switch {
		case l.Lookalike == "public_preview_service":
			previews++
			if !strings.Contains(rn, "/services/preview-") || m == runSetIam && get(p, "serviceData.policyDelta.bindingDeltas.0.member") != allUsers ||
				l.Attribution.Kind != "repo" || len(l.Detections) != 0 {
				t.Fatalf("preview %s %s %+v", m, rn, l)
			}
		case strings.Contains(rn, "/functions/test-"):
			temps++
			if (m != fnCreate && m != fnDelete) || ua != ConsoleUA || l.Attribution.Kind != "person" || !l.Clickops {
				t.Fatalf("temp function %s %+v", m, l)
			}
		case l.Attribution.Kind == "repo" && (m == runUpdate || m == fnUpdate):
			deploys++
			if !managed[rn] || !*l.PlannedInCode || ua != TerraformUA || get(p, "authenticationInfo.serviceAccountDelegationInfo.0.principalSubject") == nil {
				t.Fatalf("deploy %s on %s %+v", m, rn, l)
			}
		case l.Attribution.Kind == "person":
			hands++
			if (m != runUpdate && m != fnUpdate) || ua != ConsoleUA || *l.PlannedInCode || !l.Clickops {
				t.Fatalf("hand change %s %+v", m, l)
			}
		case m == runSetIam || m == fnSetIam:
			if l.Attribution.Kind != "repo" || !managed[rn] || get(p, "serviceData.policyDelta.bindingDeltas.0.member") == allUsers {
				t.Fatalf("grant %s on %s %+v", m, rn, l)
			}
		default:
			t.Fatalf("unexpected baseline write %s by %+v", m, l.Attribution)
		}
	}
	if deploys == 0 || hands == 0 || previews == 0 || temps == 0 {
		t.Fatalf("deploys %d, hand changes %d, preview writes %d, temp function writes %d", deploys, hands, previews, temps)
	}
}

// Every grant pair taken, a grant job revokes one instead of repeating it.
func TestServerlessGrantRevokesWhenAllGranted(t *testing.T) {
	t.Parallel()
	c := sdk.NewCtx(5, worldWith(nil))
	project := prod(c)
	next := invokerGrant(project)
	var actions []string
	for i := 0; i < 6; i++ {
		e, _, done := next(c, ts0+float64(i))
		if !done {
			t.Fatal("a grant is one write")
		}
		actions = append(actions, get(payload(t, e), "serviceData.policyDelta.bindingDeltas.0.action").(string))
	}
	if !slices.Contains(actions, "REMOVE") || actions[0] != "ADD" {
		t.Fatalf("actions %v", actions)
	}
}

// The planted grant: a person on the console adds allUsers to run.invoker on a prod service, labelled with the
// detection (and unplanned drift on a managed service), a misconfiguration with no lookalike marker.
func TestPublicInvokerScenario(t *testing.T) {
	t.Parallel()
	w := worldWith(nil)
	c := sdk.NewCtx(7, w)
	if sc, ok := sdk.ScenarioByName("gcp_cloud_run_public_invoker"); !ok || sc.Class != sdk.ClassMisconfiguration {
		t.Fatalf("scenario not registered: %+v", sc)
	}
	for i := 0; i < 5; i++ {
		evs := sdk.GenerateIncident(c, publicInvokerScenario, ts0, "x-1")
		if len(evs) != 1 {
			t.Fatalf("%d events", len(evs))
		}
		e := evs[0]
		p, l := payload(t, e), e.Label
		members, _ := get(p, "request.policy.bindings.0.members").([]any)
		if p["methodName"] != runSetIam || !strings.HasPrefix(p["resourceName"].(string), "projects/"+w.GCPProd+"/") ||
			get(p, "serviceData.policyDelta.bindingDeltas.0.member") != allUsers || !slices.Contains(members, any(allUsers)) ||
			get(p, "requestMetadata.callerSuppliedUserAgent") != ConsoleUA || !l.Clickops || *l.PlannedInCode ||
			!slices.Equal(l.Detections, []string{"gcp_cloud_run_public", "unplanned_change_managed_resource"}) {
			t.Fatalf("public invoker %v %+v", p, l)
		}
	}
	none := worldWith(func(c *cfg.Config) { c.GCP.Serverless = nil })
	if evs := scPublicInvoker(sdk.NewCtx(1, none), ts0, "x-1"); evs != nil {
		t.Fatal("without gcp.serverless the scenario plants nothing")
	}
	if serverlessSpecs(none, nil) != nil {
		t.Fatal("without gcp.serverless nothing is planned")
	}
}
