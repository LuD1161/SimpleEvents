package gcp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// gkeTemporaryWrite reports whether e creates or deletes a temporary GKE cluster or node pool (gcp.gke.test_cluster,
// gcp.gke.batch_node_pool): planned objects with their own rates and resources, not deploys or hand changes.
func gkeTemporaryWrite(t *testing.T, e sdk.Ev) bool {
	t.Helper()
	switch payload(t, e)["methodName"] {
	case gkeCreateCluster, gkeDeleteCluster, gkeCreateNodePool, gkeDeleteNodePool:
		return true
	}
	return false
}

// gkeEvents are the GKE entries of weeks of baseline in world w.
func gkeEvents(t *testing.T, w *sdk.World, seed int64) []sdk.Ev {
	t.Helper()
	var out []sdk.Ev
	for _, e := range weeks(sdk.NewCtx(seed, w), 20000, 240) {
		if strings.HasPrefix(payload(t, e)["methodName"].(string), gkeRPC) {
			out = append(out, e)
		}
	}
	return out
}

// TestGKEBaselineWrites: weeks of baseline write every GKE method; every write is a real change carrying its
// change-timeline row; temporary objects are created and deleted in one lifetime by the same caller; lookalikes are
// CI writes marked with their name.
func TestGKEBaselineWrites(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) { c.GCP.Events.HandChange.TerraformManaged = 0.5 })
	configured := map[string]sdk.Resource{}
	for _, r := range w.Resources {
		if r.Kind == gkeClusterKind || r.Kind == gkeNodePoolKind {
			configured[r.ARN] = r
		}
	}
	methods := map[string]int{}
	lookalikes := map[string]int{}
	lives := map[string]string{}    // created resource -> lifetime
	creators := map[string]string{} // created resource -> creating principal
	lastNodes, lastNets := map[string]float64{}, map[string]string{}
	for _, e := range gkeEvents(t, w, 3) {
		p := payload(t, e)
		m, rn := p["methodName"].(string), p["resourceName"].(string)
		methods[m]++
		if l := e.Label.Lookalike; l != "" {
			lookalikes[l]++
			if e.Label.Attribution.Kind != "repo" || !*e.Label.PlannedInCode {
				t.Fatalf("lookalike %s by %+v", l, e.Label)
			}
		}
		if e.Label.Scenario != "baseline" || len(e.Label.Detections) != 0 || !*e.Label.Write {
			t.Fatalf("GKE baseline label %+v", e.Label)
		}
		if len(e.Changes) != 1 {
			t.Fatalf("%s carries %d truth rows", m, len(e.Changes))
		}
		ch := e.Changes[0]
		who, _ := get(p, "authenticationInfo.principalEmail").(string)
		if who == "" {
			who, _ = get(p, "authenticationInfo.principalSubject").(string)
		}
		if ch.Subject != rn || ch.Entity != "gcp:"+rn || ch.SourceAction != m || ch.ActorRaw != who {
			t.Fatalf("truth row %+v for %s on %s by %s", ch, m, rn, who)
		}
		link := ""
		if e.Label.Attribution.Kind == "person" {
			link = sdk.PersonKey(who)
		}
		if ch.ActorEntity != link {
			t.Fatalf("actor link %q for %+v", ch.ActorEntity, e.Label.Attribution)
		}
		cluster, _, isPool := strings.Cut(rn, "/nodePools/")
		if isPool != (len(ch.Related) == 1) || (isPool && ch.Related[0] != "gcp:"+cluster) {
			t.Fatalf("related %v for %s", ch.Related, rn)
		}
		_, known := configured[rn]
		switch m {
		case gkeCreateCluster, gkeCreateNodePool:
			if known || ch.Action != "create" || !strings.HasPrefix(ch.Lifetime, sdk.LifetimeByID) || lives[rn] != "" || len(ch.Paths) != 2 {
				t.Fatalf("create %s: %+v", rn, ch)
			}
			lives[rn], creators[rn] = ch.Lifetime, who
		case gkeDeleteCluster, gkeDeleteNodePool:
			if ch.Action != "delete" || lives[rn] != ch.Lifetime || creators[rn] != who {
				t.Fatalf("delete %s: %+v, created in %q by %q", rn, ch, lives[rn], creators[rn])
			}
			delete(lives, rn)
		default:
			if ch.Action != "update" || len(ch.Paths) != 1 || !ch.Paths[0].Known || ch.Paths[0].Path != methodChanges[m].paths[0] {
				t.Fatalf("update %s: %+v", m, ch)
			}
			if !known || ch.Lifetime != sdk.LifetimePreWindow {
				t.Fatalf("%s on %s (configured %v), lifetime %q", m, rn, known, ch.Lifetime)
			}
		}
		switch m {
		case gkeSetNodePoolSize:
			n := get(p, "request.nodeCount").(float64)
			if n == lastNodes[rn] || n < 1 || n > 10 {
				t.Fatalf("resize of %s to %v after %v", rn, n, lastNodes[rn])
			}
			lastNodes[rn] = n
		case gkeUpdateCluster:
			b, _ := json.Marshal(get(p, "request.update"))
			if string(b) == lastNets[rn] || strings.Contains(string(b), "0.0.0.0/0") {
				t.Fatalf("authorized networks of %s: %s after %s", rn, b, lastNets[rn])
			}
			lastNets[rn] = string(b)
		case gkeSetLegacyAbac:
			if get(p, "request.enabled") != false || ch.Paths[0].Path != "enabled" {
				t.Fatalf("baseline turns legacy ABAC on: %v", p["request"])
			}
		}
	}
	for _, m := range gkeMethods {
		if methods[m] == 0 {
			t.Errorf("no %s in eight weeks: %v", m, methods)
		}
	}
	for _, l := range []string{"gke_authorized_networks", "gke_legacy_abac_off"} {
		if lookalikes[l] == 0 {
			t.Errorf("no %s lookalike: %v", l, lookalikes)
		}
	}
}

// TestGKEScenarioRecords pins both GKE scenarios: who acts, on what, with what payload, and their truth rows.
func TestGKEScenarioRecords(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(14)
	for _, name := range []string{"gcp_gke_control_plane_open_to_world", "gcp_gke_legacy_abac_enabled"} {
		sc, ok := sdk.ScenarioByName(name)
		if !ok || sc.Summary == "" || sc.Class != sdk.ClassMisconfiguration {
			t.Fatalf("%s: registered %v, %+v", name, ok, sc)
		}
		for i := range 4 {
			evs := sdk.GenerateIncident(c, sc, ts0, name+"-"+string(rune('1'+i)))
			if len(evs) != 1 {
				t.Fatalf("%s: %d events", name, len(evs))
			}
			e := evs[0]
			p, l := payload(t, e), e.Label
			ua := get(p, "requestMetadata.callerSuppliedUserAgent")
			if e.Account != c.World.GCPProd || !strings.HasPrefix(p["resourceName"].(string), "projects/"+c.World.GCPProd+"/locations/") ||
				l.Attribution.Kind != "person" || *l.PlannedInCode || len(e.Changes) != 1 || e.Changes[0].ActorEntity == "" {
				t.Fatalf("%s: %v %+v %+v", name, p["resourceName"], l, e.Changes)
			}
			// The default prod cluster is managed in Terraform, so the change is also unplanned.
			if !slices.Equal(l.Detections, append(slices.Clone(sc.Detections), "unplanned_change_managed_resource")) {
				t.Fatalf("%s detections %v", name, l.Detections)
			}
			switch name {
			case "gcp_gke_control_plane_open_to_world":
				blocks, _ := json.Marshal(get(p, "request.update.desiredControlPlaneEndpointsConfig.ipEndpointsConfig.authorizedNetworksConfig.cidrBlocks"))
				if p["methodName"] != gkeUpdateCluster || !strings.Contains(string(blocks), `"cidrBlock":"0.0.0.0/0"`) || ua != ConsoleUA || !l.Clickops ||
					e.Changes[0].Paths[0].Path != "desiredControlPlaneEndpointsConfig" {
					t.Fatalf("control plane: %v %+v", p, l)
				}
			case "gcp_gke_legacy_abac_enabled":
				if p["methodName"] != gkeSetLegacyAbac || get(p, "request.enabled") != true || ua != gcloudUAOf(p) || l.Clickops ||
					e.Changes[0].Paths[0].Path != "enabled" {
					t.Fatalf("legacy ABAC: %v %+v", p, l)
				}
			}
		}
	}
	// An unmanaged cluster: the scenario names only its own detection.
	w := worldWith(func(c *cfg.Config) {
		for i := range c.GCP.Resources {
			if c.GCP.Resources[i].Project == "prod" {
				c.GCP.Resources[i].GKEClusters[0].Terraform = ""
			}
		}
	})
	r := w.Res(gkeClusterKind, sdk.Query{Account: w.GCPProd})[0]
	if d := gkeDets("x", r); !slices.Equal(d, []string{"x"}) {
		t.Fatalf("unmanaged cluster detections %v", d)
	}
}

// TestGKEConformance: every GKE request decodes into its container/v1 reference type with unknown fields rejected,
// and the check rejects an invented field, a wrong JSON type, a missing request and an unknown RPC.
func TestGKEConformance(t *testing.T) {
	t.Parallel()
	evs := gkeEvents(t, worldWith(nil), 5)
	for _, name := range []string{"gcp_gke_control_plane_open_to_world", "gcp_gke_legacy_abac_enabled"} {
		sc, _ := sdk.ScenarioByName(name)
		evs = append(evs, sdk.GenerateIncident(sdktest.Ctx(5), sc, ts0, name+"-1")...)
	}
	line := func(e sdk.Ev) map[string]any {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	enc := func(m map[string]any) []byte { b, _ := json.Marshal(m); return b }
	byMethod := map[string]map[string]any{}
	for _, e := range evs {
		m := line(e)
		if v := conformance.GCP(enc(m)); len(v) != 0 {
			t.Fatalf("%v: %v", get(m, "protoPayload.methodName"), v)
		}
		byMethod[get(m, "protoPayload.methodName").(string)] = m
	}
	if len(byMethod) != len(gkeMethods) {
		t.Fatalf("checked %d GKE methods, want %d", len(byMethod), len(gkeMethods))
	}
	bad := []struct {
		method string
		edit   func(req map[string]any)
	}{
		{gkeCreateCluster, func(r map[string]any) { r["cluster"].(map[string]any)["inventedField"] = 1 }},
		{gkeSetNodePoolSize, func(r map[string]any) { r["nodeCount"] = "three" }},
		{gkeDeleteNodePool, func(r map[string]any) { r["force"] = true }},
		{gkeUpdateCluster, func(r map[string]any) { r["update"] = []any{} }},
	}
	for _, b := range bad {
		m := line(sdk.Ev{Record: byMethod[b.method]})
		b.edit(m["protoPayload"].(map[string]any)["request"].(map[string]any))
		if v := conformance.GKERequest(enc(m)); len(v) == 0 {
			t.Errorf("%s: bad request accepted", b.method)
		}
	}
	m := line(sdk.Ev{Record: byMethod[gkeSetLegacyAbac]})
	delete(m["protoPayload"].(map[string]any), "request")
	if v := conformance.GKERequest(enc(m)); len(v) == 0 {
		t.Error("missing request accepted")
	}
	m["protoPayload"].(map[string]any)["methodName"] = gkeRPC + "SetMasterAuth"
	if v := conformance.GKERequest(enc(m)); len(v) == 0 {
		t.Error("unknown RPC accepted")
	}
	if v := conformance.GKERequest([]byte("not json")); len(v) != 0 {
		t.Errorf("unreadable record is the LogEntry check's: %v", v)
	}
}

// TestGKESanityRule: gcp.gke_request accepts generated GKE records, ignores others, and rejects each kind of
// mismatch between the request, resourceName and resource labels.
func TestGKESanityRule(t *testing.T) {
	t.Parallel()
	rule := gcpRuleMap(t)["gcp.gke_request"]
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400, false)
	recs := map[string]map[string]any{}
	for _, e := range gkeEvents(t, worldWith(nil), 6) {
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		if msgs := rule.Event(x, r); len(msgs) != 0 {
			t.Fatalf("generated %v: %v", get(r.M, "protoPayload.methodName"), msgs)
		}
		recs[get(r.M, "protoPayload.methodName").(string)] = r.M
	}
	fw, _ := sdk.ScenarioByName("gcp_firewall_open_to_world")
	other, _ := sanity.Decode(&fw.GenAt(sdktest.Ctx(1), ts0, "x-1")[0])
	if msgs := rule.Event(x, other); len(msgs) != 0 {
		t.Fatalf("a firewall record: %v", msgs)
	}
	clone := func(m map[string]any) map[string]any {
		b, _ := json.Marshal(m)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	for _, b := range []struct {
		method string
		edit   func(m map[string]any)
	}{
		{gkeUpdateCluster, func(m map[string]any) {
			m["protoPayload"].(map[string]any)["request"].(map[string]any)["@type"] = "type.googleapis.com/google.container.v1.SetLabelsRequest"
		}},
		{gkeUpdateCluster, func(m map[string]any) {
			m["protoPayload"].(map[string]any)["request"].(map[string]any)["name"] = "projects/x/locations/y/clusters/z"
		}},
		{gkeCreateCluster, func(m map[string]any) {
			m["protoPayload"].(map[string]any)["request"].(map[string]any)["parent"] = "projects/x/locations/y"
		}},
		{gkeCreateNodePool, func(m map[string]any) {
			m["protoPayload"].(map[string]any)["request"].(map[string]any)["nodePool"].(map[string]any)["name"] = "other"
		}},
		{gkeSetNodePoolSize, func(m map[string]any) {
			m["resource"].(map[string]any)["labels"].(map[string]any)["nodepool_name"] = "other"
		}},
		{gkeDeleteCluster, func(m map[string]any) {
			m["resource"].(map[string]any)["labels"].(map[string]any)["location"] = "asia-east9"
		}},
	} {
		m := clone(recs[b.method])
		b.edit(m)
		if msgs := rule.Event(x, &sanity.Rec{M: m}); len(msgs) == 0 {
			t.Errorf("%s: bad record accepted", b.method)
		}
	}
	// The GKE resource forms of gcp.resource_name_method.
	for m, want := range map[string]string{gkeCreateNodePool: "gke_nodepool", gkeSetNodePoolSize: "gke_nodepool", gkeUpdateCluster: "gke_cluster"} {
		if g, ok := gcpMethodOf(m); !ok || g.rtype != want {
			t.Errorf("%s: resource form %v %v", m, g.rtype, ok)
		}
	}
}

// TestGKEWriteMechanics: repeat_identical lets a write repeat the current value, a one-value node count range and
// a size outside the range draw from the range, and a project with no managed cluster falls back to prod's.
func TestGKEWriteMechanics(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) {
		c.GCP.Writes.RepeatIdentical = true
		c.GCP.GKE.NodeCount = cfg.IntRange{Min: 4, Max: 4}
	})
	c := sdk.NewCtx(2, w)
	pool := w.Res(gkeNodePoolKind, sdk.Query{Account: w.GCPProd})[0]
	for range 3 {
		if n := get(payload(t, gkeResize(c, ts0, ciActor(c, w.GCPProd, nil), pool, "baseline", "")), "request.nodeCount"); n != 4.0 {
			t.Fatalf("one-value range resized to %v", n)
		}
	}
	seen := map[int]bool{}
	for range 40 {
		seen[otherIndex(c, 3, 0)] = true
	}
	if !seen[0] {
		t.Fatal("repeat_identical true: never drew the current value")
	}
	w = worldWith(func(c *cfg.Config) {
		c.GCP.GKE.NodeCount = cfg.IntRange{Min: 1, Max: 2}
		for i := range c.GCP.Resources {
			if c.GCP.Resources[i].Project == "staging" {
				c.GCP.Resources[i].GKEClusters[0].Terraform = ""
			}
		}
	})
	c = sdk.NewCtx(3, w)
	pool = w.Res(gkeNodePoolKind, sdk.Query{Account: w.GCPProd, Managed: sdk.Managed(true)})[1] // workers: 6 nodes, outside 1-2
	if n := get(payload(t, gkeResize(c, ts0, ciActor(c, w.GCPProd, nil), pool, "baseline", "")), "request.nodeCount"); n != 1.0 && n != 2.0 {
		t.Fatalf("resized outside the range to %v", n)
	}
	if got := gkeManagedCluster(c, w.GCPStaging); got.Account != w.GCPProd {
		t.Fatalf("no managed staging cluster, yet picked %v", got.ARN)
	}
	// Legacy ABAC already set off by the last baseline write: the next lookalike makes no call until another
	// write moves the cluster, and with repeat_identical it calls anyway.
	off := gkeLegacyAbacOff(w.GCPProd)
	method := func(e sdk.Ev) string { return payload(t, e)["methodName"].(string) }
	if e, _, done := off(c, ts0); !done || method(e) != gkeSetLegacyAbac || e.Label.Lookalike != "gke_legacy_abac_off" {
		t.Fatalf("first legacy ABAC lookalike: %v %+v", e.Record, e.Label)
	}
	if e, _, _ := off(c, ts0+60); method(e) != gkeUpdateCluster || e.Label.Lookalike != "gke_authorized_networks" {
		t.Fatalf("legacy ABAC set off twice in a row: %v %+v", e.Record, e.Label)
	}
	if e, _, _ := off(c, ts0+120); method(e) != gkeSetLegacyAbac {
		t.Fatal("no legacy ABAC lookalike after the cluster changed")
	}
	w.GCP.Writes.RepeatIdentical = true
	if e, _, _ := off(c, ts0+180); method(e) != gkeSetLegacyAbac {
		t.Fatal("repeat_identical true: the lookalike did not repeat its call")
	}
}
