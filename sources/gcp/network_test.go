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

// ephemeralWrite reports whether p is a write of the preview network sequence (gcp.network.ephemeral), which
// creates and deletes its own resources.
func ephemeralWrite(p map[string]any) bool {
	m, _ := p["methodName"].(string)
	return slices.Contains([]string{"v1.compute.networks.insert", "v1.compute.networks.delete", "v1.compute.subnetworks.insert",
		"v1.compute.subnetworks.delete", "v1.compute.routes.insert", "v1.compute.routes.delete"}, m)
}

func methodOf(t *testing.T, e sdk.Ev) string {
	t.Helper()
	m, _ := payload(t, e)["methodName"].(string)
	return m
}

func netRes(t *testing.T, c *sdk.Ctx, kind string, managed bool) sdk.Resource {
	t.Helper()
	rs := c.World.Res(kind, sdk.Query{Account: prod(c), Managed: sdk.Managed(managed)})
	if len(rs) == 0 {
		t.Fatalf("no %s (managed %v) in prod", kind, managed)
	}
	return rs[0]
}

// A network write toggles the peering with its configured peer, so add and remove alternate and an identical
// request never follows itself; each carries one update row on peerings.
func TestNetworkWritesTogglePeering(t *testing.T) {
	c := sdktest.Ctx(5)
	r := netRes(t, c, "google_compute_network", true)
	var prev string
	for i := 0; i < 6; i++ {
		e, ok := netWrite(c, ts0+float64(i), ciActor(c, prod(c), nil), r, "baseline", "")
		if !ok {
			t.Fatal("netWrite refused a network")
		}
		m := methodOf(t, e)
		if m == prev || (m != "v1.compute.networks.addPeering" && m != "v1.compute.networks.removePeering") {
			t.Fatalf("write %d: %s after %s", i, m, prev)
		}
		prev = m
		p := payload(t, e)
		if get(p, "request.name") != peeringName(r.Name, r.Extra["peer"]) || p["resourceName"] != r.ARN {
			t.Fatalf("request %v on %v", p["request"], p["resourceName"])
		}
		if len(e.Changes) != 1 {
			t.Fatalf("changes %+v", e.Changes)
		}
		ch := e.Changes[0]
		wantOp := "add"
		if m == "v1.compute.networks.removePeering" {
			wantOp = "remove"
		}
		if ch.Entity != "gcp:"+r.ARN || ch.Action != "update" || ch.SourceAction != m || ch.Lifetime != sdk.LifetimePreWindow ||
			len(ch.Paths) != 1 || ch.Paths[0].Path != "peerings" || ch.Paths[0].Op != wantOp || ch.ActorEntity != "" ||
			!strings.HasPrefix(ch.ActorRaw, "terraform@") || !ch.Paths[0].Known {
			t.Fatalf("change %+v", ch)
		}
		if !*e.Label.Write || !*e.Label.PlannedInCode {
			t.Fatalf("label %+v", e.Label)
		}
	}
	if _, ok := netWrite(c, ts0, ciActor(c, prod(c), nil), c.World.Res("google_storage_bucket", sdk.Query{})[0], "baseline", ""); ok {
		t.Fatal("netWrite took a bucket")
	}
}

// A subnetwork write by a person moves it to another configured flow log setting, flow logs kept on; with
// repeat_identical true the setting may stay.
func TestSubnetworkPatchMovesFlowLogs(t *testing.T) {
	c := sdktest.Ctx(6)
	r := netRes(t, c, "google_compute_subnetwork", false)
	p := sdk.PersonAt(c, ts0)
	var prev any
	for i := 0; i < 20; i++ {
		e, _ := netWrite(c, ts0+float64(i), baselineUser(c, ts0, p), r, "baseline", "")
		pl := payload(t, e)
		lc := get(pl, "request.logConfig")
		if methodOf(t, e) != "v1.compute.subnetworks.patch" || get(pl, "request.logConfig.enable") != true || get(pl, "request.fingerprint") == nil {
			t.Fatalf("patch %v", pl["request"])
		}
		b, _ := json.Marshal(lc)
		if string(b) == prev {
			t.Fatalf("identical logConfig twice: %s", b)
		}
		prev = string(b)
		rec := e.Record.(map[string]any)
		labels := rec["resource"].(map[string]any)["labels"].(map[string]any)
		if labels["subnetwork_name"] != r.Name || labels["location"] != r.Region || e.Region != r.Region {
			t.Fatalf("labels %v region %s", labels, e.Region)
		}
		ch := e.Changes[0]
		if ch.ActorEntity != sdk.PersonKey(p.Email()) || ch.ActorRaw != p.Email() || ch.Paths[0].Path != "logConfig" || !ch.Paths[0].Known {
			t.Fatalf("change %+v", ch)
		}
		if !strings.Contains(get(pl, "requestMetadata.callerSuppliedUserAgent").(string), "command/gcloud.compute.networks.subnets.update") {
			t.Fatalf("user agent %v", get(pl, "requestMetadata.callerSuppliedUserAgent"))
		}
	}
	w := worldWith(func(c *cfg.Config) { c.GCP.Writes.RepeatIdentical = true })
	c2 := sdk.NewCtx(6, w)
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		seen[nextFlow(c2, 0)] = true
	}
	if !seen[0] {
		t.Fatal("repeat_identical true never keeps the setting")
	}
}

// The preview network is created and destroyed in Terraform's order, each step a create or delete row whose
// lifetime pairs it with its other row, and the destroy comes keep_hours after the apply.
func TestEphemeralNetworkLifecycle(t *testing.T) {
	c := sdktest.Ctx(7)
	next := ephemeralNetwork(prod(c))
	const exchange, access = "google.identity.sts.v1.SecurityTokenService.ExchangeToken", "GenerateAccessToken"
	want := []string{exchange, access, "v1.compute.networks.insert", "v1.compute.subnetworks.insert", "v1.compute.routes.insert",
		exchange, access, "v1.compute.routes.delete", "v1.compute.subnetworks.delete", "v1.compute.networks.delete"}
	keep := c.World.GCP.Network.Ephemeral.KeepHours
	ts := ts0
	life := map[string]string{}
	x := sanity.NewEnv(nil, ts0-3600, ts0+30*86400, false)
	rules := gcpRuleMap(t)
	for i, m := range want {
		e, gap, done := next(c, ts)
		if got := methodOf(t, e); got != m || done != (i == len(want)-1) {
			t.Fatalf("step %d: %s done %v, want %s", i, got, done, m)
		}
		if i == 4 && (gap < 3600*keep.Min || gap > 3600*keep.Max) {
			t.Fatalf("keep gap %v outside %v hours", gap, keep)
		}
		ts += gap
		if m == exchange || m == access {
			if *e.Label.Write || len(e.Changes) != 0 {
				t.Fatalf("step %d: token entry %+v", i, e.Label)
			}
			continue
		}
		ch := e.Changes[0]
		wantAction := "create"
		if strings.HasSuffix(m, ".delete") {
			wantAction = "delete"
		}
		if ch.Action != wantAction || !strings.HasPrefix(ch.Lifetime, sdk.LifetimeByID) || ch.Entity != "gcp:"+payload(t, e)["resourceName"].(string) {
			t.Fatalf("step %d change %+v", i, ch)
		}
		if l, ok := life[ch.Entity]; ok && l != ch.Lifetime {
			t.Fatalf("%s: lifetime %s then %s", ch.Entity, l, ch.Lifetime)
		}
		life[ch.Entity] = ch.Lifetime
		if !*e.Label.Write || !*e.Label.PlannedInCode || e.Label.Scenario != "baseline" {
			t.Fatalf("label %+v", e.Label)
		}
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if msgs := rule.Event(x, r); len(msgs) > 0 {
				t.Fatalf("%s on %s: %v", rule.ID, m, msgs)
			}
		}
	}
	if len(life) != 3 {
		t.Fatalf("entities %v", life)
	}
}

// The scenario turns flow logs off on a managed prod subnetwork from the console; it carries its detection and
// the unplanned-change one, and one update row on logConfig linked to the person.
func TestFlowLogsOffScenario(t *testing.T) {
	sc, ok := sdk.ScenarioByName("gcp_vpc_flow_logs_disabled")
	if !ok {
		t.Fatal("scenario not registered")
	}
	c := sdktest.Ctx(8)
	evs := sdk.GenerateIncident(c, sc, ts0, "gcp_vpc_flow_logs_disabled-1")
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	e := evs[0]
	p := payload(t, e)
	lc, _ := get(p, "request.logConfig").(map[string]any)
	if methodOf(t, e) != "v1.compute.subnetworks.patch" || len(lc) != 1 || lc["enable"] != false {
		t.Fatalf("request %v", p["request"])
	}
	if get(p, "requestMetadata.callerSuppliedUserAgent") != ConsoleUA {
		t.Fatalf("not the console: %v", get(p, "requestMetadata.callerSuppliedUserAgent"))
	}
	if !slices.Equal(e.Label.Detections, []string{"gcp_vpc_flow_logs_disabled", "unplanned_change_managed_resource"}) ||
		!e.Label.Clickops || *e.Label.PlannedInCode || e.Label.Attribution.Kind != "person" {
		t.Fatalf("label %+v", e.Label)
	}
	ch := e.Changes[0]
	if ch.ActorEntity != sdk.PersonKey(e.Label.Attribution.Value) || ch.Paths[0].Path != "logConfig" || ch.Lifetime != sdk.LifetimePreWindow {
		t.Fatalf("change %+v", ch)
	}

	// Only unmanaged subnetworks: the scenario still plants, without the unplanned-change detection.
	w := worldWith(func(c *cfg.Config) {
		for i := range c.GCP.Resources {
			for j := range c.GCP.Resources[i].Subnetworks {
				c.GCP.Resources[i].Subnetworks[j].Terraform = ""
			}
		}
	})
	evs = sc.GenAt(sdk.NewCtx(8, w), ts0, "x-1")
	if len(evs) != 1 || !slices.Equal(evs[0].Label.Detections, []string{"gcp_vpc_flow_logs_disabled"}) {
		t.Fatalf("unmanaged: %+v", evs)
	}
	// No prod subnetwork at all: nothing to plant.
	w = worldWith(func(c *cfg.Config) {
		for i := range c.GCP.Resources {
			if c.GCP.Resources[i].Project == "prod" {
				c.GCP.Resources[i].Subnetworks = nil
			}
		}
	})
	if evs := sc.GenAt(sdk.NewCtx(8, w), ts0, "x-1"); len(evs) != 0 {
		t.Fatalf("no subnetwork: %d events", len(evs))
	}
}

// Without gcp.network (and no networks configured) the source plans no network sequence.
func TestNoNetworkSection(t *testing.T) {
	w := worldWith(func(c *cfg.Config) {
		c.GCP.Network = nil
		for i := range c.GCP.Resources {
			c.GCP.Resources[i].Networks, c.GCP.Resources[i].Subnetworks = nil, nil
		}
	})
	if specs := networkSpecs(w, nil); specs != nil {
		t.Fatalf("specs %v", specs)
	}
	for _, r := range w.Resources {
		if strings.HasPrefix(r.Kind, "google_compute_network") || r.Kind == "google_compute_subnetwork" {
			t.Fatalf("resource %s", r.Kind)
		}
	}
}

// Eight weeks of default baseline write every network method, and every network write carries a truth row.
func TestNetworkBaselineCoverage(t *testing.T) {
	c := sdk.NewCtx(21, worldWith(func(c *cfg.Config) { c.GCP.Events.HandChange.TerraformManaged = 0.5 }))
	seen := map[string]int{}
	for _, e := range weeks(c, 20000, 240) {
		m := methodOf(t, e)
		if !strings.Contains(m, "networks.") && !strings.Contains(m, "routes.") {
			continue
		}
		seen[m]++
		if len(e.Changes) != 1 {
			t.Fatalf("%s without its truth row", m)
		}
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		if v := conformance.GCP(b); len(v) != 0 {
			t.Fatalf("%s does not decode into Google's LogEntry: %v", m, v)
		}
	}
	for _, m := range []string{"v1.compute.networks.insert", "v1.compute.networks.delete", "v1.compute.networks.addPeering",
		"v1.compute.networks.removePeering", "v1.compute.subnetworks.insert", "v1.compute.subnetworks.patch",
		"v1.compute.subnetworks.delete", "v1.compute.routes.insert", "v1.compute.routes.delete"} {
		if seen[m] == 0 {
			t.Errorf("%s never written in eight weeks: %v", m, seen)
		}
	}
}

// The network rules reject crafted bad records.
func TestNetworkRulesRejectBad(t *testing.T) {
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400, false)
	c := sdktest.Ctx(9)
	sc, _ := sdk.ScenarioByName("gcp_vpc_flow_logs_disabled")
	patch := sc.GenAt(c, ts0, "x-1")[0]
	r := netRes(t, c, "google_compute_network", true)
	peerEv, _ := netWrite(c, ts0, ciActor(c, prod(c), nil), r, "baseline", "")
	if methodOf(t, peerEv) != "v1.compute.networks.addPeering" {
		peerEv, _ = netWrite(c, ts0, ciActor(c, prod(c), nil), r, "baseline", "")
	}
	decode := func(e sdk.Ev) *sanity.Rec {
		rec, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	type tc struct {
		rule string
		ev   sdk.Ev
		bad  func(m map[string]any)
	}
	req := func(m map[string]any) map[string]any { return get(m, "protoPayload.request").(map[string]any) }
	for i, k := range []tc{
		{"gcp.subnetwork_log_config", patch, func(m map[string]any) { delete(req(m), "fingerprint") }},
		{"gcp.subnetwork_log_config", patch, func(m map[string]any) { delete(req(m), "logConfig") }},
		{"gcp.subnetwork_log_config", patch, func(m map[string]any) { req(m)["logConfig"].(map[string]any)["enable"] = "no" }},
		{"gcp.subnetwork_log_config", patch, func(m map[string]any) {
			req(m)["logConfig"].(map[string]any)["metadata"] = "INCLUDE_ALL_METADATA"
		}},
		{"gcp.subnetwork_log_config", patch, func(m map[string]any) {
			req(m)["logConfig"] = map[string]any{"enable": true, "aggregationInterval": "INTERVAL_2_SEC", "metadata": "NONE", "flowSampling": json.Number("1.5")}
		}},
		{"gcp.network_peering", peerEv, func(m map[string]any) { req(m)["name"] = "" }},
		{"gcp.network_peering", peerEv, func(m map[string]any) {
			np := req(m)["networkPeering"].(map[string]any)
			np["name"] = "other"
			np["network"] = computeAPI + get(m, "protoPayload.resourceName").(string)
			delete(np, "exchangeSubnetRoutes")
		}},
		{"gcp.resource_ids", patch, func(m map[string]any) {
			get(m, "resource.labels").(map[string]any)["subnetwork_id"] = "abc"
			get(m, "resource.labels").(map[string]any)["subnetwork_name"] = "other"
		}},
		{"gcp.resource_ids", peerEv, func(m map[string]any) { get(m, "resource.labels").(map[string]any)["network_id"] = "-1" }},
		{"gcp.resource_name_method", patch, func(m map[string]any) {
			get(m, "protoPayload").(map[string]any)["resourceName"] = "projects/x/global/subnetworks/y"
		}},
	} {
		good := decode(k.ev)
		if msgs := rules[k.rule].Event(x, good); len(msgs) > 0 {
			t.Fatalf("case %d: %s rejects the generated record: %v", i, k.rule, msgs)
		}
		bad := decode(k.ev)
		k.bad(bad.M)
		if msgs := rules[k.rule].Event(x, bad); len(msgs) == 0 {
			t.Errorf("case %d: %s accepts a bad record", i, k.rule)
		}
	}
	// A route record: id label checked.
	rt := decode(patch)
	rt.M["resource"] = map[string]any{"type": "gce_route", "labels": map[string]any{"route_id": "x"}}
	if len(netResourceIDs(rt)) == 0 {
		t.Error("bad route_id accepted")
	}
}
