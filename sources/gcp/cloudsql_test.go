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

// sqlPlannedWrite reports whether p is a Cloud SQL write of a planned sequence (gcp.cloud_sql: preview instance,
// backups, temporary users), not a deploy or hand change; those write only cloudsql.instances.update.
func sqlPlannedWrite(p map[string]any) bool {
	return p["serviceName"] == sqlService && p["methodName"] != sqlUpdate
}

func sqlRes(t *testing.T, c *sdk.Ctx, managed bool) sdk.Resource {
	t.Helper()
	rs := c.World.Res(sqlKind, sdk.Query{Account: prod(c), Managed: sdk.Managed(managed)})
	if len(rs) == 0 {
		t.Fatalf("no Cloud SQL instance (managed %v) in prod", managed)
	}
	return rs[0]
}

// checkSQL runs every gcp rule and the vendor-typed check on e.
func checkSQL(t *testing.T, e sdk.Ev) {
	t.Helper()
	x := sanity.NewEnv(nil, e.TS-3600, e.TS+40*86400, false)
	r, err := sanity.Decode(&e)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range gcpRuleMap(t) {
		if rule.Event == nil {
			continue
		}
		if msgs := rule.Event(x, r); len(msgs) > 0 {
			t.Fatalf("%s on %s: %v", rule.ID, methodOf(t, e), msgs)
		}
	}
	b, err := json.Marshal(e.Record)
	if err != nil {
		t.Fatal(err)
	}
	if v := conformance.GCP(b); len(v) != 0 {
		t.Fatalf("%s does not decode into Google's types: %v", methodOf(t, e), v)
	}
}

// A deploy or hand change moves an instance to another tier or backup window: never the value it has, one update
// row naming the settings field it sets.
func TestSQLWriteMovesSettings(t *testing.T) {
	c := sdktest.Ctx(5)
	r := sqlRes(t, c, true)
	last := map[string]any{}
	for i := 0; i < 30; i++ {
		e := sqlWrite(c, ts0+float64(i), ciActor(c, prod(c), nil), r, "baseline", "")
		p := payload(t, e)
		set, _ := get(p, "request.body.settings").(map[string]any)
		if methodOf(t, e) != sqlUpdate || len(set) != 1 || get(p, "request.@type") != sqlTypes+"SqlInstancesPatchRequest" {
			t.Fatalf("write %v", p["request"])
		}
		for k, v := range set {
			b, _ := json.Marshal(v)
			if last[k] == string(b) {
				t.Fatalf("%s repeats %s", k, b)
			}
			last[k] = string(b)
			ch := e.Changes[0]
			if len(e.Changes) != 1 || ch.Action != "update" || ch.Entity != "gcp:"+r.ARN || len(ch.Paths) != 1 ||
				ch.Paths[0].Path != "settings."+k || !ch.Paths[0].Known || ch.Lifetime != sdk.LifetimePreWindow {
				t.Fatalf("change %+v", e.Changes)
			}
		}
		if get(p, "response.operationType") != "UPDATE" || e.Region != r.Region || !strings.HasSuffix(e.Log, "activity") {
			t.Fatalf("response %v region %s log %s", p["response"], e.Region, e.Log)
		}
		checkSQL(t, e)
	}
	w := worldWith(func(c *cfg.Config) { c.GCP.Writes.RepeatIdentical = true })
	c2 := sdk.NewCtx(6, w)
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		seen[otherIndex(c2, 3, 0)] = true
	}
	if !seen[0] {
		t.Fatal("repeat_identical true never keeps the value")
	}
}

// The preview instance: token exchange, create, user (Data Access), then after keep_hours the user is deleted
// before the instance. Each write has one row, the user and the instance their own entities and lifetimes.
func TestSQLEphemeralLifecycle(t *testing.T) {
	c := sdktest.Ctx(7)
	next := sqlEphemeral(prod(c))
	const exchange, access = "google.identity.sts.v1.SecurityTokenService.ExchangeToken", "GenerateAccessToken"
	want := []string{exchange, access, sqlCreate, sqlUserCreate, exchange, access, sqlUserDelete, sqlDelete}
	keep := c.World.GCP.CloudSQL.Ephemeral.KeepHours
	ts := ts0
	life := map[string]string{}
	for i, m := range want {
		e, gap, done := next(c, ts)
		if got := methodOf(t, e); got != m || done != (i == len(want)-1) {
			t.Fatalf("step %d: %s done %v, want %s", i, got, done, m)
		}
		if i == 3 && (gap < 3600*keep.Min || gap > 3600*keep.Max) {
			t.Fatalf("keep gap %v outside %v hours", gap, keep)
		}
		ts += gap
		if m == exchange || m == access {
			continue
		}
		checkSQL(t, e)
		if wantData := strings.HasPrefix(m, "cloudsql.users."); strings.HasSuffix(e.Log, "data_access") != wantData {
			t.Fatalf("%s in log %s", m, e.Log)
		}
		ch := e.Changes[0]
		if l, ok := life[ch.Entity]; ok && l != ch.Lifetime {
			t.Fatalf("%s: lifetime %s then %s", ch.Entity, l, ch.Lifetime)
		}
		life[ch.Entity] = ch.Lifetime
		if !strings.HasPrefix(ch.Lifetime, sdk.LifetimeByID) || !*e.Label.Write || !*e.Label.PlannedInCode {
			t.Fatalf("step %d change %+v label %+v", i, ch, e.Label)
		}
		if m == sqlCreate && !slices.Equal(pathsOf(ch), []string{"databaseVersion", "settings.backupConfiguration", "settings.ipConfiguration", "settings.tier"}) {
			t.Fatalf("create paths %v", pathsOf(ch))
		}
	}
	if len(life) != 2 {
		t.Fatalf("entities %v", life)
	}
	for k := range life {
		if !strings.Contains(k, "/instances/preview-") {
			t.Fatalf("entity %s", k)
		}
	}
}

func pathsOf(ch sdk.Change) []string {
	var out []string
	for _, p := range ch.Paths {
		out = append(out, p.Path)
	}
	return out
}

// A temporary user on a MySQL instance carries host %; the backup's entity is its backup run.
func TestSQLUserAndBackupEntities(t *testing.T) {
	c := sdktest.Ctx(8)
	var my sqlInst
	for _, i := range sqlInstances(c.World, prod(c), false) {
		if i.mysql() {
			my = i
		}
	}
	if my.name == "" {
		t.Fatal("no MySQL instance in prod")
	}
	p := baselineUser(c, ts0, sdk.PersonAt(c, ts0))
	cr := sqlUserCreateEv(c, ts0, p, my, "tmp_abc")
	del := sqlUserDeleteEv(c, ts0+60, p, my, "tmp_abc")
	for _, e := range []sdk.Ev{cr, del} {
		checkSQL(t, e)
		if e.Changes[0].Entity != "gcp:"+my.rn()+"/users/tmp_abc" || e.Changes[0].ActorRaw != p.auth.GetPrincipalEmail() {
			t.Fatalf("user change %+v", e.Changes[0])
		}
	}
	if get(payload(t, cr), "request.body.host") != "%" || get(payload(t, del), "request.host") != "%" ||
		get(payload(t, cr), "request.body.password") != nil {
		t.Fatalf("user requests %v %v", payload(t, cr)["request"], payload(t, del)["request"])
	}
	if !strings.Contains(get(payload(t, cr), "requestMetadata.callerSuppliedUserAgent").(string), "command/gcloud.sql.users.create") {
		t.Fatal("not gcloud sql users create")
	}
	b := sqlBackupEv(c, ts0, p, my)
	checkSQL(t, b)
	id, _ := get(payload(t, b), "response.backupContext.backupId").(string)
	if id == "" || b.Changes[0].Entity != "gcp:"+my.rn()+"/backupRuns/"+id || b.Changes[0].Action != "create" {
		t.Fatalf("backup change %+v id %q", b.Changes[0], id)
	}
}

// The office lookalike toggles a configured office range in a managed instance's authorized networks, never
// 0.0.0.0/0, by Terraform in CI.
func TestSQLOfficeNetworkLookalike(t *testing.T) {
	c := sdktest.Ctx(9)
	next := sqlOfficeNetwork(prod(c))
	for i := 0; i < 10; i++ {
		e, _, done := next(c, ts0+float64(i))
		p := payload(t, e)
		nets, ok := get(p, "request.body.settings.ipConfiguration.authorizedNetworks").([]any)
		if !done || !ok {
			t.Fatalf("lookalike %v", p["request"])
		}
		for _, n := range nets {
			if n.(map[string]any)["value"] == sqlAnywhere {
				t.Fatal("lookalike opens to the world")
			}
		}
		if e.Label.Attribution.Kind != "repo" || !*e.Label.PlannedInCode || len(e.Label.Detections) != 0 {
			t.Fatalf("label %+v", e.Label)
		}
		if e.Changes[0].Paths[0].Path != "settings.ipConfiguration" {
			t.Fatalf("change %+v", e.Changes[0])
		}
		checkSQL(t, e)
	}
}

// The scenario opens a managed prod instance to 0.0.0.0/0 from the console or gcloud; it carries its detection
// and the unplanned-change one, and one update row on settings.ipConfiguration linked to the person.
func TestSQLOpenToWorldScenario(t *testing.T) {
	sc, ok := sdk.ScenarioByName("gcp_cloudsql_open_to_world")
	if !ok {
		t.Fatal("scenario not registered")
	}
	uas := map[bool]bool{}
	for seed := int64(1); seed <= 12; seed++ {
		evs := sdk.GenerateIncident(sdktest.Ctx(seed), sc, ts0, "gcp_cloudsql_open_to_world-1")
		if len(evs) != 1 {
			t.Fatalf("%d events", len(evs))
		}
		e := evs[0]
		checkSQL(t, e)
		p := payload(t, e)
		nets, _ := get(p, "request.body.settings.ipConfiguration.authorizedNetworks").([]any)
		if methodOf(t, e) != sqlUpdate || len(nets) == 0 || nets[len(nets)-1].(map[string]any)["value"] != sqlAnywhere ||
			!strings.HasPrefix(p["resourceName"].(string), "projects/"+prod(sdktest.Ctx(seed))+"/instances/") {
			t.Fatalf("request %v", p["request"])
		}
		uas[e.Label.Clickops] = true
		if !slices.Equal(e.Label.Detections, []string{"gcp_cloudsql_open_world", "unplanned_change_managed_resource"}) ||
			*e.Label.PlannedInCode || e.Label.Attribution.Kind != "person" {
			t.Fatalf("label %+v", e.Label)
		}
		ch := e.Changes[0]
		if ch.ActorEntity != sdk.PersonKey(e.Label.Attribution.Value) || ch.Paths[0].Path != "settings.ipConfiguration" || ch.Lifetime != sdk.LifetimePreWindow {
			t.Fatalf("change %+v", ch)
		}
	}
	if !uas[true] || !uas[false] {
		t.Fatalf("console and gcloud both expected over 12 seeds: %v", uas)
	}
	// Only unmanaged instances: still planted, without the unplanned-change detection.
	w := worldWith(func(c *cfg.Config) {
		for i := range c.GCP.Resources {
			for j := range c.GCP.Resources[i].SQLInstances {
				c.GCP.Resources[i].SQLInstances[j].Terraform = ""
			}
		}
	})
	evs := sc.GenAt(sdk.NewCtx(8, w), ts0, "x-1")
	if len(evs) != 1 || !slices.Equal(evs[0].Label.Detections, []string{"gcp_cloudsql_open_world"}) {
		t.Fatalf("unmanaged: %+v", evs)
	}
	// No prod instance: nothing to plant.
	w = worldWith(func(c *cfg.Config) {
		for i := range c.GCP.Resources {
			if c.GCP.Resources[i].Project == "prod" {
				c.GCP.Resources[i].SQLInstances = nil
			}
		}
	})
	if evs := sc.GenAt(sdk.NewCtx(8, w), ts0, "x-1"); len(evs) != 0 {
		t.Fatalf("no instance: %d events", len(evs))
	}
}

// Without gcp.cloud_sql (and no instances) the source plans nothing for Cloud SQL and the scenario plants nothing.
func TestNoCloudSQLSection(t *testing.T) {
	w := worldWith(func(c *cfg.Config) {
		c.GCP.CloudSQL = nil
		for i := range c.GCP.Resources {
			c.GCP.Resources[i].SQLInstances = nil
		}
	})
	if specs := sqlSpecs(w, nil); specs != nil {
		t.Fatalf("specs %v", specs)
	}
	if len(w.Res(sqlKind, sdk.Query{})) != 0 {
		t.Fatal("instances without the section")
	}
	if evs := scSQLOpenToWorld(sdk.NewCtx(1, w), ts0, "x-1"); evs != nil {
		t.Fatalf("scenario planted %d events", len(evs))
	}
}

// Eight weeks of default baseline write every Cloud SQL method; every write has its one truth row and passes
// the rules and the vendor-typed check.
func TestSQLBaselineCoverage(t *testing.T) {
	c := sdk.NewCtx(21, worldWith(func(c *cfg.Config) { c.GCP.Events.HandChange.TerraformManaged = 0.5 }))
	seen := map[string]int{}
	for _, e := range weeks(c, 20000, 240) {
		if payload(t, e)["serviceName"] != sqlService {
			continue
		}
		m := methodOf(t, e)
		seen[m]++
		if len(e.Changes) != 1 || !*e.Label.Write {
			t.Fatalf("%s without its truth row", m)
		}
		checkSQL(t, e)
	}
	for _, m := range []string{sqlCreate, sqlUpdate, sqlDelete, sqlUserCreate, sqlUserDelete, sqlBackup} {
		if seen[m] == 0 {
			t.Errorf("%s never written in eight weeks: %v", m, seen)
		}
	}
}

// The Cloud SQL rules reject crafted bad records.
func TestSQLRulesRejectBad(t *testing.T) {
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400, false)
	sc, _ := sdk.ScenarioByName("gcp_cloudsql_open_to_world")
	e := sc.GenAt(sdktest.Ctx(3), ts0, "x-1")[0]
	decode := func() *sanity.Rec {
		rec, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	nets := func(m map[string]any) []any {
		return get(m, "protoPayload.request.body.settings.ipConfiguration.authorizedNetworks").([]any)
	}
	for i, k := range []struct {
		rule string
		bad  func(m map[string]any)
	}{
		{"gcp.cloudsql_resource", func(m map[string]any) { get(m, "resource.labels").(map[string]any)["database_id"] = "other" }},
		{"gcp.cloudsql_resource", func(m map[string]any) { delete(get(m, "resource.labels").(map[string]any), "region") }},
		{"gcp.cloudsql_resource", func(m map[string]any) { get(m, "protoPayload.request").(map[string]any)["instance"] = "x" }},
		{"gcp.cloudsql_authorized_networks", func(m map[string]any) { nets(m)[0].(map[string]any)["kind"] = "acl" }},
		{"gcp.cloudsql_authorized_networks", func(m map[string]any) { nets(m)[0].(map[string]any)["value"] = "anywhere" }},
		{"gcp.log_name_type", func(m map[string]any) {
			m["logName"] = strings.Replace(m["logName"].(string), "activity", "data_access", 1)
		}},
		{"gcp.resource_name_method", func(m map[string]any) {
			get(m, "protoPayload").(map[string]any)["resourceName"] = "projects/x/databases/y"
		}},
	} {
		if msgs := rules[k.rule].Event(x, decode()); len(msgs) > 0 {
			t.Fatalf("case %d: %s rejects the generated record: %v", i, k.rule, msgs)
		}
		bad := decode()
		k.bad(bad.M)
		if msgs := rules[k.rule].Event(x, bad); len(msgs) == 0 {
			t.Errorf("case %d: %s accepts a bad record", i, k.rule)
		}
	}
	// The vendor-typed check rejects an invented body field and a wrongly typed response field.
	for _, edit := range []func(m map[string]any){
		func(m map[string]any) { get(m, "protoPayload.request.body").(map[string]any)["inventedField"] = 1 },
		func(m map[string]any) { get(m, "protoPayload.response").(map[string]any)["status"] = 3 },
	} {
		var m map[string]any
		b, _ := json.Marshal(e.Record)
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		b, _ = json.Marshal(m)
		if len(conformance.CloudSQLRequest(b)) == 0 {
			t.Error("vendor-typed check accepts a bad Cloud SQL record")
		}
	}
}
