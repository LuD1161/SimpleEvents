package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// worldWith builds a private world from the default configuration edited by edit, so a test can turn one knob
// without touching the shared default world.
func worldWith(edit func(c *cfg.Config)) *sdk.World {
	w, err := sdktest.NewWorld(edit)
	if err != nil {
		panic(err)
	}
	return w
}

// gcloudUAOf is the gcloud user agent a person's call of the payload's method carries in the default world.
func gcloudUAOf(p map[string]any) string {
	for _, x := range worldWith(nil).GCP.GCloudCommands {
		if x.Method == p["methodName"] {
			return GCloudUA(x.Command)
		}
	}
	return "no gcloud command for " + fmt.Sprint(p["methodName"])
}

// payload decodes an event's protoPayload.
func payload(t *testing.T, e sdk.Ev) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(e.Record.(map[string]any)["protoPayload"].(json.RawMessage), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func get(m any, path string) any { return sanity.Get(m, path) }

// weeks is n baseline entries step seconds apart: deploys and hand changes follow the clock, so a test that
// wants them must span weeks.
func weeks(c *sdk.Ctx, n int, step float64) []sdk.Ev {
	var out []sdk.Ev
	for i := 0; i < n; i++ {
		out = append(out, source{}.Baseline(c, ts0+float64(i)*step))
	}
	return out
}

// allEmitted is eight weeks of baseline (reads, deploys and hand changes) plus every scenario's events.
func allEmitted(t *testing.T) []sdk.Ev {
	t.Helper()
	w := worldWith(func(c *cfg.Config) {
		c.GCP.Events.HandChange.TerraformManaged = 0.5
		k, r := c.GCP.KMS, 3.0 // key creation and restores are rare at default rates: raise them so the sample has both
		k.NewKey.PerWeek, k.Retire.RestoreShare = &r, 0.5
	})
	c := sdk.NewCtx(21, w)
	evs := weeks(c, 20000, 240)
	for _, sc := range (source{}).Scenarios() {
		evs = append(evs, sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1")...)
	}
	return evs
}

func TestIdentityAndAvailable(t *testing.T) {
	t.Parallel()
	var s sdk.Source = source{}
	if s.Name() != "gcp" || s.Kind() != Kind || Kind != "gcp.audit" {
		t.Fatalf("identity %s %s", s.Name(), s.Kind())
	}
	if got, ok := sdk.SourceByName("gcp"); !ok || got.Kind() != Kind {
		t.Fatal("the source must register itself")
	}
	if !(source{}).Available(sdktest.World()) {
		t.Fatal("the default world configures gcp: the source must be available")
	}
	if (source{}).Available(worldWith(func(c *cfg.Config) { c.GCP = nil })) {
		t.Fatal("without a gcp section the source must be unavailable")
	}
}

// TestDeterministicBytes: the same seed gives byte-identical records over weeks of baseline and every scenario;
// another seed gives different ones.
func TestDeterministicBytes(t *testing.T) {
	t.Parallel()
	run := func(seed int64) []byte {
		c := sdktest.Ctx(seed)
		var recs []any
		for _, e := range weeks(c, 400, 1800) {
			recs = append(recs, e.Record)
		}
		for _, sc := range (source{}).Scenarios() {
			for _, e := range sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1") {
				recs = append(recs, e.Record)
			}
		}
		b, err := json.Marshal(recs)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !bytes.Equal(run(4), run(4)) {
		t.Fatal("same seed, different bytes")
	}
	if bytes.Equal(run(4), run(5)) {
		t.Fatal("different seeds, same bytes")
	}
}

// TestCatalogCoversEmittedEvents: every emitted methodName has a catalog row, every row is emitted by baseline or a
// scenario, and the catalog reads the id from either form protoPayload takes.
func TestCatalogCoversEmittedEvents(t *testing.T) {
	t.Parallel()
	emitted := map[string]bool{}
	for _, e := range allEmitted(t) {
		id, ok := gcpEventID(e.Record.(map[string]any))
		if !ok || id != payload(t, e)["methodName"] {
			t.Fatalf("event id %q, ok %v", id, ok)
		}
		emitted[id] = true
	}
	rows := map[string]bool{}
	for _, r := range slices.Concat(gcpEventRows, netEventRows, streamEventRows, serverlessEventRows, bqEventRows) {
		if rows[r.ID] {
			t.Errorf("catalog row %s twice", r.ID)
		}
		rows[r.ID] = true
		if r.Doc.When == "" || r.Doc.UI == "" || r.Doc.Transitive == "" {
			t.Errorf("catalog row %s incomplete", r.ID)
		}
		if !emitted[r.ID] {
			t.Errorf("catalog row %s: nothing emits it", r.ID)
		}
		if _, ok := gcpMethodOf(r.ID); !ok {
			t.Errorf("catalog row %s has no resource form in the sanity rules", r.ID)
		}
	}
	for id := range emitted {
		if !rows[id] {
			t.Errorf("method %s has no catalog row", id)
		}
	}
	// Each read row is a Data Access read for the log-type rule, each other row a change.
	for _, r := range reads {
		if !rows[r.method] || !gcpRead(r.method) {
			t.Errorf("read %s: row %v, read %v", r.method, rows[r.method], gcpRead(r.method))
		}
	}

	if id, ok := gcpEventID(map[string]any{"protoPayload": map[string]any{"methodName": "storage.objects.get"}}); !ok || id != "storage.objects.get" {
		t.Errorf("decoded protoPayload: %q %v", id, ok)
	}
	for _, rec := range []map[string]any{
		{},
		{"protoPayload": "not an object"},
		{"protoPayload": map[string]any{}},
		{"protoPayload": json.RawMessage(`{"methodName":""}`)},
		{"protoPayload": json.RawMessage(`not json`)},
	} {
		if id, ok := gcpEventID(rec); ok {
			t.Errorf("record %v yields id %q", rec, id)
		}
	}
}

func gcpRuleMap(t *testing.T) map[string]sanity.Rule {
	t.Helper()
	rules := map[string]sanity.Rule{}
	for _, r := range GCPRules() {
		if r.Source != Kind || r.Citation == "" || r.Description == "" || r.Event == nil {
			t.Fatalf("rule %s incomplete", r.ID)
		}
		rules[r.ID] = r
	}
	n := 0
	for _, r := range sanity.Registered() {
		if r.Source == Kind {
			n++
		}
	}
	if n != len(rules) {
		t.Fatalf("%d rules registered for %s, want %d", n, Kind, len(rules))
	}
	return rules
}

// TestSanityRulesAcceptGenerated runs every registered gcp rule over eight weeks of baseline and every scenario,
// part of it retimed as the engine does: generated records must pass them all.
func TestSanityRulesAcceptGenerated(t *testing.T) {
	t.Parallel()
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+60*86400, false)
	evs := allEmitted(t)
	for i := range evs {
		if i%3 == 0 {
			source{}.Retime(&evs[i], evs[i].TS+0.25, 0.25)
		}
	}
	var recs []*sanity.Rec
	for i := range evs {
		r, err := sanity.Decode(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		for _, rule := range rules {
			if msgs := rule.Event(x, r); len(msgs) > 0 {
				t.Fatalf("%s on a generated %v record: %v", rule.ID, get(r.M, "protoPayload.methodName"), msgs)
			}
		}
	}
	if v := rules["gcp.insert_id_unique"].Run(x, recs); len(v) > 0 {
		t.Fatalf("gcp.insert_id_unique on generated records: %v", v)
	}
}

// TestSanityRulesRejectBad: each rule rejects a crafted bad record, and accepts the documented special forms.
func TestSanityRulesRejectBad(t *testing.T) {
	t.Parallel()
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400, false)
	c := sdktest.Ctx(1)
	fw, _ := sdk.ScenarioByName("gcp_firewall_open_to_world")
	base := fw.GenAt(c, ts0+0.5, "x-1")[0]
	project := base.Account
	set := func(m map[string]any, path string, v any) {
		keys := strings.Split(path, ".")
		for _, k := range keys[:len(keys)-1] {
			m = m[k].(map[string]any)
		}
		m[keys[len(keys)-1]] = v
	}
	rec := func(kv ...any) *sanity.Rec {
		e := base
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(kv); i += 2 {
			set(r.M, kv[i].(string), kv[i+1])
		}
		return r
	}
	const (
		method = "protoPayload.methodName"
		rname  = "protoPayload.resourceName"
		email  = "protoPayload.authenticationInfo.principalEmail"
		ip     = "protoPayload.requestMetadata.callerIp"
	)
	for _, tc := range []struct {
		rule, name string
		kv         []any
		want       string // substring of a message; "" means the record must pass
	}{
		{"gcp.resource_name_method", "unknown method", []any{method, "v1.compute.targetPools.insert"}, "no known resource form"},
		{"gcp.resource_name_method", "firewall named like an instance", []any{rname, "projects/" + project + "/zones/us-central1-b/instances/x"}, "on resourceName"},
		{"gcp.resource_name_method", "wrong monitored resource", []any{"resource.type", "gce_instance"}, `want "gce_firewall_rule"`},
		{"gcp.resource_name_method", "object read names an object", []any{method, "storage.objects.get", rname, "projects/_/buckets/b-1/objects/a.csv", "resource.type", "gcs_bucket"}, ""},
		{"gcp.resource_name_method", "object list names the bucket", []any{method, "storage.objects.list", rname, "projects/_/buckets/b-1/objects/a.csv", "resource.type", "gcs_bucket"}, "on resourceName"},

		{"gcp.project_consistency", "unconfigured project", []any{"resource.labels.project_id", "other-project-1"}, "not a configured project"},
		{"gcp.project_consistency", "resourceName in another project", []any{rname, "projects/other-project-1/global/firewalls/x"}, "resourceName names project other-project-1"},
		{"gcp.project_consistency", "logName in another project", []any{"logName", "projects/other-project-1/logs/cloudaudit.googleapis.com%2Factivity"}, "logName in project other-project-1"},
		{"gcp.project_consistency", "service agent of another project", []any{email, "service-999999999999@compute-system.iam.gserviceaccount.com"}, "carries project number 999999999999"},
		{"gcp.project_consistency", "APIs service account of another project", []any{email, "999999999999@cloudservices.gserviceaccount.com"}, "carries project number"},
		{"gcp.project_consistency", "compute default account of another project", []any{email, "999999999999-compute@developer.gserviceaccount.com"}, "carries project number"},
		{"gcp.project_consistency", "user service account of an unconfigured project", []any{email, "terraform@other-project-1.iam.gserviceaccount.com"}, "unconfigured project other-project-1"},
		{"gcp.project_consistency", "user service account of the other configured project", []any{email, "terraform@" + c.World.GCPStaging + ".iam.gserviceaccount.com"}, ""},
		{"gcp.project_consistency", "this project's service agent", []any{email, "service-" + c.World.GCPProjects[project] + "@gcp-sa-logging.iam.gserviceaccount.com"}, ""},

		{"gcp.principal_email", "anonymous caller", []any{email, ""}, ""},
		{"gcp.principal_email", "not an address", []any{email, "not-an-address"}, "not an e-mail address"},
		{"gcp.principal_email", "undocumented service account form", []any{email, "robot@weird.gserviceaccount.com"}, "no documented service account form"},
		{"gcp.principal_email", "person", []any{email, "someone@example.com"}, ""},
		{"gcp.principal_email", "compute default account", []any{email, "111111111111-compute@developer.gserviceaccount.com"}, ""},

		{"gcp.insert_id_unique", "no insertId", []any{"insertId", ""}, "no insertId"},

		{"gcp.log_name_type", "not an audit log", []any{"logName", "projects/" + project + "/logs/syslog"}, "not a Cloud Audit Logs name"},
		{"gcp.log_name_type", "change in the data access log", []any{"logName", "projects/" + project + "/logs/cloudaudit.googleapis.com%2Fdata_access"}, "want activity"},
		{"gcp.log_name_type", "read in the activity log", []any{method, "GetIamPolicy"}, "want data_access"},
		{"gcp.log_name_type", "system event", []any{"logName", "projects/" + project + "/logs/cloudaudit.googleapis.com%2Fsystem_event"}, ""},

		{"gcp.timestamp", "bad timestamp", []any{"timestamp", "yesterday"}, "timestamp:"},
		{"gcp.timestamp", "bad receiveTimestamp", []any{"receiveTimestamp", "later"}, "receiveTimestamp:"},
		{"gcp.timestamp", "received before it happened", []any{"receiveTimestamp", "2026-10-31T00:00:00Z"}, "before timestamp"},
		{"gcp.timestamp", "timestamp off the event time", []any{"timestamp", "2026-11-01T00:00:09Z", "receiveTimestamp", "2026-11-01T00:00:10Z"}, "is not the event time"},

		{"gcp.caller_ip", "private", []any{ip, "private"}, ""},
		{"gcp.caller_ip", "gce-internal-ip", []any{ip, "gce-internal-ip"}, ""},
		{"gcp.caller_ip", "IPv6", []any{ip, "2001:db8::1"}, ""},
		{"gcp.caller_ip", "absent", []any{ip, ""}, ""},
		{"gcp.caller_ip", "a host name", []any{ip, "host.example.com"}, "neither an IP"},
	} {
		msgs := rules[tc.rule].Event(x, rec(tc.kv...))
		switch {
		case tc.want == "" && len(msgs) > 0:
			t.Errorf("%s / %s: want no violation, got %v", tc.rule, tc.name, msgs)
		case tc.want != "" && !slices.ContainsFunc(msgs, func(s string) bool { return strings.Contains(s, tc.want) }):
			t.Errorf("%s / %s: want a violation containing %q, got %v", tc.rule, tc.name, tc.want, msgs)
		}
	}
	r := rec()
	if v := rules["gcp.insert_id_unique"].Run(x, []*sanity.Rec{r, r}); len(v) == 0 {
		t.Error("gcp.insert_id_unique accepted a repeated insertId")
	}
}

// TestSanityRulesRejectBadKeyAndIDs: the service account key, numeric id and gcloud command rules reject crafted
// bad records and accept the generated ones.
func TestSanityRulesRejectBadKeyAndIDs(t *testing.T) {
	t.Parallel()
	rules := gcpRuleMap(t)
	w := worldWith(nil)
	x := sanity.NewEnv(w, ts0-3600, ts0+86400, false)
	c := sdktest.Ctx(1)
	key, _ := sdk.ScenarioByName("gcp_service_account_key_created")
	fw, _ := sdk.ScenarioByName("gcp_firewall_open_to_world")
	for _, tc := range []struct {
		rule, name string
		base       sdk.Ev
		mutate     func(m map[string]any)
		want       string
	}{
		{"gcp.sa_key_create", "generated", key.GenAt(c, ts0, "k-1")[0], func(map[string]any) {}, ""},
		{"gcp.sa_key_create", "resourceName by email", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			m["protoPayload"].(map[string]any)["resourceName"] = "projects/x/serviceAccounts/etl@x.iam.gserviceaccount.com"
		}, "is not projects/-/serviceAccounts/"},
		{"gcp.sa_key_create", "untyped request", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			delete(m["protoPayload"].(map[string]any)["request"].(map[string]any), "@type")
		}, "request @type"},
		{"gcp.sa_key_create", "request names the project", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			m["protoPayload"].(map[string]any)["request"].(map[string]any)["name"] = "projects/x/serviceAccounts/etl"
		}, "request name"},
		{"gcp.sa_key_create", "untyped response", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			delete(m["protoPayload"].(map[string]any)["response"].(map[string]any), "@type")
		}, "response @type"},
		{"gcp.resource_ids", "hex unique_id", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			m["resource"].(map[string]any)["labels"].(map[string]any)["unique_id"] = "abcdef0123456789abcde"
		}, "is not 21 digits"},
		{"gcp.resource_ids", "hex firewall id", fw.GenAt(c, ts0, "f-1")[0], func(m map[string]any) {
			m["resource"].(map[string]any)["labels"].(map[string]any)["firewall_rule_id"] = "a1b2c3d4e5f60718"
		}, "not a decimal uint64"},
		{"gcp.resource_ids", "generated firewall", fw.GenAt(c, ts0, "f-1")[0], func(map[string]any) {}, ""},
		{"gcp.gcloud_command", "fixed command", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			m["protoPayload"].(map[string]any)["requestMetadata"].(map[string]any)["callerSuppliedUserAgent"] = GCloudUA("gcloud.compute.instances.list")
		}, "want gcloud.iam.service-accounts.keys.create"},
		{"gcp.gcloud_command", "method without a command", key.GenAt(c, ts0, "k-1")[0], func(m map[string]any) {
			m["protoPayload"].(map[string]any)["methodName"] = "google.iam.admin.v1.DisableServiceAccount"
		}, "names no command"},
		{"gcp.gcloud_command", "generated", key.GenAt(c, ts0, "k-1")[0], func(map[string]any) {}, ""},
	} {
		e := tc.base
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		tc.mutate(r.M)
		msgs := rules[tc.rule].Event(x, r)
		switch {
		case tc.want == "" && len(msgs) > 0:
			t.Errorf("%s / %s: want no violation, got %v", tc.rule, tc.name, msgs)
		case tc.want != "" && !slices.ContainsFunc(msgs, func(s string) bool { return strings.Contains(s, tc.want) }):
			t.Errorf("%s / %s: want a violation containing %q, got %v", tc.rule, tc.name, tc.want, msgs)
		}
	}
}

func TestReadClassification(t *testing.T) {
	t.Parallel()
	for m, want := range map[string]bool{
		"storage.objects.get": true, "storage.objects.list": true, "GetIamPolicy": true, "TestIamPermissions": true,
		"google.iam.admin.v1.GetServiceAccount": true, "storage.buckets.update": false, "SetIamPolicy": false,
		"google.logging.v2.ConfigServiceV2.DeleteSink": false,
	} {
		if gcpRead(m) != want {
			t.Errorf("gcpRead(%s) = %v", m, !want)
		}
	}
	if g, ok := gcpMethodOf("storage.objects.list"); !ok || g.prefix != "storage.objects.list" {
		t.Errorf("the longest prefix must win: %+v", g)
	}
	if _, ok := gcpMethodOf("bigquery.jobs.insert"); ok {
		t.Error("an unknown method must have no resource form")
	}
}

// TestRetimeMovesEveryTimestamp: Retime sets the event time, timestamp and the payload's request time, and keeps
// the delivery latency (receiveTimestamp minus timestamp) exactly.
func TestRetimeMovesEveryTimestamp(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(6)
	sc, _ := sdk.ScenarioByName("gcp_service_account_key_created")
	for _, e := range append(weeks(c, 20, 1), sdk.GenerateIncident(c, sc, ts0, "k-1")...) {
		before := e.Record.(map[string]any)
		t0, _ := sdk.ParseISO(before["timestamp"].(string))
		r0, _ := sdk.ParseISO(before["receiveTimestamp"].(string))
		to := e.TS + 3600.125
		source{}.Retime(&e, to, 3600.125)
		rec := e.Record.(map[string]any)
		t1, err := sdk.ParseISO(rec["timestamp"].(string))
		if err != nil || e.TS != to || rec["timestamp"] != protoTS(to) || t1-t0 < 3600.12 || t1-t0 > 3600.13 {
			t.Fatalf("timestamp %v (was %v), e.TS %v", rec["timestamp"], t0, e.TS)
		}
		r1, _ := sdk.ParseISO(rec["receiveTimestamp"].(string))
		if lag0, lag1 := r0-t0, r1-t1; lag1 < lag0-0.002 || lag1 > lag0+0.002 || lag1 < 0 {
			t.Fatalf("delivery lag changed from %.3f to %.3f", lag0, lag1)
		}
		if got := get(payload(t, e), "requestMetadata.requestAttributes.time"); got != protoTS(to) {
			t.Fatalf("requestAttributes.time %v, want %v", got, protoTS(to))
		}
		if p := payload(t, e); p["methodName"] == nil || p["authenticationInfo"] == nil {
			t.Fatalf("Retime lost payload fields: %v", p)
		}
	}
}

// TestPanicsOnImpossibleInput: the must* helpers and Retime fail loudly on input the source never produces,
// rather than emitting a broken record.
func TestPanicsOnImpossibleInput(t *testing.T) {
	t.Parallel()
	mustPanic := func(name, want string, f func()) {
		t.Helper()
		defer func() {
			r := recover()
			if s, _ := r.(string); r == nil || !strings.Contains(s, want) {
				t.Errorf("%s: want a panic containing %q, got %v", name, want, r)
			}
		}()
		f()
	}
	mustPanic("struct of a channel", "gcp: struct", func() { mustStruct(map[string]any{"c": make(chan int)}) })
	mustPanic("compact of non-JSON", "gcp: compact", func() { compact([]byte("{")) })
	mustPanic("payload of non-JSON", "gcp: protojson unmarshal", func() { repayloadJSON(json.RawMessage("{"), ts0) })
	mustPanic("payload of an unknown type", "gcp: protojson unmarshal", func() {
		repayloadJSON(json.RawMessage(`{"@type":"type.googleapis.com/example.Unknown"}`), ts0)
	})
	mustPanic("retime of a bad receiveTimestamp", "gcp: receiveTimestamp", func() {
		e := source{}.Baseline(sdktest.Ctx(1), ts0)
		e.Record.(map[string]any)["receiveTimestamp"] = "not a time"
		source{}.Retime(&e, ts0+1, 1)
	})
	if got := protoTS(ts0 + 0.5); got != "2026-11-01T00:00:00.500Z" {
		t.Errorf("protoTS %q", got)
	}
	if got := protoTS(ts0); got != "2026-11-01T00:00:00Z" {
		t.Errorf("protoTS %q", got)
	}
}

// TestBaselineReadKnobs: the configured project share, reader mix, denial share and read mix change the output.
func TestBaselineReadKnobs(t *testing.T) {
	t.Parallel()
	only := func(call string) func(c *cfg.Config) {
		return func(c *cfg.Config) {
			for i := range c.GCP.Baseline.Reads {
				c.GCP.Baseline.Reads[i].Weight = 0
				if c.GCP.Baseline.Reads[i].Call == call {
					c.GCP.Baseline.Reads[i].Weight = 1
				}
			}
		}
	}
	readsOf := func(w *sdk.World, seed int64, n int) []sdk.Ev {
		c := sdk.NewCtx(seed, w)
		var out []sdk.Ev
		for i := range n {
			e := source{}.Baseline(c, ts0+float64(i))
			if *e.Label.Write || ownReaders(payload(t, e)) {
				continue // a planned write may take the slot; secret reads have their own readers (secretmanager_test.go)
			}
			out = append(out, e)
		}
		if len(out) < n*7/10 {
			t.Fatalf("only %d of %d baseline events are reads", len(out), n)
		}
		return out
	}

	// Project share 1 with service agents only: every read in prod, by a prod service agent, from "private".
	w := worldWith(func(c *cfg.Config) {
		c.GCP.Baseline.ProdShare = 1
		c.GCP.Baseline.Readers.ServiceAgents, c.GCP.Baseline.Readers.People, c.GCP.Baseline.Readers.CI = 1, 0, 0
		c.GCP.Baseline.PermissionDenied = 0
	})
	num := w.GCPProjects[w.GCPProd]
	for _, e := range readsOf(w, 2, 300) {
		p := payload(t, e)
		em := get(p, "authenticationInfo.principalEmail").(string)
		if e.Account != w.GCPProd || !strings.Contains(em, num) || get(p, "requestMetadata.callerIp") != "private" ||
			e.Label.Attribution.Kind != "gcp_service" || e.Label.Attribution.Value != em {
			t.Fatalf("service agent read: account %s, %v, %+v", e.Account, p["authenticationInfo"], e.Label.Attribution)
		}
		if e.Record.(map[string]any)["severity"] != "INFO" || get(p, "status.code") != nil {
			t.Fatalf("an allowed read is INFO with an OK status: %v", e.Record)
		}
	}

	// Project share 0 with CI only, every read denied: staging, the Terraform account through the pool, ERROR.
	w = worldWith(func(c *cfg.Config) {
		c.GCP.Baseline.ProdShare = 0
		c.GCP.Baseline.Readers.ServiceAgents, c.GCP.Baseline.Readers.People, c.GCP.Baseline.Readers.CI = 0, 0, 1
		c.GCP.Baseline.PermissionDenied = 1
	})
	for _, e := range readsOf(w, 3, 300) {
		p := payload(t, e)
		subj, _ := get(p, "authenticationInfo.serviceAccountDelegationInfo").([]any)
		if e.Account != w.GCPStaging || get(p, "authenticationInfo.principalEmail") != "terraform@"+w.GCPStaging+".iam.gserviceaccount.com" ||
			len(subj) != 1 || !strings.Contains(get(subj[0], "principalSubject").(string), "/workloadIdentityPools/"+w.GCPWifPool+"/subject/repo:") {
			t.Fatalf("CI read: %v", p["authenticationInfo"])
		}
		if e.Label.Attribution.Kind != "repo" || get(p, "status.code") != float64(7) || e.Record.(map[string]any)["severity"] != "ERROR" ||
			get(p, "authorizationInfo") == nil || get(p["authorizationInfo"].([]any)[0], "granted") == true {
			t.Fatalf("denied CI read: %v %+v", p, e.Label.Attribution)
		}
	}

	// People only: the person's gcloud, attributed to their address.
	w = worldWith(func(c *cfg.Config) {
		c.GCP.Baseline.Readers.ServiceAgents, c.GCP.Baseline.Readers.People, c.GCP.Baseline.Readers.CI = 0, 1, 0
	})
	for _, e := range readsOf(w, 4, 200) {
		p := payload(t, e)
		if e.Label.Attribution.Kind != "person" || get(p, "authenticationInfo.principalEmail") != e.Label.Attribution.Value ||
			get(p, "requestMetadata.callerSuppliedUserAgent") != gcloudUAOf(p) {
			t.Fatalf("person read: %v %+v", p["authenticationInfo"], e.Label.Attribution)
		}
	}

	// The read mix: one method at weight 1 gives only that method, with its resource form.
	for _, r := range reads {
		if r == secretRead || r == bqRead || r.service == kmsService {
			continue // its own readers and resource form: TestSecretRecordShapes
		}
		for _, e := range readsOf(worldWith(only(r.method)), 5, 60) {
			p := payload(t, e)
			rn := p["resourceName"].(string)
			if p["methodName"] != r.method || p["serviceName"] != r.service || e.Record.(map[string]any)["resource"].(map[string]any)["type"] != r.rtype {
				t.Fatalf("mix of only %s gave %v on %v", r.method, p["methodName"], rn)
			}
			if wantObj := r.method == "storage.objects.get"; strings.Contains(rn, "/objects/") != wantObj {
				t.Fatalf("%s names %s", r.method, rn)
			}
			if e.Label.Scenario != "baseline" || e.Label.Incident != nil || len(e.Label.Detections) != 0 {
				t.Fatalf("baseline read labelled %+v", e.Label)
			}
		}
	}
}

// TestPlannedWrites: over weeks, CI deploys change the managed resources they own, labelled planned in code and
// attributed to the repository; hand changes are people's gcloud writes, never planned. Every write is a real
// change: a firewall or sink write never repeats its resource's current rule or filter.
func TestPlannedWrites(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) { c.GCP.Events.HandChange.TerraformManaged = 0.5 })
	byARN := map[string]sdk.Resource{}
	for _, r := range w.Resources {
		byARN[r.Account+"|"+r.ARN] = r
	}
	deploys, hands, handManaged := 0, 0, 0
	last := map[string]string{}
	methods := map[string]bool{}
	for _, e := range weeks(sdk.NewCtx(9, w), 20000, 240) {
		p := payload(t, e)
		if !*e.Label.Write || e.Label.Lookalike != "" || ephemeralWrite(p) || gkeTemporaryWrite(t, e) || sqlPlannedWrite(p) { // lookalikes, preview networks, GKE temporary writes and Cloud SQL's planned writes create and delete their own resources
			continue
		}
		if ownReaders(p) || serverlessEntry(p) {
			continue // Secret Manager's planned writes: TestSecretPlannedWrites
		}
		res, ok := byARN[e.Account+"|"+p["resourceName"].(string)]
		if !ok {
			t.Fatalf("write to an unknown resource %v", p["resourceName"])
		}
		methods[p["methodName"].(string)] = true
		l := e.Label
		if l.Scenario != "baseline" || l.Incident != nil || len(l.Detections) != 0 || l.ActorIsPlatform {
			t.Fatalf("baseline write labelled %+v", l)
		}
		switch l.Attribution.Kind {
		case "repo":
			deploys++
			if !res.Managed || !*l.PlannedInCode || get(p, "requestMetadata.callerSuppliedUserAgent") != TerraformUA ||
				get(p, "authenticationInfo.principalEmail") != "terraform@"+e.Account+".iam.gserviceaccount.com" {
				t.Fatalf("deploy write: managed %v, %+v, %v", res.Managed, l, p["authenticationInfo"])
			}
		case "person":
			hands++
			if *l.PlannedInCode || l.Clickops || get(p, "requestMetadata.callerSuppliedUserAgent") != gcloudUAOf(p) {
				t.Fatalf("hand change: %+v", l)
			}
			if res.Managed {
				handManaged++
			}
		default:
			t.Fatalf("baseline write by %+v", l.Attribution)
		}
		var cur string
		switch p["methodName"] {
		case "v1.compute.firewalls.patch":
			b, _ := json.Marshal(p["request"])
			cur = string(b)
		case "google.logging.v2.ConfigServiceV2.UpdateSink":
			cur = get(p, "request.sink.filter").(string)
		case "google.iam.admin.v1.PatchServiceAccount":
			cur = get(p, "request.service_account.description").(string)
		case "v1.compute.subnetworks.patch":
			b, _ := json.Marshal(get(p, "request.logConfig"))
			cur = string(b)
		case sqlUpdate:
			b, _ := json.Marshal(get(p, "request.body.settings"))
			cur = string(b)
		default:
			continue
		}
		k := e.Account + "|" + p["resourceName"].(string)
		if cur == last[k] {
			t.Fatalf("%s on %s repeats the current value %s", p["methodName"], k, cur)
		}
		last[k] = cur
	}
	if deploys == 0 || hands == 0 || handManaged == 0 || handManaged == hands {
		t.Fatalf("deploys %d, hand changes %d (%d managed)", deploys, hands, handManaged)
	}
	for _, m := range []string{"storage.buckets.update", "v1.compute.firewalls.patch", "v1.compute.instances.setLabels",
		"google.iam.admin.v1.PatchServiceAccount", "google.logging.v2.ConfigServiceV2.UpdateSink",
		"v1.compute.networks.addPeering", "v1.compute.networks.removePeering", "v1.compute.subnetworks.patch"} {
		if !methods[m] {
			t.Errorf("no baseline write %s in eight weeks", m)
		}
	}
}

// TestWriteKnobs: hand-change and deploy kinds limit what is changed, terraform_managed_share 0 keeps hand changes
// off Terraform resources, and repeat_identical true lets a write repeat the current value.
func TestWriteKnobs(t *testing.T) {
	t.Parallel()
	writes := func(w *sdk.World, seed int64) []sdk.Ev {
		var out []sdk.Ev
		for _, e := range weeks(sdk.NewCtx(seed, w), 12000, 300) {
			if *e.Label.Write {
				out = append(out, e)
			}
		}
		return out
	}

	w := worldWith(func(c *cfg.Config) {
		c.GCP.Events.Deploy.ResourceKinds = []string{"google_compute_firewall"}
		c.GCP.Events.HandChange.ResourceKinds = []string{"google_storage_bucket"}
		c.GCP.Events.HandChange.TerraformManaged = 0
	})
	managed := map[string]bool{}
	for _, r := range w.Resources {
		managed[r.ARN] = r.Managed
	}
	n := map[string]int{}
	for _, e := range writes(w, 1) {
		p := payload(t, e)
		if e.Label.Lookalike != "" || ownReaders(p) || serverlessEntry(p) || ephemeralWrite(p) || gkeTemporaryWrite(t, e) || sqlPlannedWrite(p) { // not deploys or hand changes
			continue
		}
		kind := e.Label.Attribution.Kind
		n[kind]++
		switch {
		case kind == "repo" && p["methodName"] != "v1.compute.firewalls.patch":
			t.Fatalf("deploy limited to firewalls wrote %v", p["methodName"])
		case kind == "person" && (p["methodName"] != "storage.buckets.update" || managed[p["resourceName"].(string)]):
			t.Fatalf("hand change limited to unmanaged buckets wrote %v on %v", p["methodName"], p["resourceName"])
		}
	}
	if n["repo"] == 0 || n["person"] == 0 {
		t.Fatalf("writes by kind %v", n)
	}

	// A kind no project has: hand changes find nothing to change and are skipped; deploys too.
	w = worldWith(func(c *cfg.Config) {
		c.GCP.Events.Deploy.ResourceKinds = []string{"google_bigquery_dataset"}
		c.GCP.Events.HandChange.ResourceKinds = []string{"google_bigquery_dataset"}
	})
	var ws []sdk.Ev
	for _, e := range writes(w, 1) {
		// Lookalikes, Secret Manager's planned writes, preview networks and GKE temporary writes follow their own rates, not the deploy and hand-change kinds.
		if e.Label.Lookalike == "" && !ownReaders(payload(t, e)) && !serverlessEntry(payload(t, e)) && !ephemeralWrite(payload(t, e)) && !gkeTemporaryWrite(t, e) && !sqlPlannedWrite(payload(t, e)) {
			ws = append(ws, e)
		}
	}
	if len(ws) != 0 {
		t.Fatalf("no resource of the configured kinds, yet %d writes (first %v)", len(ws), payload(t, ws[0])["methodName"])
	}

	// repeat_identical true: a firewall rule may be patched to the value it already has.
	w = worldWith(func(c *cfg.Config) {
		c.GCP.Writes.RepeatIdentical = true
		c.GCP.Events.Deploy.ResourceKinds = []string{"google_compute_firewall", "google_logging_project_sink"}
		per := 20.0
		c.GCP.Events.Deploy.Rate = cfg.Rate{PerWorkday: &per}
	})
	last := map[string]string{}
	repeats := 0
	for _, e := range writes(w, 2) {
		p := payload(t, e)
		b, _ := json.Marshal(p["request"])
		k := e.Account + "|" + p["resourceName"].(string)
		if last[k] == string(b) {
			repeats++
		}
		last[k] = string(b)
	}
	if repeats == 0 {
		t.Fatal("repeat_identical true: no write ever repeated its resource's current value")
	}
}

// TestScenarioRecords pins each scenario's record and label: who acts, on what, with what payload.
func TestScenarioRecords(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(12)
	prodP := c.World.GCPProd
	for _, sc := range (source{}).Scenarios() {
		if sc.Summary == "" || sc.Source != Kind {
			t.Errorf("%s: summary or source missing", sc.Name)
		}
		if sc.Name == scBQPublic || sc.Name == scBQExtract {
			continue // TestBigQueryScenarioRecords
		}
		for range 6 {
			evs := sdk.GenerateIncident(c, sc, ts0, sc.Name+"-1")
			p := payload(t, evs[0])
			l := evs[0].Label
			ua := get(p, "requestMetadata.callerSuppliedUserAgent")
			switch sc.Name {
			case "gcs_bucket_made_public":
				bd := get(p, "serviceData.policyDelta.bindingDeltas").([]any)[0]
				if evs[0].Account != prodP || p["methodName"] != "storage.setIamPermissions" || get(bd, "member") != "allUsers" ||
					get(bd, "action") != "ADD" || ua != ConsoleUA || !strings.HasPrefix(p["resourceName"].(string), "projects/_/buckets/") {
					t.Fatalf("bucket public: %v", p)
				}
				if !l.Clickops || *l.PlannedInCode {
					t.Fatalf("a console change is clickops on any bucket, managed or not, never planned: %+v", l)
				}
			case "gcp_service_account_key_created":
				if p["methodName"] != "google.iam.admin.v1.CreateServiceAccountKey" || get(p, "request.privateKeyType") != "TYPE_GOOGLE_CREDENTIALS_FILE" ||
					!strings.HasSuffix(get(p, "request.name").(string), "/"+evs[0].Record.(map[string]any)["resource"].(map[string]any)["labels"].(map[string]any)["email_id"].(string)) || get(p, "response.keyType") != "USER_MANAGED" ||
					ua != gcloudUAOf(p) || l.Attribution.Kind != "person" || get(p, "request.@type") != "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest" ||
					!strings.HasPrefix(p["resourceName"].(string), "projects/-/serviceAccounts/") {
					t.Fatalf("SA key: %v", p)
				}
			case "gcp_firewall_open_to_world":
				if p["methodName"] != "v1.compute.firewalls.insert" || !slices.Equal(get(p, "request.sourceRanges").([]any), []any{"0.0.0.0/0"}) ||
					!slices.Equal(get(get(p, "request.allowed").([]any)[0], "ports").([]any), []any{"22", "3389"}) ||
					!strings.HasSuffix(p["resourceName"].(string), "/global/firewalls/"+get(p, "request.name").(string)) || *l.PlannedInCode || !l.Clickops {
					t.Fatalf("firewall: %v %+v", p, l)
				}
			case "gcp_logging_sink_deleted":
				if p["methodName"] != "google.logging.v2.ConfigServiceV2.DeleteSink" || get(p, "request.sinkName") != p["resourceName"] ||
					!strings.HasPrefix(p["resourceName"].(string), "projects/"+prodP+"/sinks/") {
					t.Fatalf("sink deleted: %v", p)
				}
			case "gcp_platform_remediation":
				bd := get(p, "serviceData.policyDelta.bindingDeltas").([]any)[0]
				if get(bd, "action") != "REMOVE" || get(bd, "member") != "allUsers" || !l.ActorIsPlatform || len(l.Detections) != 0 ||
					l.Attribution.Kind != "platform" || get(p, "authenticationInfo.principalEmail") != "remediation-bot@"+prodP+".iam.gserviceaccount.com" {
					t.Fatalf("platform remediation: %v %+v", p, l)
				}
			case "gcp_ci_terraform_apply":
				// Workload Identity Federation: STS token exchange and GenerateAccessToken (Data Access, the run named by
				// principalSubject), then three changes as the deploy service account with the run in the delegation.
				if len(evs) != 5 {
					t.Fatalf("CI apply: %d events", len(evs))
				}
				x, g := payload(t, evs[0]), payload(t, evs[1])
				repo := c.World.CIRepos[0]
				if x["methodName"] != "google.identity.sts.v1.SecurityTokenService.ExchangeToken" || x["serviceName"] != "sts.googleapis.com" ||
					get(x, "authenticationInfo.principalSubject") != "repo:"+repo.Repo+":ref:"+repo.Ref || get(x, "authenticationInfo.principalEmail") != nil ||
					!strings.HasPrefix(get(x, "metadata.mapped_principal").(string), "principal://iam.googleapis.com/projects/") ||
					get(x, "request.grantType") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
					evs[0].Record.(map[string]any)["resource"].(map[string]any)["type"] != "audited_resource" ||
					!strings.HasSuffix(evs[0].Record.(map[string]any)["logName"].(string), "%2Fdata_access") || *evs[0].Label.Write {
					t.Fatalf("CI token exchange: %v %+v", x, evs[0].Label)
				}
				if g["methodName"] != "GenerateAccessToken" || g["serviceName"] != "iamcredentials.googleapis.com" ||
					get(g, "authenticationInfo.principalSubject") != get(x, "metadata.mapped_principal") ||
					get(g, "request.name") != "projects/-/serviceAccounts/terraform@"+prodP+".iam.gserviceaccount.com" ||
					!strings.HasSuffix(evs[1].Record.(map[string]any)["logName"].(string), "%2Fdata_access") {
					t.Fatalf("CI access token: %v", g)
				}
				seen := map[string]bool{}
				for j, e := range evs[2:] {
					q := payload(t, e)
					if get(q, "authenticationInfo.serviceAccountDelegationInfo.0.principalSubject") != get(x, "metadata.mapped_principal") {
						t.Fatalf("CI apply event %d: delegation %v", j, get(q, "authenticationInfo"))
					}
				}
				evs = evs[2:]
				for j, e := range evs {
					q := payload(t, e)
					if seen[q["resourceName"].(string)] || !*e.Label.PlannedInCode || e.Label.Attribution.Kind != "repo" ||
						e.Label.Attribution.Value != c.World.CIRepos[0].Repo+"@"+c.World.CIRepos[0].Ref || len(e.Label.Detections) != 0 {
						t.Fatalf("CI apply event %d: %v %+v", j, q["resourceName"], e.Label)
					}
					if j > 0 && (e.TS-evs[j-1].TS < 2 || e.TS-evs[j-1].TS > 20) {
						t.Fatalf("CI apply gap %.1f s", e.TS-evs[j-1].TS)
					}
					seen[q["resourceName"].(string)] = true
				}
			case "gcp_project_iam_changed":
				q := payload(t, evs[1])
				if len(evs) != 2 || p["methodName"] != "SetIamPolicy" || p["serviceName"] != "cloudresourcemanager.googleapis.com" ||
					p["resourceName"] != "projects/"+prodP || get(p, "serviceData.policyDelta.bindingDeltas.0.role") != "roles/viewer" ||
					get(q, "serviceData.policyDelta.auditConfigDeltas.0.service") != "storage.googleapis.com" ||
					get(q, "serviceData.policyDelta.auditConfigDeltas.0.action") != "ADD" || l.Attribution.Kind != "person" || ua != gcloudUAOf(p) ||
					evs[0].Record.(map[string]any)["resource"].(map[string]any)["type"] != "project" {
					t.Fatalf("project IAM: %v %v", p, q)
				}
			case "gcp_impersonated_terraform":
				ins, del := payload(t, evs[1]), payload(t, evs[2])
				who := get(p, "authenticationInfo.principalEmail")
				if len(evs) != 3 || p["methodName"] != "GenerateAccessToken" || l.Attribution.Kind != "person" || who != l.Attribution.Value ||
					ins["methodName"] != "v1.compute.instances.insert" || del["methodName"] != "v1.compute.instances.delete" ||
					ins["resourceName"] != del["resourceName"] || get(ins, "authenticationInfo.principalEmail") != "terraform@"+prodP+".iam.gserviceaccount.com" ||
					get(ins, "authenticationInfo.serviceAccountDelegationInfo.0.firstPartyPrincipal.principalEmail") != who ||
					evs[1].Label.Attribution.Value != who || *evs[1].Label.PlannedInCode || evs[1].Label.Clickops {
					t.Fatalf("impersonation: %v %v %+v", p, ins, evs[1].Label)
				}
			case "gcp_service_account_lifecycle":
				var methods []string
				for _, e := range evs {
					methods = append(methods, payload(t, e)["methodName"].(string))
					if e.Label.Attribution.Kind != "service" || !strings.HasPrefix(e.Label.Attribution.Value, "provisioner@") {
						t.Fatalf("SA lifecycle label: %+v", e.Label)
					}
				}
				if !slices.Equal(methods, []string{"google.iam.admin.v1.CreateServiceAccount", "google.iam.admin.v1.SetIAMPolicy",
					"google.iam.admin.v1.DisableServiceAccount", "google.iam.admin.v1.DeleteServiceAccount"}) ||
					get(payload(t, evs[1]), "serviceData.policyDelta.bindingDeltas.0.role") != "roles/iam.serviceAccountUser" ||
					get(p, "response.email") != evs[0].Record.(map[string]any)["resource"].(map[string]any)["labels"].(map[string]any)["email_id"] {
					t.Fatalf("SA lifecycle: %v", methods)
				}
			case "gcp_console_bucket_and_firewall":
				var methods []string
				for _, e := range evs {
					methods = append(methods, payload(t, e)["methodName"].(string))
					if !e.Label.Clickops || e.Label.Attribution.Kind != "person" {
						t.Fatalf("console label: %+v", e.Label)
					}
				}
				if !slices.Equal(methods, []string{"storage.buckets.create", "storage.buckets.delete", "v1.compute.firewalls.delete"}) || ua != ConsoleUA {
					t.Fatalf("console: %v", methods)
				}
			case "gcp_kms_key_destruction_scheduled": // TestKMSDestructionScenario checks the key and version
				if p["methodName"] != kmsDestroy || !*l.Write || l.Attribution.Kind != "person" || ua != ConsoleUA {
					t.Fatalf("kms destruction: %v %+v", p, l)
				}
			case "gcp_secrets_bulk_access": // TestSecretBulkAccessScenario checks every step
				if p["methodName"] != smList || len(evs) < 2 || payload(t, evs[1])["methodName"] != smAccess || *l.Write ||
					l.Attribution.Kind != "person" || ua != gcloudUAOf(p) {
					t.Fatalf("bulk secret access: %v %+v", p, l)
				}
			case "gcp_vpc_flow_logs_disabled":
				if p["methodName"] != "v1.compute.subnetworks.patch" || get(p, "request.logConfig.enable") != false || ua != ConsoleUA ||
					!strings.HasPrefix(p["resourceName"].(string), "projects/"+prodP+"/regions/") || !l.Clickops || *l.PlannedInCode {
					t.Fatalf("flow logs off: %v %+v", p, l)
				}
			case "gcp_gke_control_plane_open_to_world", "gcp_gke_legacy_abac_enabled":
				continue // TestGKEScenarioRecords
			case "gcp_cloud_run_public_invoker":
				continue // TestPublicInvokerScenario
			case "gcp_vpc_sc_perimeter_probe": // TestPerimeterProbeScenario checks every step
				if !strings.HasSuffix(evs[0].Log, "%2Fpolicy") || get(p, "status.code") != float64(7) || *l.Write ||
					l.Attribution.Kind != "service" || !slices.Equal(l.Detections, []string{"gcp_vpc_sc_perimeter_probe"}) {
					t.Fatalf("perimeter probe: %v %+v", p, l)
				}
			case "gcp_cloudsql_open_to_world":
				continue // TestSQLOpenToWorldScenario
			default:
				t.Fatalf("scenario %s has no record test", sc.Name)
			}
		}
	}
}
