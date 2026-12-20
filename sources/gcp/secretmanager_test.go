package gcp

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// secretEntries is eight weeks of baseline and the bulk-access scenario, Secret Manager entries only.
func secretEntries(t *testing.T) []sdk.Ev {
	t.Helper()
	c := sdk.NewCtx(31, worldWith(nil))
	evs := weeks(c, 20000, 240)
	evs = append(evs, sdk.GenerateIncident(c, secretBulkAccessScenario, ts0, "gcp_secrets_bulk_access-1")...)
	var out []sdk.Ev
	for _, e := range evs {
		if payload(t, e)["serviceName"] == secretService && !strings.HasSuffix(e.Log, "%2Fpolicy") { // perimeter denials: streams_test.go
			out = append(out, e)
		}
	}
	return out
}

// Every Secret Manager entry has the documented shape: its method's permission and log, the audited_resource
// labels, a resourceName of the method's form, a typed request, and a label that says read or change.
func TestSecretRecordShapes(t *testing.T) {
	t.Parallel()
	want := map[string]struct {
		perm, log, rtype, req string
		write                 bool
	}{
		smAccess:  {"secretmanager.versions.access", "data_access", secretTypeVersion, "google.cloud.secretmanager.v1.AccessSecretVersionRequest", false},
		smList:    {"secretmanager.secrets.list", "data_access", "", "google.cloud.secretmanager.v1.ListSecretsRequest", false},
		smCreate:  {"secretmanager.secrets.create", "activity", "", "google.cloud.secretmanager.v1.CreateSecretRequest", true},
		smAdd:     {"secretmanager.versions.add", "activity", secretTypeSecret, "google.cloud.secretmanager.v1.AddSecretVersionRequest", true},
		smDestroy: {"secretmanager.versions.destroy", "activity", secretTypeVersion, "google.cloud.secretmanager.v1.DestroySecretVersionRequest", true},
		smDelete:  {"secretmanager.secrets.delete", "activity", secretTypeSecret, "google.cloud.secretmanager.v1.DeleteSecretRequest", true},
		smSetIam:  {"secretmanager.secrets.setIamPolicy", "activity", secretTypeSecret, "google.iam.v1.SetIamPolicyRequest", true},
	}
	seen := map[string]int{}
	evs := secretEntries(t)
	for _, e := range evs {
		p := payload(t, e)
		rec := e.Record.(map[string]any)
		m := p["methodName"].(string)
		w, ok := want[m]
		if !ok {
			t.Fatalf("unexpected method %s", m)
		}
		seen[m]++
		if p["serviceName"] != secretService || get(rec, "resource.type") != secretRType ||
			get(rec, "resource.labels.service") != secretService || get(rec, "resource.labels.method") != m {
			t.Fatalf("%s: service or resource %v %v", m, p["serviceName"], rec["resource"])
		}
		project := get(rec, "resource.labels.project_id").(string)
		if !strings.HasSuffix(rec["logName"].(string), "/logs/cloudaudit.googleapis.com%2F"+w.log) {
			t.Errorf("%s in %s, want %s", m, rec["logName"], w.log)
		}
		rn := p["resourceName"].(string)
		if g, ok := gcpMethodOf(m); !ok || g.name.FindStringSubmatch(rn) == nil || g.name.FindStringSubmatch(rn)[1] != project {
			t.Errorf("%s: resourceName %q in project %s", m, rn, project)
		}
		if get(p, "authorizationInfo.0.permission") != w.perm || get(p, "authorizationInfo.0.resource") != rn {
			t.Errorf("%s: authorizationInfo %v", m, p["authorizationInfo"])
		}
		if got, _ := get(p, "authorizationInfo.0.resourceAttributes.type").(string); got != w.rtype {
			t.Errorf("%s: resourceAttributes.type %q, want %q", m, got, w.rtype)
		}
		if get(p, "request.@type") != "type.googleapis.com/"+w.req {
			t.Errorf("%s: request %v", m, p["request"])
		}
		denied := get(p, "status.code") == float64(7)
		if *e.Label.Write != (w.write && !denied) {
			t.Errorf("%s: label write %v", m, *e.Label.Write)
		}
		if m == smAccess && (!strings.HasSuffix(rn, "/versions/latest") || get(p, "request.name") != rn || p["response"] != nil) {
			t.Errorf("AccessSecretVersion: name %q request %v response %v", rn, p["request"], p["response"])
		}
		if m == smAdd && get(p, "request.payload") != nil {
			t.Error("AddSecretVersion must never log the secret value")
		}
		if m == smSetIam && (get(p, "serviceData.policyDelta.bindingDeltas.0.role") != secretAccessor ||
			get(p, "serviceData.policyDelta.bindingDeltas.0.action") != "ADD") {
			t.Errorf("SetIamPolicy serviceData %v", p["serviceData"])
		}
	}
	for m := range want {
		if seen[m] == 0 {
			t.Errorf("no %s entry in eight weeks and the scenario", m)
		}
	}
	// The vendor-typed check and the sanity rules accept every entry.
	for _, e := range evs {
		b, err := json.Marshal(e.Record)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range conformance.GCP(b) {
			t.Fatalf("%s: %s\n%s", v.Check, v.Detail, b)
		}
	}
}

// gcp.audited_resource_labels accepts a generated entry and rejects one whose labels disagree with its payload; the
// Secret Manager resource form and the AccessSecretVersion log type are checked by the shared rules.
func TestSecretSanityRules(t *testing.T) {
	t.Parallel()
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400, false)
	c := sdktest.Ctx(1)
	base := scSecretsBulk(c, ts0+0.5, "x-1")[1]
	for _, tc := range []struct {
		rule, path string
		v          any
		want       string
	}{
		{"gcp.audited_resource_labels", "", nil, ""},
		{"gcp.audited_resource_labels", "resource.labels.method", "google.cloud.secretmanager.v1.SecretManagerService.GetSecret", "resource.labels.method"},
		{"gcp.audited_resource_labels", "resource.labels.service", "storage.googleapis.com", "resource.labels.service"},
		{"gcp.audited_resource_labels", "resource.type", "gcs_bucket", ""}, // another resource type: not this rule's
		{"gcp.resource_name_method", "", nil, ""},
		{"gcp.resource_name_method", "protoPayload.resourceName", "projects/p/secrets/a b", "on resourceName"},
		{"gcp.log_name_type", "logName", "projects/" + prod(c) + "/logs/cloudaudit.googleapis.com%2Factivity", "want data_access"},
	} {
		e := base
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		if tc.path != "" {
			keys := strings.Split(tc.path, ".")
			m := r.M
			for _, k := range keys[:len(keys)-1] {
				m = m[k].(map[string]any)
			}
			m[keys[len(keys)-1]] = tc.v
		}
		msgs := strings.Join(rules[tc.rule].Event(x, r), "; ")
		if (tc.want == "") != (msgs == "") || !strings.Contains(msgs, tc.want) {
			t.Errorf("%s with %s=%v: %q, want %q", tc.rule, tc.path, tc.v, msgs, tc.want)
		}
	}
}

// The planned writes keep each secret's story straight: a rotation destroys the version before the one it added,
// a temporary secret is created, gets version 1 and is deleted, and a grant never repeats a policy it already set.
func TestSecretPlannedWrites(t *testing.T) {
	t.Parallel()
	evs := secretEntries(t)
	added := map[string]string{} // secret -> newest added version name
	temp := map[string][]string{}
	var policies []string
	lookalikes := 0
	for _, e := range evs {
		p := payload(t, e)
		rn := p["resourceName"].(string)
		switch p["methodName"] {
		case smAdd:
			added[rn] = get(p, "response.name").(string)
			if strings.Contains(rn, "/secrets/tmp-") {
				temp[rn] = append(temp[rn], "add:"+added[rn][strings.LastIndexByte(added[rn], '/')+1:])
			}
		case smDestroy:
			secretName, v, _ := strings.Cut(rn, "/versions/")
			last := added[secretName]
			if last == "" || last[strings.LastIndexByte(last, '/')+1:] == v || get(p, "response.state") != "DESTROYED" {
				t.Errorf("destroy %s after add %s", rn, last)
			}
		case smCreate:
			temp[get(p, "response.name").(string)] = []string{"create"}
		case smDelete:
			temp[rn] = append(temp[rn], "delete")
		case smSetIam:
			b, _ := json.Marshal(get(p, "request"))
			if slices.Contains(policies, string(b)) {
				t.Errorf("identical SetIamPolicy repeated: %s", b)
			}
			policies = append(policies, string(b))
			if !strings.HasPrefix(get(p, "authenticationInfo.principalEmail").(string), "terraform@") || e.Label.Attribution.Confidence != "high" {
				t.Errorf("grant by %v", p["authenticationInfo"])
			}
		case smAccess:
			if e.Label.Lookalike == "secret_startup_reads" {
				lookalikes++
				if !strings.HasSuffix(get(p, "authenticationInfo.principalEmail").(string), ".iam.gserviceaccount.com") || len(e.Label.Detections) != 0 {
					t.Errorf("startup read %v %+v", p["authenticationInfo"], e.Label)
				}
			}
		}
	}
	if len(temp) == 0 || lookalikes == 0 || len(policies) == 0 {
		t.Fatalf("temp secrets %d, startup reads %d, grants %d: each must appear in eight weeks", len(temp), lookalikes, len(policies))
	}
	for rn, steps := range temp {
		if strings.Join(steps, ",") != "create,add:1,delete" && strings.Join(steps, ",") != "create,add:1" { // the last may run past the end
			t.Errorf("temporary secret %s: %v", rn, steps)
		}
	}
}

// The planted bulk read: one ListSecrets, then distinct prod secrets read one after another by one person from an
// unfamiliar network, every read labelled with the detection, none a write.
func TestSecretBulkAccessScenario(t *testing.T) {
	t.Parallel()
	w := worldWith(nil)
	c := sdk.NewCtx(7, w)
	b := w.GCP.SecretManager.BulkAccess
	if sc, ok := sdk.ScenarioByName("gcp_secrets_bulk_access"); !ok || sc.Class != sdk.ClassAttack || sc.Detections[0] != "gcp_secret_bulk_access" {
		t.Fatalf("scenario not registered: %+v", sc)
	}
	for i := 0; i < 5; i++ {
		evs := sdk.GenerateIncident(c, secretBulkAccessScenario, ts0, "gcp_secrets_bulk_access-x")
		if n := len(evs) - 1; n < b.Secrets.Min || n > b.Secrets.Max {
			t.Fatalf("%d reads, want %v", n, b.Secrets)
		}
		who := ""
		names := map[string]bool{}
		for j, e := range evs {
			p := payload(t, e)
			ip, err := netip.ParseAddr(get(p, "requestMetadata.callerIp").(string))
			if err != nil || !w.Net.Unfamiliar.Contains(ip) {
				t.Fatalf("caller %v is not in networks.unfamiliar", get(p, "requestMetadata.callerIp"))
			}
			email := get(p, "authenticationInfo.principalEmail").(string)
			if who == "" {
				who = email
			}
			l := e.Label
			if email != who || strings.HasSuffix(email, "gserviceaccount.com") || *l.Write || l.Attribution.Kind != "person" ||
				l.Attribution.Value != email || l.Scenario != "gcp_secrets_bulk_access" {
				t.Fatalf("event %d: %s %+v", j, email, l)
			}
			if !strings.Contains(get(p, "requestMetadata.callerSuppliedUserAgent").(string), "command/gcloud.secrets.") {
				t.Errorf("user agent %v", get(p, "requestMetadata.callerSuppliedUserAgent"))
			}
			if j == 0 {
				if p["methodName"] != smList || len(l.Detections) != 0 {
					t.Fatalf("first step %v %v", p["methodName"], l.Detections)
				}
				continue
			}
			rn := p["resourceName"].(string)
			if p["methodName"] != smAccess || names[rn] || !strings.HasPrefix(rn, "projects/"+w.GCPProd+"/") ||
				strings.Join(l.Detections, ",") != "gcp_secret_bulk_access" || e.TS <= evs[j-1].TS {
				t.Fatalf("read %d: %s %v %v", j, rn, l.Detections, e.TS)
			}
			names[rn] = true
		}
	}
}

// Without gcp.secret_manager (and the read weight), the source emits no Secret Manager entry and plans none.
func TestSecretManagerOff(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) {
		c.GCP.SecretManager = nil
		var reads []cfg.Weighted
		for _, r := range c.GCP.Baseline.Reads {
			if r.Call != smAccess {
				reads = append(reads, r)
			}
		}
		c.GCP.Baseline.Reads = reads
	})
	if secretSpecs(w, nil) != nil || secretsIn(w, w.GCPProd) != nil {
		t.Fatal("no section must plan nothing")
	}
	c := sdk.NewCtx(3, w)
	for _, e := range weeks(c, 3000, 600) {
		if payload(t, e)["serviceName"] == secretService {
			t.Fatalf("Secret Manager entry without the section: %v", payload(t, e)["methodName"])
		}
	}
}

// With every accessor already granted on every managed secret, a grant still changes the policy: it is allowed to
// repeat a member only when gcp.writes.repeat_identical says so, and never panics.
func TestSecretGrantWhenAllGranted(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(5)
	project := prod(c)
	next := secretGrant(project)
	n := 0
	for _, s := range secretsIn(c.World, project) {
		if s.managed {
			n += len(c.World.GCP.SecretManager.Accessors)
		}
	}
	members := map[string]bool{}
	for i := 0; i < n; i++ {
		e, _, done := next(c, ts0+float64(i))
		p := payload(t, e)
		k := p["resourceName"].(string) + " " + get(p, "serviceData.policyDelta.bindingDeltas.0.member").(string)
		if members[k] || !done {
			t.Fatalf("grant %d repeats %s", i, k)
		}
		members[k] = true
	}
	e, _, _ := next(c, ts0+float64(n)) // every pair granted: the job still writes
	if payload(t, e)["methodName"] != smSetIam {
		t.Fatal("grant after all granted")
	}
}

// Every successful Secret Manager write carries one timeline truth row for the entity it changes: a new secret or
// version is named by the response, the rest by the resourceName; a create's lifetime is its own, and a delete of
// that entity later in the run carries the same lifetime.
func TestSecretTruth(t *testing.T) {
	t.Parallel()
	wantAction := map[string]string{smCreate: "create", smAdd: "create", smDestroy: "delete", smDelete: "delete", smSetIam: "update"}
	life := map[string]string{}
	seen := map[string]int{}
	for _, e := range secretEntries(t) {
		p := payload(t, e)
		m := p["methodName"].(string)
		denied := get(p, "status.code") != nil
		if !*e.Label.Write || denied {
			if len(e.Changes) != 0 {
				t.Fatalf("%s (read or denied) has truth %+v", m, e.Changes)
			}
			continue
		}
		if len(e.Changes) != 1 {
			t.Fatalf("%s: %d truth rows", m, len(e.Changes))
		}
		ch := e.Changes[0]
		seen[m]++
		want := p["resourceName"].(string)
		if m == smCreate || m == smAdd {
			want = get(p, "response.name").(string)
		}
		if ch.Action != wantAction[m] || ch.Subject != want || ch.Entity != "gcp:"+want || ch.SourceAction != m ||
			ch.ActorRaw != get(p, "authenticationInfo.principalEmail") {
			t.Fatalf("%s truth %+v, want subject %s", m, ch, want)
		}
		if m == smSetIam && (len(ch.Paths) != 1 || ch.Paths[0].Path != "bindings" || ch.Paths[0].Op != "add") {
			t.Fatalf("grant paths %+v", ch.Paths)
		}
		if ch.Action == "create" {
			life[ch.Entity] = ch.Lifetime
		} else if l, ok := life[ch.Entity]; ok && l != ch.Lifetime {
			t.Fatalf("%s lifetime %s, created as %s", ch.Entity, ch.Lifetime, l)
		}
	}
	for m := range wantAction {
		if seen[m] == 0 {
			t.Errorf("no successful %s in the sample", m)
		}
	}
}
