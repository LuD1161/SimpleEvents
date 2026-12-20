package gcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// kmsWorld raises the planned KMS rates so a short sample holds every write, restores included.
func kmsWorld() *sdk.World {
	return worldWith(func(c *cfg.Config) {
		k := c.GCP.KMS
		w := 20.0
		k.Rotation.PerWeek, k.Retire.PerWeek, k.KeyGrant.PerWeek, k.NewKey.PerWeek = &w, &w, &w, &w
		k.Retire.RestoreShare = 0.5
	})
}

// kmsEntries is eight weeks of baseline and the destruction scenario, Cloud KMS entries only.
func kmsEntries(t *testing.T) []sdk.Ev {
	t.Helper()
	c := sdk.NewCtx(31, kmsWorld())
	evs := weeks(c, 20000, 240)
	evs = append(evs, sdk.GenerateIncident(c, kmsDestructionScenario, ts0, "gcp_kms_key_destruction_scheduled-1")...)
	var out []sdk.Ev
	for _, e := range evs {
		if payload(t, e)["serviceName"] == kmsService {
			out = append(out, e)
		}
	}
	return out
}

// Every Cloud KMS entry has its method's permission, log, monitored resource and typed request; the sanity rules
// and the vendor-typed check accept it; every successful write has one truth row.
func TestKMSRecordShapes(t *testing.T) {
	t.Parallel()
	want := map[string]struct {
		perm, log, rtype, req string
		write                 bool
	}{
		kmsEncrypt:       {"cloudkms.cryptoKeyVersions.useToEncrypt", "data_access", kmsKeyType, "google.cloud.kms.v1.EncryptRequest", false},
		kmsDecrypt:       {"cloudkms.cryptoKeyVersions.useToDecrypt", "data_access", kmsKeyType, "google.cloud.kms.v1.DecryptRequest", false},
		kmsCreateRing:    {"cloudkms.keyRings.create", "activity", kmsRingType, "google.cloud.kms.v1.CreateKeyRingRequest", true},
		kmsCreateKey:     {"cloudkms.cryptoKeys.create", "activity", kmsKeyType, "google.cloud.kms.v1.CreateCryptoKeyRequest", true},
		kmsCreateVersion: {"cloudkms.cryptoKeyVersions.create", "activity", kmsKeyType, "google.cloud.kms.v1.CreateCryptoKeyVersionRequest", true},
		kmsPrimary:       {"cloudkms.cryptoKeys.update", "activity", kmsKeyType, "google.cloud.kms.v1.UpdateCryptoKeyPrimaryVersionRequest", true},
		kmsDestroy:       {"cloudkms.cryptoKeyVersions.destroy", "activity", kmsVersionType, "google.cloud.kms.v1.DestroyCryptoKeyVersionRequest", true},
		kmsRestore:       {"cloudkms.cryptoKeyVersions.restore", "activity", kmsVersionType, "google.cloud.kms.v1.RestoreCryptoKeyVersionRequest", true},
		kmsSetIam:        {"cloudkms.cryptoKeys.setIamPolicy", "activity", kmsKeyType, "google.iam.v1.SetIamPolicyRequest", true},
	}
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400*90, false)
	seen := map[string]int{}
	for _, e := range kmsEntries(t) {
		p := payload(t, e)
		rec := e.Record.(map[string]any)
		m := p["methodName"].(string)
		w, ok := want[m]
		if !ok {
			t.Fatalf("unexpected method %s", m)
		}
		seen[m]++
		if get(rec, "resource.type") != w.rtype || get(p, "authorizationInfo.0.permission") != w.perm ||
			get(p, "request.@type") != "type.googleapis.com/"+w.req {
			t.Errorf("%s: resource %v authz %v request %v", m, rec["resource"], p["authorizationInfo"], p["request"])
		}
		if !strings.HasSuffix(rec["logName"].(string), "%2F"+w.log) {
			t.Errorf("%s in %s", m, rec["logName"])
		}
		denied := get(p, "status.code") == float64(7)
		if *e.Label.Write != (w.write && !denied) {
			t.Errorf("%s: write %v", m, *e.Label.Write)
		}
		if (*e.Label.Write) != (len(e.Changes) == 1) {
			t.Errorf("%s: %d truth rows", m, len(e.Changes))
		}
		if !w.write && (p["response"] != nil || get(p, "request.plaintext") != nil || get(p, "request.ciphertext") != nil) {
			t.Errorf("%s must log neither data nor a response: %v", m, p)
		}
		for _, id := range []string{"gcp.resource_name_method", "gcp.project_consistency", "gcp.log_name_type", "gcp.kms_resource_labels"} {
			r, err := sanity.Decode(&e)
			if err != nil {
				t.Fatal(err)
			}
			if msgs := rules[id].Event(x, r); len(msgs) > 0 {
				t.Errorf("%s: %s: %v", m, id, msgs)
			}
		}
		b, _ := json.Marshal(e.Record)
		for _, v := range conformance.GCP(b) {
			t.Fatalf("%s: %s\n%s", v.Check, v.Detail, b)
		}
	}
	for m := range want {
		if seen[m] == 0 {
			t.Errorf("no %s entry in eight weeks", m)
		}
	}
}

// The writes keep each key's story straight: a rotation makes the version it created primary, a retirement never
// destroys a primary or a version already scheduled, a restore follows the destroy of the same version, and the
// truth rows name the version (create: the response's name) with the documented paths.
func TestKMSPlannedWrites(t *testing.T) {
	t.Parallel()
	created := map[string]string{} // key -> newest version name created
	primary := map[string]string{} // key -> primary version name
	scheduled := map[string]bool{} // version names scheduled for destruction
	var retired, restored, grants int
	for _, e := range kmsEntries(t) {
		p := payload(t, e)
		rn := p["resourceName"].(string)
		if !*e.Label.Write {
			continue
		}
		ch := e.Changes[0]
		switch p["methodName"] {
		case kmsCreateVersion:
			created[rn] = get(p, "response.name").(string)
			if ch.Entity != "gcp:"+created[rn] || ch.Action != "create" {
				t.Errorf("create version truth %+v", ch)
			}
		case kmsPrimary:
			v := rn + "/cryptoKeyVersions/" + get(p, "request.cryptoKeyVersionId").(string)
			if created[rn] != v || ch.Paths[0].Path != "primary" {
				t.Errorf("primary %s after create %s; paths %+v", v, created[rn], ch.Paths)
			}
			primary[rn] = v
		case kmsDestroy:
			key, _, _ := strings.Cut(rn, "/cryptoKeyVersions/")
			if scheduled[rn] || get(p, "response.state") != "DESTROY_SCHEDULED" || get(p, "response.destroyTime") == nil ||
				ch.Action != "update" || ch.Paths[0].Path != "state" {
				t.Errorf("destroy %s: %v %+v", rn, p["response"], ch)
			}
			if e.Label.Scenario == "baseline" {
				retired++
				if primary[key] == rn || e.Label.Lookalike != "kms_version_retired" || len(e.Label.Detections) != 0 {
					t.Errorf("retirement of %s (primary %s): %+v", rn, primary[key], e.Label)
				}
				scheduled[rn] = true
			}
		case kmsRestore:
			restored++
			if !scheduled[rn] || get(p, "response.state") != "DISABLED" || e.Label.Attribution.Kind != "person" {
				t.Errorf("restore %s: %v %+v", rn, p["response"], e.Label)
			}
			delete(scheduled, rn)
		case kmsSetIam:
			grants++
			if get(p, "serviceData.policyDelta.bindingDeltas.0.role") != kmsRole || ch.Paths[0].Path != "bindings" {
				t.Errorf("grant %v %+v", p["serviceData"], ch)
			}
		}
	}
	if retired == 0 || restored == 0 || grants == 0 {
		t.Fatalf("retired %d, restored %d, grants %d: each must appear", retired, restored, grants)
	}
}

// The planted destruction: one console DestroyCryptoKeyVersion of a prod key's primary version by a person, with
// the detection, and unplanned_change_managed_resource exactly when the key is in Terraform.
func TestKMSDestructionScenario(t *testing.T) {
	t.Parallel()
	w := worldWith(nil)
	c := sdk.NewCtx(7, w)
	if sc, ok := sdk.ScenarioByName("gcp_kms_key_destruction_scheduled"); !ok || sc.Class != sdk.ClassAttack || sc.Attack != "T1485" {
		t.Fatalf("scenario not registered: %+v", sc)
	}
	managed, unmanaged := 0, 0
	for i := 0; i < 40; i++ {
		evs := sdk.GenerateIncident(c, kmsDestructionScenario, ts0, "x-1")
		if len(evs) != 1 {
			t.Fatalf("%d events", len(evs))
		}
		e := evs[0]
		p := payload(t, e)
		rn := p["resourceName"].(string)
		key, _, _ := strings.Cut(rn, "/cryptoKeyVersions/")
		var k kmsKey
		for _, x := range kmsKeysIn(w, w.GCPProd) {
			if x.rn() == key {
				k = x
			}
		}
		if k.name == "" || rn != k.versionRN(kmsStateOf(c, k).primary) || p["methodName"] != kmsDestroy ||
			e.Label.Attribution.Kind != "person" || get(p, "requestMetadata.callerSuppliedUserAgent") != ConsoleUA {
			t.Fatalf("destruction %s %+v", rn, e.Label)
		}
		want := "gcp_kms_key_destroy_scheduled"
		if k.managed {
			managed++
			want += ",unplanned_change_managed_resource"
		} else {
			unmanaged++
		}
		if strings.Join(e.Label.Detections, ",") != want {
			t.Fatalf("detections %v for managed %v", e.Label.Detections, k.managed)
		}
	}
	if managed == 0 || unmanaged == 0 {
		t.Fatalf("managed %d, unmanaged %d", managed, unmanaged)
	}
}

// Without gcp.kms (and the Encrypt and Decrypt weights), the source emits no Cloud KMS entry and plans none.
func TestKMSOff(t *testing.T) {
	t.Parallel()
	w := worldWith(func(c *cfg.Config) {
		c.GCP.KMS = nil
		var reads []cfg.Weighted
		for _, r := range c.GCP.Baseline.Reads {
			if r.Call != kmsEncrypt && r.Call != kmsDecrypt {
				reads = append(reads, r)
			}
		}
		c.GCP.Baseline.Reads = reads
	})
	if kmsSpecs(w, nil) != nil || kmsKeysIn(w, w.GCPProd) != nil {
		t.Fatal("no section must plan nothing")
	}
	c := sdk.NewCtx(3, w)
	for _, e := range weeks(c, 3000, 600) {
		if payload(t, e)["serviceName"] == kmsService {
			t.Fatalf("Cloud KMS entry without the section: %v", payload(t, e)["methodName"])
		}
	}
	if evs := scKMSDestroy(c, ts0, "x-1"); evs != nil {
		t.Fatal("the scenario must plant nothing without keys")
	}
}

// gcp.kms_resource_labels rejects labels that disagree with resourceName and a resourceName of the wrong form; the
// project's own SetIamPolicy keeps its project form while KMS's names a key.
func TestKMSSanityRules(t *testing.T) {
	t.Parallel()
	rules := gcpRuleMap(t)
	x := sanity.NewEnv(nil, ts0-3600, ts0+86400, false)
	c := sdktest.Ctx(1)
	base := scKMSDestroy(c, ts0, "x-1")[0]
	for _, tc := range []struct {
		rule, path string
		v          any
		want       string
	}{
		{"gcp.kms_resource_labels", "", nil, ""},
		{"gcp.kms_resource_labels", "resource.labels.crypto_key_version_id", "99", "crypto_key_version_id"},
		{"gcp.kms_resource_labels", "protoPayload.resourceName", "projects/p/keyRings/x", "is not a cloudkms_cryptokeyversion name"},
		{"gcp.kms_resource_labels", "resource.type", "gcs_bucket", ""},
		{"gcp.resource_name_method", "", nil, ""},
		{"gcp.resource_name_method", "resource.type", kmsKeyType, "want \"cloudkms_cryptokeyversion\""},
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
	if g, ok := gcpMethodFor("cloudresourcemanager.googleapis.com", "SetIamPolicy"); !ok || g.rtype != "project" {
		t.Error("the project's SetIamPolicy must keep its form")
	}
	if g, ok := gcpMethodFor(kmsService, "SetIamPolicy"); !ok || g.rtype != kmsKeyType {
		t.Error("Cloud KMS SetIamPolicy names a key")
	}
	if _, ok := gcpMethodOf(kmsCreateRing); !ok {
		t.Error("gcpMethodOf falls back to the KMS table")
	}
}

// A grant with every user already granted on every managed key still writes; the new-key job without a new key
// ring creates the key in a configured ring.
func TestKMSGrantAndNewKey(t *testing.T) {
	t.Parallel()
	c := sdktest.Ctx(5)
	project := prod(c)
	next := kmsGrant(project)
	n := len(managedKeys(kmsKeysIn(c.World, project))) * len(c.World.GCP.KMS.Users)
	for i := 0; i <= n; i++ {
		if e, _, done := next(c, ts0+float64(i)); !done || payload(t, e)["methodName"] != kmsSetIam {
			t.Fatalf("grant %d", i)
		}
	}
	c.World.GCP.KMS.NewKey.NewRingShare = 0
	e, _, done := kmsNewKey(project)(c, ts0)
	if !done || payload(t, e)["methodName"] != kmsCreateKey {
		t.Fatalf("new key without a new ring: %v", payload(t, e)["methodName"])
	}
}
