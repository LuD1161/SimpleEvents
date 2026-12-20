package gcp

// Cloud KMS audit entries: the key writes (Admin Activity) and Encrypt and Decrypt (Data Access), the baseline that
// makes them, and the planted scheduled destruction of a key version.
//
// Record shapes, and what each rests on:
//   - Methods, their permissions and their log: https://cloud.google.com/kms/docs/audit-logging (serviceName
//     cloudkms.googleapis.com, in its filter protoPayload.serviceName="cloudkms.googleapis.com"). Its filters name
//     each method by its short name, protoPayload.methodName="DestroyCryptoKeyVersion", and so do the KMS
//     monitoring page's (below), so methodName is the bare RPC name. CreateKeyRing (cloudkms.keyRings.create),
//     CreateCryptoKey (cloudkms.cryptoKeys.create), CreateCryptoKeyVersion (cloudkms.cryptoKeyVersions.create),
//     UpdateCryptoKeyPrimaryVersion (cloudkms.cryptoKeys.update), DestroyCryptoKeyVersion
//     (cloudkms.cryptoKeyVersions.destroy), RestoreCryptoKeyVersion (cloudkms.cryptoKeyVersions.restore) and
//     SetIamPolicy (google.iam.v1.IAMPolicy, cloudkms.cryptoKeys.setIamPolicy) are ADMIN_WRITE, Admin Activity.
//     Encrypt (cloudkms.cryptoKeyVersions.useToEncrypt) and Decrypt (cloudkms.cryptoKeyVersions.useToDecrypt)
//     are DATA_READ, Data Access, which is off by default (https://cloud.google.com/logging/docs/audit).
//   - The monitored resources: cloudkms_keyring (labels project_id, location, key_ring_id), cloudkms_cryptokey
//     (plus crypto_key_id) and cloudkms_cryptokeyversion (plus crypto_key_version_id)
//     (https://cloud.google.com/logging/docs/api/v2/resource-list). The KMS monitoring page's log-based metric
//     for "the scheduled destruction of a key version" filters resource.type=cloudkms_cryptokeyversion AND
//     protoPayload.methodName=DestroyCryptoKeyVersion, and calls it "an administrator activity"
//     (https://cloud.google.com/kms/docs/monitoring).
//   - Requests and responses: the messages of the RPC reference
//     (https://cloud.google.com/kms/docs/reference/rpc/google.cloud.kms.v1; the same messages as the Go types in
//     cloud.google.com/go/kms/apiv1/kmspb): CreateKeyRingRequest (parent, key_ring_id, key_ring), CreateCryptoKeyRequest
//     (parent, crypto_key_id, crypto_key), CreateCryptoKeyVersionRequest (parent, crypto_key_version),
//     UpdateCryptoKeyPrimaryVersionRequest (name, crypto_key_version_id), DestroyCryptoKeyVersionRequest and
//     RestoreCryptoKeyVersionRequest (name), EncryptRequest and DecryptRequest (name), the KeyRing, CryptoKey and
//     CryptoKeyVersion they return, and google.iam.v1.SetIamPolicyRequest. Resource names:
//     projects/*/locations/*/keyRings/*[/cryptoKeys/*[/cryptoKeyVersions/*]]. Ids match [a-zA-Z0-9_-]{1,63}.
//   - States: DestroyCryptoKeyVersion schedules the version for destruction (state DESTROY_SCHEDULED, destroy_time
//     set) and the material goes for good at destroy_time; RestoreCryptoKeyVersion, before then, sets it DISABLED
//     and clears destroy_time (the RPC reference). The default scheduled duration is 30 days
//     (https://cloud.google.com/kms/docs/destroy-restore), the allowed one 24 hours to 120 days
//     (https://cloud.google.com/kms/docs/create-key, which also says a new key's initial version is "Pending
//     generation"). Manual rotation is CreateCryptoKeyVersion, then UpdateCryptoKeyPrimaryVersion (CryptoKey.
//     next_rotation_time in the RPC reference).
//
// Not documented, so our reading: no Google page publishes a whole Cloud KMS audit entry. So which resourceName and
// resource.type a create carries: a key ring or key create names the new resource (its id is in the request, and
// the monitored resource has a label for it), a version create names the key it is created in (the server picks the
// version id) on cloudkms_cryptokey. Which methods log their response: the writes do, Encrypt and Decrypt do not
// (as Secret Manager's documented AccessSecretVersion read). Encrypt and Decrypt never log plaintext or ciphertext,
// as no audit log should hold data. SetIamPolicy carries its binding change as serviceData.policyDelta, as the
// gcp source's other SetIamPolicy entries do. authorizationInfo.resourceAttributes stays empty, as for most gcp
// entries: no page names a type for it.

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	kmsService     = "cloudkms.googleapis.com"
	kmsRingType    = "cloudkms_keyring"
	kmsKeyType     = "cloudkms_cryptokey"
	kmsVersionType = "cloudkms_cryptokeyversion"
	kmsRole        = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
	kmsTypePrefix  = "type.googleapis.com/google.cloud.kms.v1."
	// kmsAlgorithm and kmsProtection are what a symmetric software key's versions report (CryptoKeyVersion.algorithm
	// GOOGLE_SYMMETRIC_ENCRYPTION, protection_level SOFTWARE in the RPC reference).
	kmsAlgorithm  = "GOOGLE_SYMMETRIC_ENCRYPTION"
	kmsProtection = "SOFTWARE"
	// secondsPerDay converts gcp.kms.destroy_scheduled_days into a Duration and destroy_time.
	secondsPerDay = 86400
)

// The methods, as protoPayload.methodName carries them (the short RPC name; see above).
const (
	kmsCreateRing    = "CreateKeyRing"
	kmsCreateKey     = "CreateCryptoKey"
	kmsCreateVersion = "CreateCryptoKeyVersion"
	kmsPrimary       = "UpdateCryptoKeyPrimaryVersion"
	kmsDestroy       = "DestroyCryptoKeyVersion"
	kmsRestore       = "RestoreCryptoKeyVersion"
	kmsSetIam        = "SetIamPolicy" // google.iam.v1.IAMPolicy, the same name as the project's own SetIamPolicy
	kmsEncrypt       = "Encrypt"
	kmsDecrypt       = "Decrypt"
)

// kmsEncryptRead and kmsDecryptRead are the baseline read rows of Encrypt and Decrypt: gcp.baseline.reads weighs them
// with the other reads; Baseline hands their slot to kmsBaselineRead.
var (
	kmsEncryptRead = read{kmsService, kmsEncrypt, "cloudkms.cryptoKeyVersions.useToEncrypt", kmsKeyType}
	kmsDecryptRead = read{kmsService, kmsDecrypt, "cloudkms.cryptoKeyVersions.useToDecrypt", kmsKeyType}
)

// kmsGCloudMethods are the Cloud KMS methods a person calls from gcloud (gcp.gcloud_commands).
var kmsGCloudMethods = []string{kmsRestore}

// The resourceName of a Cloud KMS entry, by resource: a key ring, a key, a key version. Group 1 is the project.
var (
	kmsRingRe    = regexp.MustCompile(`^projects/([^/]+)/locations/(global|[a-z]+-[a-z]+[0-9])/keyRings/([a-zA-Z0-9_-]{1,63})$`)
	kmsKeyRe     = regexp.MustCompile(`^projects/([^/]+)/locations/(global|[a-z]+-[a-z]+[0-9])/keyRings/([a-zA-Z0-9_-]{1,63})/cryptoKeys/([a-zA-Z0-9_-]{1,63})$`)
	kmsVersionRe = regexp.MustCompile(`^projects/([^/]+)/locations/(global|[a-z]+-[a-z]+[0-9])/keyRings/([a-zA-Z0-9_-]{1,63})/cryptoKeys/([a-zA-Z0-9_-]{1,63})/cryptoKeyVersions/([1-9][0-9]*)$`)
)

// kmsMethods are the resource forms of the Cloud KMS methods, looked up by exact name when serviceName is
// cloudkms.googleapis.com (SetIamPolicy shares its name with the project's own).
var kmsMethods = []gcpMethod{
	{kmsCreateRing, kmsRingRe, kmsRingType},
	{kmsCreateKey, kmsKeyRe, kmsKeyType}, {kmsCreateVersion, kmsKeyRe, kmsKeyType}, {kmsPrimary, kmsKeyRe, kmsKeyType},
	{kmsSetIam, kmsKeyRe, kmsKeyType}, {kmsEncrypt, kmsKeyRe, kmsKeyType}, {kmsDecrypt, kmsKeyRe, kmsKeyType},
	{kmsDestroy, kmsVersionRe, kmsVersionType}, {kmsRestore, kmsVersionRe, kmsVersionType},
}

// The Cloud KMS methods join the package's shared tables, as GKE's do (gke.go): the gcloud methods catalog, the
// event catalog and the baseline read catalog. A package variable, not an init function, so this runs before any
// init.
var _ = registerKMS()

func registerKMS() bool {
	gcloudMethods = append(gcloudMethods, kmsGCloudMethods...)
	gcpEventRows = append(gcpEventRows, kmsEventRows...)
	reads = append(reads, kmsEncryptRead, kmsDecryptRead)
	return true
}

// kmsKey is one configured crypto key, resolved to its project id.
type kmsKey struct {
	project, location, ring, name string
	managed                       bool
}

func (k kmsKey) ringRN() string {
	return "projects/" + k.project + "/locations/" + k.location + "/keyRings/" + k.ring
}
func (k kmsKey) rn() string             { return k.ringRN() + "/cryptoKeys/" + k.name }
func (k kmsKey) versionRN(n int) string { return k.rn() + "/cryptoKeyVersions/" + strconv.Itoa(n) }
func (k kmsKey) ringLabels() map[string]string {
	return map[string]string{"location": k.location, "key_ring_id": k.ring}
}
func (k kmsKey) keyLabels() map[string]string {
	return map[string]string{"location": k.location, "key_ring_id": k.ring, "crypto_key_id": k.name}
}
func (k kmsKey) versionLabels(n int) map[string]string {
	l := k.keyLabels()
	l["crypto_key_version_id"] = strconv.Itoa(n)
	return l
}

// kmsKeysIn are the configured keys of project, in configuration order.
func kmsKeysIn(w *sdk.World, project string) []kmsKey {
	k := w.GCP.KMS
	if k == nil {
		return nil
	}
	env := ""
	for _, p := range w.GCP.Projects {
		if p.ID == project {
			env = p.Env
		}
	}
	loc := map[string]string{}
	for _, r := range k.KeyRings {
		if r.Project == env {
			loc[r.Name] = r.Location
		}
	}
	var out []kmsKey
	for _, x := range k.Keys {
		if x.Project == env {
			out = append(out, kmsKey{project, loc[x.KeyRing], x.KeyRing, x.Name, x.Terraform != ""})
		}
	}
	return out
}

func managedKeys(keys []kmsKey) []kmsKey {
	return slices.DeleteFunc(slices.Clone(keys), func(k kmsKey) bool { return !k.managed })
}

// kmsState is what the baseline knows about one key: its newest version, its primary, the versions not ENABLED
// (scheduled for destruction, or disabled by a restore) and who holds kmsRole on it, so a write always changes
// something and never acts on a version in the wrong state.
type kmsState struct {
	latest, primary int
	states          map[int]string
	users           []string // members, in grant order
}

func kmsStateOf(c *sdk.Ctx, k kmsKey) *kmsState {
	m, ok := c.Sessions["gcp.kms"].(map[string]*kmsState)
	if !ok {
		m = map[string]*kmsState{}
		c.Sessions["gcp.kms"] = m
	}
	st, ok := m[k.rn()]
	if !ok {
		// A configured key existed before the window, with some versions already: a stable count per key.
		v := c.World.GCP.KMS.Versions
		n := v.Min + int(c.Stable("gcp-kms-versions", k.rn())%uint64(v.Max-v.Min+1))
		st = &kmsState{latest: n, primary: n, states: map[int]string{}}
		m[k.rn()] = st
	}
	return st
}

// retirable are the versions of k that are older than the primary and still ENABLED.
func (st *kmsState) retirable() []int {
	var out []int
	for v := 1; v < st.primary; v++ {
		if st.states[v] == "" {
			out = append(out, v)
		}
	}
	return out
}

// ---------------------------------------------------------------- records

// kmsEv is one Cloud KMS entry on rn, a resource of monitored resource type rtype with labels.
func kmsEv(c *sdk.Ctx, ts float64, a actor, k kmsKey, method, rn, rtype string, labels map[string]string, permission string,
	write bool, req, resp map[string]any, sd proto.Message, denied bool, scenario, inc string, dets []string) sdk.Ev {
	var rp *structpb.Struct
	if resp != nil {
		rp = mustStruct(resp)
	}
	return emit(c, ts, a, call{project: k.project, service: kmsService, method: method, resourceName: rn, rtype: rtype,
		labels: labels, permission: permission, write: write, managed: k.managed, request: mustStruct(req), response: rp,
		serviceData: sd, denied: denied, scenario: scenario, incident: inc, detections: dets})
}

// kmsVersion is a CryptoKeyVersion message of version n of k in state.
func kmsVersion(k kmsKey, n int, state string) map[string]any {
	return map[string]any{"name": k.versionRN(n), "state": state, "protectionLevel": kmsProtection, "algorithm": kmsAlgorithm}
}

// kmsCryptoOp is one Encrypt or Decrypt with k: a Data Access read (DATA_READ) on the key, which uses its primary
// (Encrypt) or the version the ciphertext names (Decrypt).
func kmsCryptoOp(c *sdk.Ctx, ts float64, a actor, k kmsKey, r read, denied bool) sdk.Ev {
	return kmsEv(c, ts, a, k, r.method, k.rn(), kmsKeyType, k.keyLabels(), r.permission, false,
		map[string]any{"@type": kmsTypePrefix + r.method + "Request", "name": k.rn()}, nil, nil, denied, "baseline", "", nil)
}

func kmsCreateRingEv(c *sdk.Ctx, ts float64, a actor, k kmsKey) sdk.Ev {
	parent := "projects/" + k.project + "/locations/" + k.location
	return kmsEv(c, ts, a, k, kmsCreateRing, k.ringRN(), kmsRingType, k.ringLabels(), "cloudkms.keyRings.create", true,
		map[string]any{"@type": kmsTypePrefix + "CreateKeyRingRequest", "parent": parent, "keyRingId": k.ring, "keyRing": map[string]any{}},
		map[string]any{"@type": kmsTypePrefix + "KeyRing", "name": k.ringRN(), "createTime": protoTS(ts)}, nil, false, "baseline", "", nil)
}

// kmsCreateKeyEv creates k, a symmetric software key; its initial version 1 is its primary.
func kmsCreateKeyEv(c *sdk.Ctx, ts float64, a actor, k kmsKey) sdk.Ev {
	days := strconv.FormatFloat(c.World.GCP.KMS.DestroyScheduledDays*secondsPerDay, 'f', -1, 64) + "s"
	spec := map[string]any{"purpose": "ENCRYPT_DECRYPT", "destroyScheduledDuration": days,
		"versionTemplate": map[string]any{"algorithm": kmsAlgorithm, "protectionLevel": kmsProtection}}
	resp := map[string]any{"@type": kmsTypePrefix + "CryptoKey", "name": k.rn(), "createTime": protoTS(ts),
		"primary": kmsVersion(k, 1, "PENDING_GENERATION")}
	for f, v := range spec {
		resp[f] = v
	}
	return kmsEv(c, ts, a, k, kmsCreateKey, k.rn(), kmsKeyType, k.keyLabels(), "cloudkms.cryptoKeys.create", true,
		map[string]any{"@type": kmsTypePrefix + "CreateCryptoKeyRequest", "parent": k.ringRN(), "cryptoKeyId": k.name, "cryptoKey": spec},
		resp, nil, false, "baseline", "", nil)
}

// kmsCreateVersionEv adds the next version to k: the entry names the key, the response the new version.
func kmsCreateVersionEv(c *sdk.Ctx, ts float64, a actor, k kmsKey) sdk.Ev {
	st := kmsStateOf(c, k)
	st.latest++
	resp := kmsVersion(k, st.latest, "PENDING_GENERATION")
	resp["@type"] = kmsTypePrefix + "CryptoKeyVersion"
	resp["createTime"] = protoTS(ts)
	return kmsEv(c, ts, a, k, kmsCreateVersion, k.rn(), kmsKeyType, k.keyLabels(), "cloudkms.cryptoKeyVersions.create", true,
		map[string]any{"@type": kmsTypePrefix + "CreateCryptoKeyVersionRequest", "parent": k.rn(), "cryptoKeyVersion": map[string]any{}},
		resp, nil, false, "baseline", "", nil)
}

// kmsPrimaryEv makes version n the primary of k.
func kmsPrimaryEv(c *sdk.Ctx, ts float64, a actor, k kmsKey, n int) sdk.Ev {
	kmsStateOf(c, k).primary = n
	return kmsEv(c, ts, a, k, kmsPrimary, k.rn(), kmsKeyType, k.keyLabels(), "cloudkms.cryptoKeys.update", true,
		map[string]any{"@type": kmsTypePrefix + "UpdateCryptoKeyPrimaryVersionRequest", "name": k.rn(), "cryptoKeyVersionId": strconv.Itoa(n)},
		map[string]any{"@type": kmsTypePrefix + "CryptoKey", "name": k.rn(), "purpose": "ENCRYPT_DECRYPT", "primary": kmsVersion(k, n, "ENABLED")},
		nil, false, "baseline", "", nil)
}

// kmsDestroyEv schedules version n of k for destruction: state DESTROY_SCHEDULED until destroy_time,
// gcp.kms.destroy_scheduled_days later.
func kmsDestroyEv(c *sdk.Ctx, ts float64, a actor, k kmsKey, n int, scenario, inc string, dets []string) sdk.Ev {
	if scenario == "baseline" {
		kmsStateOf(c, k).states[n] = "DESTROY_SCHEDULED"
	}
	resp := kmsVersion(k, n, "DESTROY_SCHEDULED")
	resp["@type"] = kmsTypePrefix + "CryptoKeyVersion"
	resp["destroyTime"] = protoTS(ts + c.World.GCP.KMS.DestroyScheduledDays*secondsPerDay)
	return kmsEv(c, ts, a, k, kmsDestroy, k.versionRN(n), kmsVersionType, k.versionLabels(n), "cloudkms.cryptoKeyVersions.destroy", true,
		map[string]any{"@type": kmsTypePrefix + "DestroyCryptoKeyVersionRequest", "name": k.versionRN(n)},
		resp, nil, false, scenario, inc, dets)
}

// kmsRestoreEv restores version n of k, scheduled for destruction: it becomes DISABLED.
func kmsRestoreEv(c *sdk.Ctx, ts float64, a actor, k kmsKey, n int) sdk.Ev {
	kmsStateOf(c, k).states[n] = "DISABLED"
	resp := kmsVersion(k, n, "DISABLED")
	resp["@type"] = kmsTypePrefix + "CryptoKeyVersion"
	return kmsEv(c, ts, a, k, kmsRestore, k.versionRN(n), kmsVersionType, k.versionLabels(n), "cloudkms.cryptoKeyVersions.restore", true,
		map[string]any{"@type": kmsTypePrefix + "RestoreCryptoKeyVersionRequest", "name": k.versionRN(n)},
		resp, nil, false, "baseline", "", nil)
}

// kmsGrantEv is a SetIamPolicy on k that adds member as kmsRole: the request carries the whole new policy, serviceData
// the one binding it adds.
func kmsGrantEv(c *sdk.Ctx, ts float64, a actor, k kmsKey, member string) sdk.Ev {
	st := kmsStateOf(c, k)
	st.users = append(st.users, member)
	members := make([]any, len(st.users))
	for i, m := range st.users {
		members[i] = m
	}
	policy := map[string]any{"bindings": []any{map[string]any{"role": kmsRole, "members": members}}}
	return kmsEv(c, ts, a, k, kmsSetIam, k.rn(), kmsKeyType, k.keyLabels(), "cloudkms.cryptoKeys.setIamPolicy", true,
		map[string]any{"@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest", "resource": k.rn(), "policy": policy},
		nil, iamAuditData(iampb.BindingDelta_ADD, kmsRole, member), false, "baseline", "", nil) //nolint:staticcheck // see iamAuditData
}

// ---------------------------------------------------------------- baseline

// kmsBaselineRead is a routine Encrypt or Decrypt in project: a workload, as one of gcp.kms.users, uses one of the
// project's keys.
func kmsBaselineRead(c *sdk.Ctx, ts float64, project string, r read) sdk.Ev {
	k := sdk.Pick(c, kmsKeysIn(c.World, project))
	a := workloadActor(project, sdk.Pick(c, c.World.GCP.KMS.Users))
	return kmsCryptoOp(c, ts, a, k, r, c.Float() < c.World.GCPBaseline.PermissionDenied)
}

// kmsSpecs are the planned Cloud KMS sequences (gcp.kms), none without the section.
func kmsSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	k := w.GCP.KMS
	if k == nil {
		return nil
	}
	managedIn := func(project string) bool { return len(managedKeys(kmsKeysIn(w, project))) > 0 }
	return []cadence.Spec{
		{Kind: "kms.rotation", Rate: k.Rotation.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if !managedIn(project) {
				return nil // Terraform manages no key in the project
			}
			return &cadence.Seq{Next: kmsRotation(project)}
		}},
		{Kind: "kms.key_grant", Rate: k.KeyGrant.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if !managedIn(project) {
				return nil
			}
			return &cadence.Seq{Next: kmsGrant(project)}
		}},
		{Kind: "kms.new_key", Rate: k.NewKey.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: kmsNewKey(pickProject(r))}
		}},
		{Kind: "lookalikes.kms_version_retired", Rate: k.Retire.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if !managedIn(project) {
				return nil
			}
			return &cadence.Seq{Next: cadence.Lookalike("kms_version_retired", kmsRetire(project))}
		}},
	}
}

// kmsRotation is Terraform in CI rotating a managed key of project: a new version, then that version made primary.
func kmsRotation(project string) cadence.Next {
	var k kmsKey
	var a actor
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		step++
		if step == 1 {
			k = sdk.Pick(c, managedKeys(kmsKeysIn(c.World, project)))
			a = ciActor(c, project, nil)
			return kmsCreateVersionEv(c, ts, a, k), cadence.Gap(c, c.World.GCP.KMS.Rotation.GapSeconds), false
		}
		return kmsPrimaryEv(c, ts, a, k, kmsStateOf(c, k).latest), 0, true
	}
}

// kmsRetire is the lookalike of gcp_kms_key_destruction_scheduled: Terraform in CI schedules the destruction of an
// old version of a managed key, one that is no longer primary. When no managed key of the project has such a
// version, the run rotates a key first (new version, made primary) and retires the version that was primary. With
// gcp.kms.retire.restore_share a person restores the version with gcloud some hours later. The attack is a person on
// the console destroying a key's primary version.
func kmsRetire(project string) cadence.Next {
	var k kmsKey
	var a actor
	var steps []func(c *sdk.Ctx, ts float64) sdk.Ev
	var gaps []float64
	started := false
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		rt := c.World.GCP.KMS.Retire
		if !started {
			started = true
			a = ciActor(c, project, nil)
			keys := managedKeys(kmsKeysIn(c.World, project))
			var cands []kmsKey
			for _, x := range keys {
				if len(kmsStateOf(c, x).retirable()) > 0 {
					cands = append(cands, x)
				}
			}
			if len(cands) > 0 {
				k = sdk.Pick(c, cands)
			} else {
				k = sdk.Pick(c, keys)
				steps = append(steps,
					func(c *sdk.Ctx, ts float64) sdk.Ev { return kmsCreateVersionEv(c, ts, a, k) },
					func(c *sdk.Ctx, ts float64) sdk.Ev { return kmsPrimaryEv(c, ts, a, k, kmsStateOf(c, k).latest) })
				gaps = append(gaps, cadence.Gap(c, c.World.GCP.KMS.Rotation.GapSeconds), cadence.Gap(c, c.World.GCP.KMS.Rotation.GapSeconds))
			}
			var n int
			steps = append(steps, func(c *sdk.Ctx, ts float64) sdk.Ev {
				n = sdk.Pick(c, kmsStateOf(c, k).retirable())
				return kmsDestroyEv(c, ts, a, k, n, "baseline", "", nil)
			})
			if c.Float() < rt.RestoreShare {
				gaps = append(gaps, 3600*c.Uniform(rt.RestoreAfterHours.Min, rt.RestoreAfterHours.Max))
				steps = append(steps, func(c *sdk.Ctx, ts float64) sdk.Ev {
					return kmsRestoreEv(c, ts, baselineUser(c, ts, sdk.PersonAt(c, ts)), k, n)
				})
			}
		}
		e := steps[0](c, ts)
		steps = steps[1:]
		if len(steps) == 0 {
			return e, 0, true
		}
		gap := gaps[0]
		gaps = gaps[1:]
		return e, gap, false
	}
}

// kmsGrant is Terraform in CI granting a workload's service account kmsRole on a managed key of project. With
// gcp.writes.repeat_identical false it grants a member the key does not have yet, on a key that lacks one.
func kmsGrant(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		type cand struct {
			k      kmsKey
			member string
		}
		var all, fresh []cand
		for _, k := range managedKeys(kmsKeysIn(c.World, project)) {
			for _, name := range c.World.GCP.KMS.Users {
				m := "serviceAccount:" + name + "@" + project + ".iam.gserviceaccount.com"
				all = append(all, cand{k, m})
				if !slices.Contains(kmsStateOf(c, k).users, m) {
					fresh = append(fresh, cand{k, m})
				}
			}
		}
		if len(fresh) > 0 && !c.World.GCP.Writes.RepeatIdentical {
			all = fresh
		}
		x := sdk.Pick(c, all)
		return kmsGrantEv(c, ts, ciActor(c, project, nil), x.k, x.member), 0, true
	}
}

// kmsNewKey is Terraform in CI creating a new key data-<hex> in a configured key ring of project or, with
// gcp.kms.new_key.new_ring_share, in a new key ring svc-<hex> it creates first, at a configured ring's location.
// Key rings and keys cannot be deleted, so the new ones stay; the baseline keeps to the configured keys.
func kmsNewKey(project string) cadence.Next {
	var k kmsKey
	var a actor
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		nk := c.World.GCP.KMS.NewKey
		step++
		if step == 1 {
			base := sdk.Pick(c, kmsKeysIn(c.World, project))
			k = kmsKey{project, base.location, base.ring, "data-" + c.Hex(6), true}
			a = ciActor(c, project, nil)
			if c.Float() < nk.NewRingShare {
				k.ring = "svc-" + c.Hex(6)
				return kmsCreateRingEv(c, ts, a, k), cadence.Gap(c, nk.GapSeconds), false
			}
		}
		st := kmsStateOf(c, k) // a new key's state: version 1, its primary
		st.latest, st.primary = 1, 1
		return kmsCreateKeyEv(c, ts, a, k), 0, true
	}
}

// ---------------------------------------------------------------- scenario

// kmsDestructionScenario plants a key version scheduled for destruction outside change control: a person, on the
// console, schedules the destruction of the primary version of a prod key. Once destroy_time passes, whatever the
// version encrypted cannot be decrypted again (ATT&CK T1485 Data Destruction: the data is made unrecoverable, not
// encrypted for ransom, so not T1486).
var kmsDestructionScenario = sdk.Scenario{Name: "gcp_kms_key_destruction_scheduled", Source: Kind,
	Summary:    "A person, from the console, schedules the destruction of a prod Cloud KMS key's primary version (DestroyCryptoKeyVersion) outside change control. When the key is Terraform-managed, the change is also unplanned.",
	Detections: []string{"gcp_kms_key_destroy_scheduled"}, Attack: "T1485", GenAt: scKMSDestroy, Class: sdk.ClassAttack}

// scKMSDestroy: the planted destruction. gcp.kms.destruction.managed_share of incidents hit a Terraform-managed key,
// the rest a key outside Terraform when the prod project has one. The baseline's own record of the key is left as
// it is: the scenario is placed by the engine, and the key's later baseline does not know it.
func scKMSDestroy(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	keys := kmsKeysIn(c.World, prod(c))
	if len(keys) == 0 {
		return nil
	}
	pool := managedKeys(keys)
	if un := slices.DeleteFunc(slices.Clone(keys), func(k kmsKey) bool { return k.managed }); len(pool) == 0 ||
		(len(un) > 0 && c.Float() >= c.World.GCP.KMS.Destruction.ManagedShare) {
		pool = un
	}
	k := sdk.Pick(c, pool)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	dets := []string{"gcp_kms_key_destroy_scheduled"}
	if k.managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	const name = "gcp_kms_key_destruction_scheduled"
	return []sdk.Ev{kmsDestroyEv(c, ts, a, k, kmsStateOf(c, k).primary, name, inc, dets)}
}

// ---------------------------------------------------------------- catalog

// kmsEventRows are the Cloud KMS rows of docs/events.md (SetIamPolicy shares the project's row in catalog.go).
var kmsEventRows = []sdk.EventRow{
	{ID: kmsCreateRing, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates a key ring `svc-<hex>` for a new key (`gcp.kms.new_key.new_ring_share`). Admin Activity entry (always on).",
		UI:         "Security → Key Management → Create key ring, or `gcloud kms keyrings create`.",
		Transitive: "None until a key is created in it. Key rings cannot be deleted.",
	}},
	{ID: kmsCreateKey, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates a symmetric key `data-<hex>` (`gcp.kms.new_key`). Admin Activity entry (always on).",
		UI:         "Security → Key Management → key ring → Create key, or `gcloud kms keys create`.",
		Transitive: "The key gets version 1 as its primary; `destroyScheduledDuration` fixes how long any of its versions can still be restored after a destroy.",
	}},
	{ID: kmsCreateVersion, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI rotates a managed key (`gcp.kms.rotation`): the new version, made primary seconds later. Admin Activity entry (always on).",
		UI:         "Security → Key Management → key → Rotate key, or `gcloud kms keys versions create`.",
		Transitive: "None until it is made primary. The entry names the key; the new version is `response.name`.",
	}},
	{ID: kmsPrimary, Doc: sdk.EventDoc{
		When:       "Baseline: the second step of a rotation (`gcp.kms.rotation`). Admin Activity entry (always on).",
		UI:         "Security → Key Management → key → version → Make primary, or `gcloud kms keys update --primary-version`.",
		Transitive: "Encrypt uses the new version from now on; older versions still decrypt what they encrypted.",
	}},
	{ID: kmsDestroy, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI retires an old version that is no longer primary (`gcp.kms.retire`, lookalike `kms_version_retired`). The `gcp_kms_key_destruction_scheduled` scenario: a person on the console schedules the destruction of a prod key's primary version. Admin Activity entry (always on).",
		UI:         "Security → Key Management → key → version → Destroy, or `gcloud kms keys versions destroy`.",
		Transitive: "The version is `DESTROY_SCHEDULED` until `response.destroyTime` (`gcp.kms.destroy_scheduled_days` later), then its material is gone for good and everything it encrypted is unreadable. Until then a restore undoes it.",
	}},
	{ID: kmsRestore, Doc: sdk.EventDoc{
		When:       "Baseline: a person restores a version the retirement scheduled for destruction, with gcloud (`gcp.kms.retire.restore_share`). Admin Activity entry (always on).",
		UI:         "Security → Key Management → key → version → Restore, or `gcloud kms keys versions restore`.",
		Transitive: "The version is `DISABLED`: it neither encrypts nor decrypts until someone enables it.",
	}},
	{ID: kmsEncrypt, Doc: sdk.EventDoc{
		When:       "Baseline: workloads encrypt with a project key as one of `gcp.kms.users`. A **Data Access** entry (`DATA_READ`): off by default, so it appears only where the project enables Data Access logs for Cloud KMS.",
		UI:         "None: an application, or `gcloud kms encrypt`.",
		Transitive: "None in the log: the ciphertext is stored elsewhere and needs the same key to decrypt.",
	}},
	{ID: kmsDecrypt, Doc: sdk.EventDoc{
		When:       "Baseline: workloads decrypt with a project key as one of `gcp.kms.users`. A **Data Access** entry (`DATA_READ`): off by default.",
		UI:         "None: an application, or `gcloud kms decrypt`.",
		Transitive: "None in the log: the caller now holds the plaintext.",
	}},
}

// ---------------------------------------------------------------- sanity

// kmsRules are the Cloud KMS value rules.
func kmsRules() []sanity.Rule {
	return []sanity.Rule{{
		ID: "gcp.kms_resource_labels", Source: Kind, Citation: citeResources,
		Description: "An entry on cloudkms_keyring, cloudkms_cryptokey or cloudkms_cryptokeyversion carries the labels that resource documents (location, key_ring_id, crypto_key_id, crypto_key_version_id), and they name the key ring, key and version in protoPayload.resourceName.",
		Event: func(x *sanity.Env, r *sanity.Rec) []string {
			var re *regexp.Regexp
			labels := []string{"location", "key_ring_id"}
			switch sanity.Str(r.M, "resource.type") {
			case kmsRingType:
				re = kmsRingRe
			case kmsKeyType:
				re, labels = kmsKeyRe, append(labels, "crypto_key_id")
			case kmsVersionType:
				re, labels = kmsVersionRe, append(labels, "crypto_key_id", "crypto_key_version_id")
			default:
				return nil
			}
			rn := sanity.Str(r.M, "protoPayload.resourceName")
			sm := re.FindStringSubmatch(rn)
			if sm == nil {
				return []string{fmt.Sprintf("resourceName %q is not a %s name", rn, sanity.Str(r.M, "resource.type"))}
			}
			var out []string
			for i, l := range labels {
				if got := sanity.Str(r.M, "resource.labels."+l); got != sm[i+2] {
					out = append(out, fmt.Sprintf("resource.labels.%s %q, resourceName says %q", l, got, sm[i+2]))
				}
			}
			return out
		},
	}}
}
