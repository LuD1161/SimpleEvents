package gcp

// Secret Manager audit entries: the secret writes (Admin Activity) and the secret reads (Data Access), the
// baseline that makes them, and the planted bulk read.
//
// Record shapes, and what each rests on:
//   - Methods, their permissions and their log: the method table of
//     https://cloud.google.com/secret-manager/docs/audit-logging (serviceName secretmanager.googleapis.com; methodName
//     google.cloud.secretmanager.v1.SecretManagerService.<Method>; ADMIN_WRITE methods such as CreateSecret,
//     AddSecretVersion, DestroySecretVersion, DeleteSecret and SetIamPolicy go to the Admin Activity log, the
//     DATA_READ AccessSecretVersion and the ADMIN_READ ListSecrets to the Data Access log, which is off by default).
//   - The entry: the LogEntry (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry) with an AuditLog
//     payload (https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog), built by
//     ev with Google's own types, as for every gcp entry.
//   - The monitored resource: audited_resource, labels project_id, service and method
//     (https://cloud.google.com/logging/docs/api/v2/resource-list, "A Google Cloud resource that produces an audit
//     log"). Stratus Red Team's published sample AccessSecretVersion event carries the same resource type, a
//     resourceName and request.name of projects/<project id>/secrets/<id>/versions/latest, a request typed
//     google.cloud.secretmanager.v1.AccessSecretVersionRequest, no response, and authorizationInfo
//     resourceAttributes of type secretmanager.googleapis.com/SecretVersion
//     (https://stratus-red-team.cloud/attack-techniques/GCP/gcp.credential-access.secretmanager-retrieve-secrets/).
//     The page states those shapes; we follow them for every method.
//   - Requests and responses: the request and response messages of each method in the RPC reference
//     (https://cloud.google.com/secret-manager/docs/reference/rpc/google.cloud.secretmanager.v1): CreateSecretRequest
//     (parent, secret_id, secret), AddSecretVersionRequest (parent, payload), DestroySecretVersionRequest and
//     DeleteSecretRequest (name), ListSecretsRequest (parent), the Secret and SecretVersion they return
//     (SecretVersion.state ENABLED or DESTROYED), and google.iam.v1.SetIamPolicyRequest for SetIamPolicy.
//
// Not documented, so our reading: no published example shows a write entry, so whether it carries the response,
// and resourceName of a create or list (we name the parent project, the collection the call acts on, as AuditLog
// defines resourceName). AddSecretVersion's request never carries payload here: the secret value is not something
// an audit log should hold, and no page shows a redacted form. SetIamPolicy carries the binding change as
// serviceData.policyDelta, as the gcp source's other SetIamPolicy entries do (catalog row storage.setIamPermissions
// says which of the two documented locations that is). The AuditLog type this module vendors has no
// authorizationInfo.permissionType, so the entries leave it out, as every gcp entry does.

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData
	attributepb "google.golang.org/genproto/googleapis/rpc/context/attribute_context"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

const (
	secretService      = "secretmanager.googleapis.com"
	secretMethodPrefix = "google.cloud.secretmanager.v1.SecretManagerService."
	secretRType        = "audited_resource"
	// secretTypeSecret and secretTypeVersion are the resource types authorizationInfo.resourceAttributes names
	// (secretmanager.googleapis.com/Secret is a monitored resource of the resource list; .../SecretVersion is in
	// the Stratus sample).
	secretTypeSecret  = "secretmanager.googleapis.com/Secret"
	secretTypeVersion = "secretmanager.googleapis.com/SecretVersion"
	secretAccessor    = "roles/secretmanager.secretAccessor"
)

// The methods, by their short name.
const (
	smAccess  = secretMethodPrefix + "AccessSecretVersion"
	smList    = secretMethodPrefix + "ListSecrets"
	smCreate  = secretMethodPrefix + "CreateSecret"
	smAdd     = secretMethodPrefix + "AddSecretVersion"
	smDestroy = secretMethodPrefix + "DestroySecretVersion"
	smDelete  = secretMethodPrefix + "DeleteSecret"
	smSetIam  = secretMethodPrefix + "SetIamPolicy"
)

// secretRead is the baseline read row of AccessSecretVersion: gcp.baseline.reads weighs it with the other reads;
// Baseline hands its slot to secretBaselineRead.
var secretRead = read{secretService, smAccess, "secretmanager.versions.access", secretRType}

// secretGCloudMethods are the Secret Manager methods a person calls from gcloud (gcp.gcloud_commands).
var secretGCloudMethods = []string{smAccess, smList, smCreate, smAdd, smDelete}

// The resourceName of a Secret Manager entry, by method (RPC reference above): the project for a list or a
// create, the secret for a new version, a policy or a delete, and a version (a number, or the alias latest) for
// a read or a destroy. A secret id is up to 255 letters, digits, - and _.
var (
	secretProjectRe = regexp.MustCompile(`^projects/([^/]+)$`)
	secretRe        = regexp.MustCompile(`^projects/([^/]+)/secrets/[A-Za-z0-9_-]{1,255}$`)
	secretVersionRe = regexp.MustCompile(`^projects/([^/]+)/secrets/[A-Za-z0-9_-]{1,255}/versions/([1-9][0-9]*|latest)$`)
)

// secret is one configured secret, resolved to its project id.
type secret struct {
	project, name string
	managed       bool
}

func (s secret) rn() string { return "projects/" + s.project + "/secrets/" + s.name }

// secretsIn are the configured secrets of project, in configuration order.
func secretsIn(w *sdk.World, project string) []secret {
	sm := w.GCP.SecretManager
	if sm == nil {
		return nil
	}
	env := ""
	for _, p := range w.GCP.Projects {
		if p.ID == project {
			env = p.Env
		}
	}
	var out []secret
	for _, s := range sm.Secrets {
		if s.Project == env {
			out = append(out, secret{project, s.Name, s.Terraform != ""})
		}
	}
	return out
}

// secretState is what the baseline knows about one secret: its newest version and who holds secretAccessor on it,
// so a write always changes something.
type secretState struct {
	latest    int
	accessors []string // members, in grant order
}

func secretStateOf(c *sdk.Ctx, s secret) *secretState {
	m, ok := c.Sessions["gcp.secrets"].(map[string]*secretState)
	if !ok {
		m = map[string]*secretState{}
		c.Sessions["gcp.secrets"] = m
	}
	k := s.project + "|" + s.name
	st, ok := m[k]
	if !ok {
		// A configured secret existed before the window, with some versions already: a stable count per secret.
		st = &secretState{latest: 1 + int(c.Stable("gcp-secret-versions", k)%12)}
		m[k] = st
	}
	return st
}

// ---------------------------------------------------------------- records

// secretEv is one Secret Manager entry. target names the resource authorizationInfo checks; typ is its resource
// type ("" for a project, whose type no Secret Manager page names: resourceAttributes then stays empty).
func secretEv(c *sdk.Ctx, ts float64, a actor, project, method, target, typ, permission string, write, managed bool,
	req, resp map[string]any, serviceData bool, member string, denied bool, scenario, inc string) sdk.Ev {
	ra := &attributepb.AttributeContext_Resource{}
	if typ != "" {
		ra = &attributepb.AttributeContext_Resource{Service: secretService, Name: target, Type: typ}
	}
	var rp *structpb.Struct
	if resp != nil {
		rp = mustStruct(resp)
	}
	var sd proto.Message
	if serviceData {
		sd = iamAuditData(iampb.BindingDelta_ADD, secretAccessor, member) //nolint:staticcheck // see iamAuditData
	}
	return emit(c, ts, a, call{project: project, service: secretService, method: method, resourceName: target,
		rtype: secretRType, labels: map[string]string{"service": secretService, "method": method},
		authz: []*auditpb.AuthorizationInfo{{Resource: target, Permission: permission, Granted: !denied, ResourceAttributes: ra}},
		write: write, managed: managed, request: mustStruct(req), response: rp, serviceData: sd, denied: denied,
		scenario: scenario, incident: inc})
}

// accessEv is one AccessSecretVersion of the latest version of s: a Data Access read (DATA_READ).
func accessEv(c *sdk.Ctx, ts float64, a actor, s secret, denied bool, scenario, inc string) sdk.Ev {
	name := s.rn() + "/versions/latest"
	return secretEv(c, ts, a, s.project, smAccess, name, secretTypeVersion, "secretmanager.versions.access", false, s.managed,
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.AccessSecretVersionRequest", "name": name},
		nil, false, "", denied, scenario, inc)
}

// listEv is one ListSecrets of project: a Data Access read (ADMIN_READ).
func listEv(c *sdk.Ctx, ts float64, a actor, project, scenario, inc string) sdk.Ev {
	parent := "projects/" + project
	return secretEv(c, ts, a, project, smList, parent, "", "secretmanager.secrets.list", false, false,
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.ListSecretsRequest", "parent": parent},
		nil, false, "", false, scenario, inc)
}

func createEv(c *sdk.Ctx, ts float64, a actor, s secret) sdk.Ev {
	parent := "projects/" + s.project
	repl := map[string]any{"automatic": map[string]any{}}
	return secretEv(c, ts, a, s.project, smCreate, parent, "", "secretmanager.secrets.create", true, s.managed,
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.CreateSecretRequest", "parent": parent,
			"secretId": s.name, "secret": map[string]any{"replication": repl}},
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.Secret", "name": s.rn(),
			"replication": repl, "createTime": protoTS(ts)}, false, "", false, "baseline", "")
}

// addEv adds the next version of s.
func addEv(c *sdk.Ctx, ts float64, a actor, s secret) sdk.Ev {
	st := secretStateOf(c, s)
	st.latest++
	return secretEv(c, ts, a, s.project, smAdd, s.rn(), secretTypeSecret, "secretmanager.versions.add", true, s.managed,
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.AddSecretVersionRequest", "parent": s.rn()},
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.SecretVersion",
			"name": s.rn() + "/versions/" + strconv.Itoa(st.latest), "state": "ENABLED", "createTime": protoTS(ts)},
		false, "", false, "baseline", "")
}

// destroyEv destroys version n of s.
func destroyEv(c *sdk.Ctx, ts float64, a actor, s secret, n int) sdk.Ev {
	name := s.rn() + "/versions/" + strconv.Itoa(n)
	return secretEv(c, ts, a, s.project, smDestroy, name, secretTypeVersion, "secretmanager.versions.destroy", true, s.managed,
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.DestroySecretVersionRequest", "name": name},
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.SecretVersion", "name": name,
			"state": "DESTROYED", "destroyTime": protoTS(ts)}, false, "", false, "baseline", "")
}

func deleteEv(c *sdk.Ctx, ts float64, a actor, s secret) sdk.Ev {
	return secretEv(c, ts, a, s.project, smDelete, s.rn(), secretTypeSecret, "secretmanager.secrets.delete", true, s.managed,
		map[string]any{"@type": "type.googleapis.com/google.cloud.secretmanager.v1.DeleteSecretRequest", "name": s.rn()},
		nil, false, "", false, "baseline", "")
}

// grantEv is a SetIamPolicy on s that adds member as secretAccessor: the request carries the whole new policy
// (SetIamPolicy replaces it), serviceData the one binding it adds.
func grantEv(c *sdk.Ctx, ts float64, a actor, s secret, member string) sdk.Ev {
	st := secretStateOf(c, s)
	st.accessors = append(st.accessors, member)
	members := make([]any, len(st.accessors))
	for i, m := range st.accessors {
		members[i] = m
	}
	policy := map[string]any{"bindings": []any{map[string]any{"role": secretAccessor, "members": members}}}
	return secretEv(c, ts, a, s.project, smSetIam, s.rn(), secretTypeSecret, "secretmanager.secrets.setIamPolicy", true, s.managed,
		map[string]any{"@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest", "resource": s.rn(), "policy": policy},
		nil, true, member, false, "baseline", "")
}

// ---------------------------------------------------------------- baseline

// secretBaselineRead is a routine AccessSecretVersion in project: a workload, or now and then a person with gcloud
// (gcp.secret_manager.readers), reads one of the project's secrets.
func secretBaselineRead(c *sdk.Ctx, ts float64, project string) sdk.Ev {
	sm := c.World.GCP.SecretManager
	s := sdk.Pick(c, secretsIn(c.World, project))
	var a actor
	if sdk.Choose(c, sm.Readers.Workloads, sm.Readers.People) == 0 {
		a = workloadActor(project, sdk.Pick(c, sm.Accessors))
	} else {
		a = baselineUser(c, ts, sdk.PersonAt(c, ts))
	}
	return accessEv(c, ts, a, s, c.Float() < c.World.GCPBaseline.PermissionDenied, "baseline", "")
}

// secretSpecs are the planned Secret Manager sequences (gcp.secret_manager), none without the section.
func secretSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	sm := w.GCP.SecretManager
	if sm == nil {
		return nil
	}
	return []cadence.Spec{
		{Kind: "secret_manager.rotation", Rate: sm.Rotation.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: secretRotation(pickProject(r))}
		}},
		{Kind: "secret_manager.access_grant", Rate: sm.AccessGrant.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			project := pickProject(r)
			if !slices.ContainsFunc(secretsIn(w, project), func(s secret) bool { return s.managed }) {
				return nil // Terraform manages no secret in the project
			}
			return &cadence.Seq{Next: secretGrant(project)}
		}},
		{Kind: "secret_manager.temp_secret", Rate: sm.TempSecret.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: tempSecret(pickProject(r))}
		}},
		{Kind: "lookalikes.secret_startup_reads", Rate: sm.StartupReads.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("secret_startup_reads", startupReads(pickProject(r)))}
		}},
	}
}

// secretRotation is the rotation job: it adds a version to a secret of project, then destroys the version before.
func secretRotation(project string) cadence.Next {
	var s secret
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		rot := c.World.GCP.SecretManager.Rotation
		a := workloadActor(project, rot.Rotator)
		step++
		if step == 1 {
			s = sdk.Pick(c, secretsIn(c.World, project))
			return addEv(c, ts, a, s), cadence.Gap(c, rot.GapSeconds), false
		}
		return destroyEv(c, ts, a, s, secretStateOf(c, s).latest-1), 0, true
	}
}

// secretGrant is Terraform in CI granting a workload's service account access to a managed secret of project. With
// gcp.writes.repeat_identical false it grants an accessor the secret does not have yet, on a secret that lacks one.
func secretGrant(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		sm := c.World.GCP.SecretManager
		type cand struct {
			s      secret
			member string
		}
		var all, fresh []cand
		for _, s := range secretsIn(c.World, project) {
			if !s.managed {
				continue
			}
			for _, name := range sm.Accessors {
				m := "serviceAccount:" + name + "@" + project + ".iam.gserviceaccount.com"
				all = append(all, cand{s, m})
				if !slices.Contains(secretStateOf(c, s).accessors, m) {
					fresh = append(fresh, cand{s, m})
				}
			}
		}
		if len(fresh) > 0 && !c.World.GCP.Writes.RepeatIdentical {
			all = fresh
		}
		x := sdk.Pick(c, all)
		return grantEv(c, ts, ciActor(c, project, nil), x.s, x.member), 0, true
	}
}

// tempSecret is an engineer creating a temporary secret with gcloud (gcloud secrets create --data-file: CreateSecret,
// then AddSecretVersion), then deleting it.
func tempSecret(project string) cadence.Next {
	var p sdk.Person
	var s secret
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		t := c.World.GCP.SecretManager.TempSecret
		step++
		switch step {
		case 1:
			p = sdk.PersonFor(c, ts, t.AddAfterSeconds.Max+t.KeepSeconds.Max)
			s = secret{project, "tmp-" + c.Hex(6), false}
			return createEv(c, ts, baselineUser(c, ts, p), s), cadence.Gap(c, t.AddAfterSeconds), false
		case 2:
			secretStateOf(c, s).latest = 0 // a new secret has no version before its first
			return addEv(c, ts, baselineUser(c, ts, p), s), cadence.Gap(c, t.KeepSeconds), false
		}
		return deleteEv(c, ts, baselineUser(c, ts, p), s), 0, true
	}
}

// startupReads is the lookalike of gcp_secrets_bulk_access: a workload starts and reads several of its project's
// secrets within a second or two, as one of the accessors service accounts. The attack is a person reading from a
// network in networks.unfamiliar.
func startupReads(project string) cadence.Next {
	var todo []secret
	var who string
	started := false
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		sr := c.World.GCP.SecretManager.StartupReads
		if !started {
			started = true
			who = sdk.Pick(c, c.World.GCP.SecretManager.Accessors)
			todo = slices.Clone(secretsIn(c.World, project))
			c.RNG.Shuffle(len(todo), func(i, j int) { todo[i], todo[j] = todo[j], todo[i] })
			todo = todo[:min(cadence.IntIn(c.RNG, sr.Secrets), len(todo))]
		}
		s := todo[0]
		todo = todo[1:]
		e := accessEv(c, ts, workloadActor(project, who), s, false, "baseline", "")
		return e, cadence.Gap(c, sr.GapSeconds), len(todo) == 0
	}
}

// ---------------------------------------------------------------- scenario

// secretBulkAccessScenario plants an unusual principal reading many secrets in a short window: a person, from a
// network in networks.unfamiliar, lists the prod project's secrets with gcloud and reads several of them one after
// another. Every read carries the detection; the list is its first step.
var secretBulkAccessScenario = sdk.Scenario{Name: "gcp_secrets_bulk_access", Source: Kind,
	Summary:    "A person, from an unfamiliar network, lists the prod secrets with gcloud and reads many of them within minutes (Data Access entries).",
	Detections: []string{"gcp_secret_bulk_access"}, Stratus: "gcp.credential-access.secretmanager-retrieve-secrets",
	Attack: "T1555.006", GenAt: scSecretsBulk, Class: sdk.ClassAttack}

// With no gcp.secret_manager section (a configuration written before the gcp source knew Secret Manager) or no
// prod secret, the scenario plants nothing, as the GKE and VPC network scenarios do without their resources.
func scSecretsBulk(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	sm := c.World.GCP.SecretManager
	project := prod(c)
	if sm == nil || len(secretsIn(c.World, project)) == 0 {
		return nil
	}
	b := sm.BulkAccess
	p := sdk.PickPresent(c, c.World.ActivePeople, ts)
	a := personActor(p, false, c.IPIn(c.World.Net.Unfamiliar))
	secrets := slices.Clone(secretsIn(c.World, project))
	c.RNG.Shuffle(len(secrets), func(i, j int) { secrets[i], secrets[j] = secrets[j], secrets[i] })
	secrets = secrets[:min(cadence.IntIn(c.RNG, b.Secrets), len(secrets))]
	const name = "gcp_secrets_bulk_access"
	out := []sdk.Ev{listEv(c, ts, a, project, name, inc)}
	for _, s := range secrets {
		ts += cadence.Gap(c, b.GapSeconds)
		e := accessEv(c, ts, a, s, false, name, inc)
		// ev keeps detections for writes only; this detection is on a read by design: the read is the attack.
		e.Label.Detections = []string{"gcp_secret_bulk_access"}
		out = append(out, e)
	}
	return out
}

// ---------------------------------------------------------------- catalog

// secretEventRows are the Secret Manager rows of docs/events.md.
var secretEventRows = []sdk.EventRow{
	{ID: smAccess, Doc: sdk.EventDoc{
		When:       "Baseline: workloads read their secrets as their service accounts (`gcp.secret_manager.accessors`), people now and then with gcloud (`gcp.secret_manager.readers`); a workload reads several at start (`gcp.secret_manager.startup_reads`). The `gcp_secrets_bulk_access` scenario: a person from an unfamiliar network reads many. A **Data Access** entry (`DATA_READ`): off by default, so it appears only where the project enables Data Access logs for Secret Manager.",
		UI:         "Security → Secret Manager → secret → version → Actions → View secret value, or `gcloud secrets versions access`.",
		Transitive: "None in the log: the caller now holds the secret's value, and whatever it unlocks is used elsewhere.",
	}},
	{ID: smList, Doc: sdk.EventDoc{
		When:       "The `gcp_secrets_bulk_access` scenario: the attacker lists the project's secrets before reading them. A **Data Access** entry (`ADMIN_READ`): off by default.",
		UI:         "Security → Secret Manager (the secret list), or `gcloud secrets list`.",
		Transitive: "None (read-only).",
	}},
	{ID: smCreate, Doc: sdk.EventDoc{
		When:       "Baseline: an engineer creates a temporary `tmp-<hex>` secret with gcloud and deletes it later (`gcp.secret_manager.temp_secret`). Admin Activity entry (always on).",
		UI:         "Security → Secret Manager → Create secret, or `gcloud secrets create`.",
		Transitive: "The secret has no value until its first AddSecretVersion (`gcloud secrets create --data-file` makes both calls).",
	}},
	{ID: smAdd, Doc: sdk.EventDoc{
		When:       "Baseline: the rotation job adds a version (`gcp.secret_manager.rotation`); the temporary secret gets its first value. Admin Activity entry (always on).",
		UI:         "Security → Secret Manager → secret → New version, or `gcloud secrets versions add`.",
		Transitive: "Readers of `versions/latest` get the new value from their next read on.",
	}},
	{ID: smDestroy, Doc: sdk.EventDoc{
		When:       "Baseline: the rotation job destroys the version before the one it added. Admin Activity entry (always on).",
		UI:         "Security → Secret Manager → secret → version → Actions → Destroy, or `gcloud secrets versions destroy`.",
		Transitive: "The version's value is gone for good; a reader pinned to that version number starts failing.",
	}},
	{ID: smDelete, Doc: sdk.EventDoc{
		When:       "Baseline: the engineer deletes the temporary secret. Admin Activity entry (always on).",
		UI:         "Security → Secret Manager → secret → Delete, or `gcloud secrets delete`.",
		Transitive: "Every version goes with the secret; readers start failing.",
	}},
	{ID: smSetIam, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI grants a workload's service account `roles/secretmanager.secretAccessor` on a managed secret (`gcp.secret_manager.access_grant`). Admin Activity entry (always on).",
		UI:         "Security → Secret Manager → secret → Permissions → Grant access.",
		Transitive: "The member can read the secret's versions at once. The added binding is in `serviceData.policyDelta`, the whole new policy in `request.policy`.",
	}},
}
