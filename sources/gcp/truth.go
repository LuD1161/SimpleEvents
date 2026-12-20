package gcp

import (
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/LuD1161/SimpleEvents/sdk"

	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // see iamAuditData
	iamlogpb "google.golang.org/genproto/googleapis/iam/v1/logging"
)

// Timeline truth for GCP (docs/timeline-truth.md). Every successful write the source emits, routine or planted,
// carries one Change per entity it changes, so --timeline-truth covers every GCP change. Which part of an entity
// a method changes is the table below; the record itself says whether it carries the new value.

// methodChange is what one write method does to its entity: the verb and, for an update, the changed paths as
// the request names them. A policy method's paths come from the policy delta it carries (bindings, auditConfigs).
type methodChange struct {
	action string
	paths  []string
	key    bool // the entity is a service account key, named in the response (create) or the request (delete)
	// child: the entry names the parent the entity is created in, and the response names the entity (Secret
	// Manager's CreateSecret on the project, AddSecretVersion on the secret).
	child bool
	// op, when set, is the op of every path: the method adds or removes one member of the collection the path
	// names, which the record identifies whatever its request field is called (networks.addPeering, removePeering).
	op string
	// parent: the entity belongs to the resource its resourceName names without the last two segments (a GKE node
	// pool's cluster), kept in related.
	parent bool
	// meta: the changed paths come from the BigQueryAuditMetadata the entry carries (bigquery.go, bqPaths).
	meta bool
	// name, when set, names the entity from the entry, which names a resource it belongs to (a Cloud SQL user or
	// backup run, on its instance).
	name func(x call) string
	// pathsOf, when set, reads the paths a create or update sets from its request (Cloud SQL's REST body).
	pathsOf func(x call) []string
	// fixed: the method always changes exactly these paths, and its response carries their new value, though the
	// request names only the resource (Cloud KMS: a primary version update, a destroy or restore of a version).
	fixed bool
}

var methodChanges = map[string]methodChange{
	"storage.buckets.create":                       {action: "create"},
	"storage.buckets.delete":                       {action: "delete"},
	"storage.buckets.update":                       {action: "update", paths: []string{"labels"}},
	"storage.setIamPermissions":                    {action: "update"},
	"v1.compute.firewalls.insert":                  {action: "create", paths: []string{"sourceRanges", "allowed"}},
	"v1.compute.firewalls.patch":                   {action: "update", paths: []string{"sourceRanges", "allowed"}},
	"v1.compute.firewalls.delete":                  {action: "delete"},
	"v1.compute.instances.insert":                  {action: "create", paths: []string{"machineType", "labels"}},
	"v1.compute.instances.delete":                  {action: "delete"},
	"v1.compute.instances.setLabels":               {action: "update", paths: []string{"labels"}},
	"google.iam.admin.v1.CreateServiceAccount":     {action: "create", paths: []string{"display_name"}},
	"google.iam.admin.v1.PatchServiceAccount":      {action: "update", paths: []string{"description"}},
	"google.iam.admin.v1.DisableServiceAccount":    {action: "update", paths: []string{"disabled"}},
	"google.iam.admin.v1.DeleteServiceAccount":     {action: "delete"},
	"google.iam.admin.v1.SetIAMPolicy":             {action: "update"},
	"google.iam.admin.v1.CreateServiceAccountKey":  {action: "create", key: true},
	"google.iam.admin.v1.DeleteServiceAccountKey":  {action: "delete", key: true},
	"google.logging.v2.ConfigServiceV2.CreateSink": {action: "create", paths: []string{"destination", "filter"}},
	"google.logging.v2.ConfigServiceV2.UpdateSink": {action: "update", paths: []string{"filter"}},
	"google.logging.v2.ConfigServiceV2.DeleteSink": {action: "delete"},
	"SetIamPolicy":                                 {action: "update"},
	// Secret Manager (secretmanager.go). DestroySecretVersion keeps the version, in state DESTROYED, but its data
	// is gone for good, and it is how Terraform deletes a google_secret_manager_secret_version: a delete.
	smCreate:  {action: "create", child: true},
	smAdd:     {action: "create", child: true},
	smDestroy: {action: "delete"},
	smDelete:  {action: "delete"},
	smSetIam:  {action: "update"},
	// VPC networks (network.go)
	"v1.compute.networks.insert":        {action: "create", paths: []string{"autoCreateSubnetworks", "routingConfig"}},
	"v1.compute.networks.delete":        {action: "delete"},
	"v1.compute.networks.addPeering":    {action: "update", paths: []string{"peerings"}, op: "add"},
	"v1.compute.networks.removePeering": {action: "update", paths: []string{"peerings"}, op: "remove"},
	"v1.compute.subnetworks.insert":     {action: "create", paths: []string{"ipCidrRange", "privateIpGoogleAccess", "logConfig"}},
	"v1.compute.subnetworks.patch":      {action: "update", paths: []string{"logConfig"}},
	"v1.compute.subnetworks.delete":     {action: "delete"},
	"v1.compute.routes.insert":          {action: "create", paths: []string{"destRange", "priority", "nextHopGateway", "tags"}},
	"v1.compute.routes.delete":          {action: "delete"},

	// GKE (gke.go): request fields of the ClusterManager RPCs,
	// https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters
	gkeCreateCluster:   {action: "create", paths: []string{"nodePools", "controlPlaneEndpointsConfig"}},
	gkeUpdateCluster:   {action: "update", paths: []string{"desiredControlPlaneEndpointsConfig"}},
	gkeSetLegacyAbac:   {action: "update", paths: []string{"enabled"}},
	gkeDeleteCluster:   {action: "delete"},
	gkeCreateNodePool:  {action: "create", paths: []string{"initialNodeCount", "config"}, parent: true},
	gkeSetNodePoolSize: {action: "update", paths: []string{"nodeCount"}, parent: true},
	gkeDeleteNodePool:  {action: "delete", parent: true},

	// Cloud Run and Cloud Functions (serverless.go): fields of the Service and Function the request carries;
	// Cloud Functions' SetIamPolicy is the "SetIamPolicy" row above (its paths come from the policy delta).
	runCreate: {action: "create", paths: []string{"ingress", "template"}},
	runUpdate: {action: "update", paths: []string{"template"}},
	runDelete: {action: "delete"},
	runSetIam: {action: "update"},
	fnCreate:  {action: "create", paths: []string{"buildConfig", "serviceConfig"}},
	fnUpdate:  {action: "update", paths: []string{"buildConfig", "serviceConfig"}},
	fnDelete:  {action: "delete"},
	// BigQuery (bigquery.go): a table belongs to its dataset; paths from the metadata (bindingDeltas, accessChanges).
	bqInsertDataset: {action: "create", meta: true},
	bqPatchDataset:  {action: "update", meta: true},
	bqUpdateDataset: {action: "update", meta: true},
	bqDeleteDataset: {action: "delete"},
	bqInsertTable:   {action: "create", meta: true, parent: true},
	bqDeleteTable:   {action: "delete", parent: true},
	bqSetIam:        {action: "update", meta: true},
	// Cloud SQL (cloudsql.go): instances.update covers the REST patch and update methods; users.create and
	// .delete are DATA_WRITE (Data Access log) but still changes.
	sqlCreate:     {action: "create", pathsOf: sqlPaths},
	sqlUpdate:     {action: "update", pathsOf: sqlPaths},
	sqlDelete:     {action: "delete"},
	sqlUserCreate: {action: "create", name: sqlEntity},
	sqlUserDelete: {action: "delete", name: sqlEntity},
	sqlBackup:     {action: "create", name: sqlEntity},
	// Cloud KMS (kms.go). SetIamPolicy shares the row above. A version scheduled for destruction still exists
	// (DESTROY_SCHEDULED, restorable until destroy_time), so the destroy is an update of its state, as the restore.
	kmsCreateRing:    {action: "create"},
	kmsCreateKey:     {action: "create", paths: []string{"purpose", "versionTemplate", "destroyScheduledDuration"}},
	kmsCreateVersion: {action: "create", child: true},
	kmsPrimary:       {action: "update", paths: []string{"primary"}, fixed: true},
	kmsDestroy:       {action: "update", paths: []string{"state", "destroyTime"}, fixed: true},
	kmsRestore:       {action: "update", paths: []string{"state", "destroyTime"}, fixed: true},
}

// truthChanges is the timeline truth of one successful write x by a.
func truthChanges(c *sdk.Ctx, a actor, x call) []sdk.Change {
	m, ok := methodChanges[x.method]
	if !ok {
		panic("gcp: no timeline truth for write method " + x.method)
	}
	subject, entity := x.resourceName, entityKey(x)
	var related []string
	if m.key {
		subject = keyName(x)
		entity = "gcp:" + subject
		related = []string{x.labels["email_id"]}
	}
	if m.child {
		subject = x.response.GetFields()["name"].GetStringValue()
		entity = "gcp:" + subject
	}
	if m.name != nil {
		subject = m.name(x)
		entity = "gcp:" + subject
	}
	if m.parent {
		parts := strings.Split(x.resourceName, "/")
		related = []string{"gcp:" + strings.Join(parts[:len(parts)-2], "/")}
	}
	ch := sdk.Change{Subject: subject, Entity: entity, Action: m.action, SourceAction: x.method,
		ActorRaw: actorRaw(a), ActorEntity: actorPerson(a), Related: related, Lifetime: lifetime(c, entity, m.action)}
	switch {
	case m.meta:
		ch.Paths = bqPaths(x)
	case x.serviceData != nil:
		ch.Paths = deltaPaths(x.serviceData)
	case m.fixed:
		for _, p := range m.paths {
			ch.Paths = append(ch.Paths, sdk.ChangePath{Path: p, Known: true})
		}
	case m.op != "":
		for _, p := range m.paths {
			ch.Paths = append(ch.Paths, sdk.ChangePath{Path: p, Op: m.op, Known: true})
		}
	case m.pathsOf != nil:
		for _, p := range m.pathsOf(x) {
			ch.Paths = append(ch.Paths, sdk.ChangePath{Path: p, Known: true})
		}
		if m.action == "update" && len(ch.Paths) == 0 {
			ch.Paths = []sdk.ChangePath{{Path: "*"}}
		}
	case m.action == "update" && x.request == nil:
		ch.Paths = []sdk.ChangePath{{Path: "*"}} // the record says only that something changed
	case m.action == "create" || m.action == "update":
		for _, p := range m.paths {
			if carries(x, p) {
				ch.Paths = append(ch.Paths, sdk.ChangePath{Path: p, Known: true})
			}
		}
		if m.action == "update" && len(ch.Paths) == 0 {
			ch.Paths = []sdk.ChangePath{{Path: "*"}}
		}
	}
	return []sdk.Change{ch}
}

// carries reports whether x's request carries path p, at the top level or one object down (sink.filter,
// service_account.description).
func carries(x call, p string) bool {
	if x.request == nil {
		return false
	}
	f := x.request.GetFields()
	if _, ok := f[p]; ok {
		return true
	}
	for _, v := range f {
		if s := v.GetStructValue(); s != nil {
			if _, ok := s.GetFields()[p]; ok {
				return true
			}
		}
	}
	return false
}

// deltaPaths are the changed paths a policy delta (google.iam.v1.logging.AuditData) states: bindings and
// auditConfigs, each added or removed one member at a time.
func deltaPaths(sd proto.Message) []sdk.ChangePath {
	ad, ok := sd.(*iamlogpb.AuditData)
	if !ok || ad.GetPolicyDelta() == nil {
		return []sdk.ChangePath{{Path: "*"}}
	}
	var out []sdk.ChangePath
	seen := map[string]bool{}
	add := func(path, op string) {
		if !seen[path+op] {
			seen[path+op] = true
			out = append(out, sdk.ChangePath{Path: path, Op: op, Known: true})
		}
	}
	for _, d := range ad.GetPolicyDelta().GetBindingDeltas() {
		add("bindings", deltaOp(d.GetAction() == iampb.BindingDelta_REMOVE)) //nolint:staticcheck // see iamAuditData
	}
	for _, d := range ad.GetPolicyDelta().GetAuditConfigDeltas() {
		add("auditConfigs", deltaOp(d.GetAction() == iampb.AuditConfigDelta_REMOVE)) //nolint:staticcheck // see iamAuditData
	}
	return out
}

func deltaOp(remove bool) string {
	if remove {
		return "remove"
	}
	return "add"
}

// entityKey is the canonical key of the entity x changes. A service account is named two ways in its own
// entries (projects/<p>/serviceAccounts/<email> and projects/-/serviceAccounts/<unique id>), so its key is built
// from the email the monitored resource carries; every other resource is keyed by its resourceName.
func entityKey(x call) string {
	if x.rtype == "service_account" {
		return "gcp:projects/" + x.project + "/serviceAccounts/" + x.labels["email_id"]
	}
	return "gcp:" + x.resourceName
}

// keyName is the full name of the service account key a key method changes: the response's name for a create,
// the request's name for a delete.
func keyName(x call) string {
	if n := x.response.GetFields()["name"].GetStringValue(); n != "" {
		return n
	}
	return x.request.GetFields()["name"].GetStringValue()
}

// actorRaw is the caller as the record states it: the principal email, or the federated subject when the
// entry carries no email.
func actorRaw(a actor) string {
	if e := a.auth.GetPrincipalEmail(); e != "" {
		return e
	}
	return a.auth.GetPrincipalSubject()
}

// actorPerson is the person the caller links to at high confidence: a Google user named as the principal, or as
// the first-party principal behind an impersonated service account (AuditLog serviceAccountDelegationInfo,
// https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog). A service account,
// a service agent and a federated workload are no person.
func actorPerson(a actor) string {
	if e := a.auth.GetPrincipalEmail(); isUser(e) {
		return sdk.PersonKey(e)
	}
	for _, d := range a.auth.GetServiceAccountDelegationInfo() {
		if e := d.GetFirstPartyPrincipal().GetPrincipalEmail(); isUser(e) {
			return sdk.PersonKey(e)
		}
	}
	return ""
}

// isUser reports whether email is a Google user. The Google system principal of System Event entries (streams.go)
// is Google acting by itself, not a person: a change it made is Google's.
func isUser(email string) bool {
	return email != "" && email != systemPrincipal && !strings.HasSuffix(email, ".gserviceaccount.com")
}

// lifetime is the incarnation token of entity: a resource of the configured world (or any entity this run did
// not create) existed before the window; one this run creates is named by its key, which is unique in the run.
func lifetime(c *sdk.Ctx, entity, action string) string {
	created, ok := c.Sessions["gcp.created"].(map[string]bool)
	if !ok {
		created = map[string]bool{}
		c.Sessions["gcp.created"] = created
	}
	if action == "create" {
		created[entity] = true
	}
	if created[entity] {
		return sdk.LifetimeByID + entity
	}
	return sdk.LifetimePreWindow
}
