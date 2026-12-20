package gcp

import (
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// Google Kubernetes Engine (GKE): the Admin Activity entries of container.googleapis.com for clusters and node
// pools. Each is one AuditLog whose methodName is the ClusterManager RPC (google.container.v1.ClusterManager.<RPC>)
// and whose request is that RPC's request message, typed by "@type" the way Cloud Audit Logs types request
// payloads. Shapes come from Google's published references:
//
//   - RPCs and request messages, field names in their JSON form:
//     https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters (create,
//     delete, update, setLegacyAbac) and .../projects.locations.clusters.nodePools (create, delete, setSize);
//     ClusterUpdate (desiredControlPlaneEndpointsConfig, which replaces the deprecated
//     desiredMasterAuthorizedNetworksConfig): https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/ClusterUpdate
//   - monitored resources gke_cluster (project_id, cluster_name, location) and gke_nodepool (project_id,
//     cluster_name, nodepool_name, location): https://cloud.google.com/logging/docs/api/v2/resource-list
//   - permissions (container.clusters.create, .delete, .update; node pool create and delete need
//     container.clusters.update on the cluster): https://cloud.google.com/kubernetes-engine/docs/reference/api-permissions
//     The page lists no permission for setLegacyAbac and nodePools.setSize; we use container.clusters.update, as
//     for the other node pool and cluster changes (assumed).
//   - the AuditLog and LogEntry envelope: https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog
//     and https://cloud.google.com/kubernetes-engine/docs/how-to/audit-logging (GKE's audit logs are written to
//     cloudaudit.googleapis.com%2Factivity; Admin Activity entries are always on).
//
// Every GKE call is a long-running operation, so a real change writes two entries (operation.first, then
// operation.last); like the other gcp records, ours is one entry without the operation field (not modelled).
//
// Every successful GKE write carries its change-timeline truth row from the source's method table (truth.go,
// docs/timeline-truth.md): the cluster or node pool keyed gcp:<resource name>, a node pool with its cluster in
// related. Temporary clusters and node pools carry a fresh random suffix, so each create starts a new lifetime.

const (
	gkeService = "container.googleapis.com"
	gkeRPC     = "google.container.v1.ClusterManager."

	gkeCreateCluster   = gkeRPC + "CreateCluster"
	gkeDeleteCluster   = gkeRPC + "DeleteCluster"
	gkeUpdateCluster   = gkeRPC + "UpdateCluster"
	gkeSetLegacyAbac   = gkeRPC + "SetLegacyAbac"
	gkeCreateNodePool  = gkeRPC + "CreateNodePool"
	gkeDeleteNodePool  = gkeRPC + "DeleteNodePool"
	gkeSetNodePoolSize = gkeRPC + "SetNodePoolSize"

	gkeClusterKind  = "google_container_cluster"
	gkeNodePoolKind = "google_container_node_pool"
)

// gkeMethods are every GKE method the source writes, in catalog order.
var gkeMethods = []string{gkeCreateCluster, gkeUpdateCluster, gkeSetLegacyAbac, gkeDeleteCluster, gkeCreateNodePool,
	gkeSetNodePoolSize, gkeDeleteNodePool}

// gkeGCloudMethods are the GKE methods a person calls from gcloud (gcp.gcloud_commands names their commands).
var gkeGCloudMethods = []string{gkeUpdateCluster, gkeSetLegacyAbac, gkeSetNodePoolSize, gkeCreateNodePool, gkeDeleteNodePool}

var (
	gkeName       = `[a-z]([-a-z0-9]{0,38}[a-z0-9])?`
	gkeClusterRN  = `^projects/([^/]+)/locations/[a-z]+-[a-z]+[0-9](-[a-z])?/clusters/` + gkeName
	gkeClusterRe  = regexp.MustCompile(gkeClusterRN + `$`)
	gkeNodePoolRe = regexp.MustCompile(gkeClusterRN + `/nodePools/` + gkeName + `$`)
)

// The GKE methods join the package's shared tables: the gcloud methods catalog (registered by gcp.go's init), the
// event catalog (catalog.go's init) and the resource forms of the sanity rules. A package variable, not an init function, so this runs before any init.
var _ = registerGKE()

func registerGKE() bool {
	gcloudMethods = append(gcloudMethods, gkeGCloudMethods...)
	gcpEventRows = append(gcpEventRows, gkeEventRows...)
	return true
}

// ---------------------------------------------------------------- records

// gkeTarget is what a GKE write acts on: a cluster, or a node pool of one.
type gkeTarget struct {
	project, location, cluster, pool string
	managed                          bool
}

func (t gkeTarget) clusterName() string {
	return "projects/" + t.project + "/locations/" + t.location + "/clusters/" + t.cluster
}

// name is the target's resource name: the cluster's, or the node pool's under it.
func (t gkeTarget) name() string {
	if t.pool == "" {
		return t.clusterName()
	}
	return t.clusterName() + "/nodePools/" + t.pool
}

// gkeTargetOf is the target of a configured cluster or node pool: it existed before the window.
func gkeTargetOf(r sdk.Resource) gkeTarget {
	t := gkeTarget{project: r.Account, location: r.Region, cluster: r.Name, managed: r.Managed}
	if r.Kind == gkeNodePoolKind {
		t.cluster, t.pool = r.Extra["cluster"], r.Name
	}
	return t
}

// gkeEv is one GKE Admin Activity entry by a on t, with request req (its "@type" is the method's request
// message). Its truth row comes from methodChanges (truth.go).
func gkeEv(c *sdk.Ctx, ts float64, a actor, t gkeTarget, method string, req map[string]any,
	scenario, incident string, dets []string) sdk.Ev {
	rpc := strings.TrimPrefix(method, gkeRPC)
	req["@type"] = "type.googleapis.com/google.container.v1." + rpc + "Request"
	permission := "container.clusters.update"
	switch method {
	case gkeCreateCluster:
		permission = "container.clusters.create"
	case gkeDeleteCluster:
		permission = "container.clusters.delete"
	}
	rtype, labels := "gke_cluster", map[string]string{"cluster_name": t.cluster, "location": t.location}
	if t.pool != "" {
		rtype, labels["nodepool_name"] = "gke_nodepool", t.pool
	}
	return ev(c, ts, a, t.project, gkeService, method, t.name(), rtype, labels, permission, true, t.managed,
		mustStruct(req), nil, nil, false, scenario, incident, dets)
}

// gkeState is what the run knows about one configured cluster or node pool, so a write is always a change.
type gkeState struct {
	networks int  // cluster: index of its authorized-networks variant (gkeNetworkSets)
	nodes    int  // node pool: node count
	abacOff  bool // cluster: its last baseline write set legacy ABAC off, so setting it off again changes nothing
}

func gkeStateOf(c *sdk.Ctx, r sdk.Resource) *gkeState {
	m, ok := c.Sessions["gcp.gke.state"].(map[string]*gkeState)
	if !ok {
		m = map[string]*gkeState{}
		c.Sessions["gcp.gke.state"] = m
	}
	k := r.Account + "|" + r.ARN
	s, ok := m[k]
	if !ok {
		n, _ := strconv.Atoi(r.Extra["nodes"])
		s = &gkeState{networks: int(c.Stable("gcp-gke-networks", k) % uint64(len(gkeNetworkSets))), nodes: n}
		m[k] = s
	}
	return s
}

// gkeNetworkSets are the control-plane allowlists the company's Terraform writes: the corporate VPN egress, the CI
// runners, or both (world networks vpn and ci).
var gkeNetworkSets = [][]string{{"corp-vpn"}, {"ci-runners"}, {"corp-vpn", "ci-runners"}}

func gkeNetworks(c *sdk.Ctx, set []string) []any {
	out := make([]any, 0, len(set))
	for _, n := range set {
		cidr := c.World.Net.VPN.String()
		if n == "ci-runners" {
			cidr = c.World.Net.CI.String()
		}
		out = append(out, map[string]any{"displayName": n, "cidrBlock": cidr})
	}
	return out
}

// gkeAuthorizedNetworks is the request field that sets a control plane's authorized networks (ClusterUpdate.
// desiredControlPlaneEndpointsConfig.ipEndpointsConfig.authorizedNetworksConfig, a MasterAuthorizedNetworksConfig).
func gkeAuthorizedNetworks(blocks []any) map[string]any {
	return map[string]any{"desiredControlPlaneEndpointsConfig": map[string]any{"ipEndpointsConfig": map[string]any{
		"authorizedNetworksConfig": map[string]any{"enabled": true, "cidrBlocks": blocks}}}}
}

// gkeUpdateNetworks is an UpdateCluster that moves cluster r to another of the company's allowlists.
func gkeUpdateNetworks(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, scenario, incident string) sdk.Ev {
	s := gkeStateOf(c, r)
	s.networks = otherIndex(c, len(gkeNetworkSets), s.networks)
	s.abacOff = false
	t := gkeTargetOf(r)
	req := map[string]any{"name": t.name(), "update": gkeAuthorizedNetworks(gkeNetworks(c, gkeNetworkSets[s.networks]))}
	return gkeEv(c, ts, a, t, gkeUpdateCluster, req, scenario, incident, nil)
}

// gkeResize is a SetNodePoolSize that moves node pool r to another size in gcp.gke.node_count.
func gkeResize(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, scenario, incident string) sdk.Ev {
	s := gkeStateOf(c, r)
	k := c.World.GCP.GKE.NodeCount
	if c.World.GCP.Writes.RepeatIdentical || k.Min == k.Max || s.nodes < k.Min || s.nodes > k.Max {
		s.nodes = cadence.IntIn(c.RNG, k)
	} else { // any other size in the range
		n := k.Min + c.RNG.IntN(k.Max-k.Min)
		if n >= s.nodes {
			n++
		}
		s.nodes = n
	}
	t := gkeTargetOf(r)
	req := map[string]any{"name": t.name(), "nodeCount": s.nodes}
	return gkeEv(c, ts, a, t, gkeSetNodePoolSize, req, scenario, incident, nil)
}

// otherIndex is a draw from [0, n) other than cur, or with gcp.writes.repeat_identical true any index.
func otherIndex(c *sdk.Ctx, n, cur int) int {
	if c.World.GCP.Writes.RepeatIdentical || n < 2 {
		return c.RNG.IntN(n)
	}
	return (cur + 1 + c.RNG.IntN(n-1)) % n
}

// gkeLegacyAbac is a SetLegacyAbac on cluster r.
func gkeLegacyAbac(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, enabled bool, scenario, incident string, dets []string) sdk.Ev {
	if !enabled {
		gkeStateOf(c, r).abacOff = true
	}
	t := gkeTargetOf(r)
	req := map[string]any{"name": t.name(), "enabled": enabled}
	return gkeEv(c, ts, a, t, gkeSetLegacyAbac, req, scenario, incident, dets)
}

// gkeStateful is one baseline write (a deploy or a hand change) to a configured cluster or node pool: a cluster's
// authorized networks change, a node pool is resized.
func gkeStateful(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, scenario, incident string) sdk.Ev {
	if r.Kind == gkeNodePoolKind {
		return gkeResize(c, ts, a, r, scenario, incident)
	}
	return gkeUpdateNetworks(c, ts, a, r, scenario, incident)
}

// ---------------------------------------------------------------- planned traffic

// gkeSpecs are the GKE objects that follow the clock: temporary node pools and test clusters, and the lookalikes.
func gkeSpecs(w *sdk.World) []cadence.Spec {
	k := w.GCP.GKE
	if k == nil {
		return nil // no gcp.gke section: no GKE traffic
	}
	pickProject := func(r *rand.Rand) string {
		if r.Float64() < w.GCP.Baseline.ProdShare {
			return w.GCPProd
		}
		return w.GCPStaging
	}
	return []cadence.Spec{
		{Kind: "gke.batch_node_pool", Rate: k.BatchNodePool.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: gkeBatchNodePool(pickProject(r))}
		}},
		{Kind: "gke.test_cluster", Rate: k.TestCluster.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: gkeTestCluster(w.GCPStaging)}
		}},
		{Kind: "lookalikes.gke_authorized_networks", Rate: k.Lookalikes.AuthorizedNetworks.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("gke_authorized_networks", gkeAuthorizedNetworksLookalike(pickProject(r)))}
		}},
		{Kind: "lookalikes.gke_legacy_abac_off", Rate: k.Lookalikes.LegacyABACOff.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: gkeLegacyAbacOff(pickProject(r))} // marks its own lookalike event
		}},
	}
}

// gkeManagedCluster is a cluster of project managed in Terraform; validation keeps one in prod, and staging falls
// back to prod's when it has none.
func gkeManagedCluster(c *sdk.Ctx, project string) sdk.Resource {
	cs := c.World.Res(gkeClusterKind, sdk.Query{Account: project, Managed: sdk.Managed(true)})
	if len(cs) == 0 {
		cs = c.World.Res(gkeClusterKind, sdk.Query{Account: c.World.GCPProd, Managed: sdk.Managed(true)})
	}
	return sdk.Pick(c, cs)
}

// gkeAuthorizedNetworksLookalike is the lookalike of gcp_gke_control_plane_open_to_world: Terraform in CI sets a
// managed cluster's control-plane authorized networks to the company's VPN and CI ranges. The attack adds
// 0.0.0.0/0 from the console.
func gkeAuthorizedNetworksLookalike(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		return gkeUpdateNetworks(c, ts, ciActor(c, project, nil), gkeManagedCluster(c, project), "baseline", ""), 0, true
	}
}

// gkeLegacyAbacOff is the lookalike of gcp_gke_legacy_abac_enabled: Terraform in CI sets legacy ABAC off
// (enable_legacy_abac = false) on a managed cluster. The attack turns it on, as a person with gcloud. When the
// cluster's last baseline write already set it off, setting it again would change nothing (unless
// gcp.writes.repeat_identical), so that apply sets the cluster's authorized networks instead: the write of the
// gke_authorized_networks lookalike, marked as that one.
func gkeLegacyAbacOff(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		a, r := ciActor(c, project, nil), gkeManagedCluster(c, project)
		if gkeStateOf(c, r).abacOff && !c.World.GCP.Writes.RepeatIdentical {
			e := gkeUpdateNetworks(c, ts, a, r, "baseline", "")
			e.Label.Lookalike = "gke_authorized_networks"
			return e, 0, true
		}
		e := gkeLegacyAbac(c, ts, a, r, false, "baseline", "", nil)
		e.Label.Lookalike = "gke_legacy_abac_off"
		return e, 0, true
	}
}

// gkeBatchNodePool is a person creating a temporary node pool (batch-<hex>) in a cluster of project with gcloud for
// a batch job, then deleting it gcp.gke.batch_node_pool.keep_minutes later.
func gkeBatchNodePool(project string) cadence.Next {
	var p sdk.Person
	var t gkeTarget
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		k := c.World.GCP.GKE
		step++
		if step == 1 {
			p = sdk.PersonFor(c, ts, 60*k.BatchNodePool.KeepMinutes.Max)
			cl := sdk.Pick(c, c.World.Res(gkeClusterKind, sdk.Query{Account: project}))
			pool := "batch-" + c.Hex(6)
			t = gkeTarget{project: project, location: cl.Region, cluster: cl.Name, pool: pool}
			req := map[string]any{"parent": t.clusterName(), "nodePool": map[string]any{"name": pool,
				"initialNodeCount": cadence.IntIn(c.RNG, k.NodeCount), "config": map[string]any{"machineType": sdk.Pick(c, k.MachineTypes)}}}
			return gkeEv(c, ts, baselineUser(c, ts, p), t, gkeCreateNodePool, req, "baseline", "", nil),
				60 * c.Uniform(k.BatchNodePool.KeepMinutes.Min, k.BatchNodePool.KeepMinutes.Max), false
		}
		return gkeEv(c, ts, baselineUser(c, ts, p), t, gkeDeleteNodePool, map[string]any{"name": t.name()}, "baseline", "", nil), 0, true
	}
}

// gkeTestCluster is Terraform in CI creating a short-lived cluster (ci-test-<hex>) in project for integration
// tests, its control plane open to the CI runners only, then deleting it gcp.gke.test_cluster.keep_minutes later.
func gkeTestCluster(project string) cadence.Next {
	var a actor
	var t gkeTarget
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		k := c.World.GCP.GKE
		step++
		if step == 1 {
			a = ciActor(c, project, nil)
			name := "ci-test-" + c.Hex(6)
			t = gkeTarget{project: project, location: sdk.Pick(c, c.World.GCPRegions), cluster: name, managed: true}
			cluster := map[string]any{"name": name, "nodePools": []any{map[string]any{"name": "default-pool",
				"initialNodeCount": cadence.IntIn(c.RNG, k.NodeCount), "config": map[string]any{"machineType": sdk.Pick(c, k.MachineTypes)}}},
				"controlPlaneEndpointsConfig": map[string]any{"ipEndpointsConfig": map[string]any{"authorizedNetworksConfig": map[string]any{
					"enabled": true, "cidrBlocks": gkeNetworks(c, []string{"ci-runners"})}}}}
			req := map[string]any{"parent": "projects/" + project + "/locations/" + t.location, "cluster": cluster}
			return gkeEv(c, ts, a, t, gkeCreateCluster, req, "baseline", "", nil),
				60 * c.Uniform(k.TestCluster.KeepMinutes.Min, k.TestCluster.KeepMinutes.Max), false
		}
		return gkeEv(c, ts, a, t, gkeDeleteCluster, map[string]any{"name": t.name()}, "baseline", "", nil), 0, true
	}
}

// ---------------------------------------------------------------- scenarios

func gkeScenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: "gcp_gke_control_plane_open_to_world", Source: Kind, Summary: "A person adds 0.0.0.0/0 to a GKE cluster's control-plane authorized networks from the console, opening the Kubernetes API endpoint to the internet. On a Terraform-managed cluster the change is also unplanned.", Detections: []string{"gcp_gke_control_plane_public"}, GenAt: scGKEControlPlaneOpen, Class: sdk.ClassMisconfiguration},
		{Name: "gcp_gke_legacy_abac_enabled", Source: Kind, Summary: "A person turns legacy ABAC on for a GKE cluster with gcloud, which grants broad permissions outside Kubernetes RBAC. On a Terraform-managed cluster the change is also unplanned.", Detections: []string{"gcp_gke_legacy_abac_enabled"}, GenAt: scGKELegacyAbac, Class: sdk.ClassMisconfiguration},
	}
}

// gkeDets are a scenario's detections on cluster r: unplanned_change_managed_resource joins when r is managed.
func gkeDets(det string, r sdk.Resource) []string {
	if r.Managed {
		return []string{det, "unplanned_change_managed_resource"}
	}
	return []string{det}
}

func scGKEControlPlaneOpen(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	cs := c.World.Res(gkeClusterKind, sdk.Query{Account: prod(c)})
	if len(cs) == 0 {
		return nil // no gcp.gke clusters configured: nothing to plant
	}
	r := sdk.Pick(c, cs)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	s := gkeStateOf(c, r)
	blocks := append(gkeNetworks(c, gkeNetworkSets[s.networks]), map[string]any{"displayName": "anywhere", "cidrBlock": "0.0.0.0/0"})
	t := gkeTargetOf(r)
	req := map[string]any{"name": t.name(), "update": gkeAuthorizedNetworks(blocks)}
	return []sdk.Ev{gkeEv(c, ts, a, t, gkeUpdateCluster, req, "gcp_gke_control_plane_open_to_world", inc,
		gkeDets("gcp_gke_control_plane_public", r))}
}

func scGKELegacyAbac(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	cs := c.World.Res(gkeClusterKind, sdk.Query{Account: prod(c)})
	if len(cs) == 0 {
		return nil // no gcp.gke clusters configured: nothing to plant
	}
	r := sdk.Pick(c, cs)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), false)
	return []sdk.Ev{gkeLegacyAbac(c, ts, a, r, true, "gcp_gke_legacy_abac_enabled", inc, gkeDets("gcp_gke_legacy_abac_enabled", r))}
}
