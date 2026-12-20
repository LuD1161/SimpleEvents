package gcp

import (
	"fmt"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// The GKE rows of docs/events.md and the GKE record-value rule. registerGKE (gke.go) adds the rows to
// gcpEventRows; GCPRules (sanity.go) appends the rule.

const (
	citeGKEClusters  = "https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters"
	citeGKENodePools = "https://cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters.nodePools"
)

var gkeEventRows = []sdk.EventRow{
	{ID: gkeCreateCluster, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates a short-lived `ci-test-<hex>` cluster in staging for integration tests, its control plane open to the CI runners only (`gcp.gke.test_cluster`). Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → Clusters → Create, or `gcloud container clusters create`.",
		Transitive: "Creates the control plane and the request's node pools (Compute Engine instances in managed instance groups, written by GKE's service agent, not modelled). A long-running operation: a real change writes `operation.first` and `operation.last`; our record is one entry without the `operation` field.",
	}},
	{ID: gkeUpdateCluster, Doc: sdk.EventDoc{
		When:       "The `gcp_gke_control_plane_open_to_world` scenario adds `0.0.0.0/0` to the control-plane authorized networks. Also in the baseline: Terraform deploys and the `gcp.gke.lookalikes.authorized_networks` lookalike set them to the company's VPN and CI ranges. Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → cluster → Details → Networking → Control plane authorized networks → Edit, or `gcloud container clusters update --master-authorized-networks`.",
		Transitive: "The Kubernetes API endpoint accepts connections from the new ranges once the operation completes; the connections themselves are Kubernetes audit entries (`k8s.io`), not modelled.",
	}},
	{ID: gkeSetLegacyAbac, Doc: sdk.EventDoc{
		When:       "The `gcp_gke_legacy_abac_enabled` scenario turns legacy ABAC on with gcloud. Also in the baseline: Terraform in CI sets it off (`gcp.gke.lookalikes.legacy_abac_off`). Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → cluster → Details → Security → Legacy authorization → Edit, or `gcloud container clusters update --enable-legacy-authorization`.",
		Transitive: "With legacy ABAC on, Kubernetes grants permissions outside RBAC (service accounts get broad API access); nothing else is logged by the change itself.",
	}},
	{ID: gkeDeleteCluster, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI deletes its `ci-test-<hex>` cluster after the tests (`gcp.gke.test_cluster.keep_minutes`). Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → Clusters → Delete, or `gcloud container clusters delete`.",
		Transitive: "Deletes the control plane and every node pool with their instances; workloads on it stop.",
	}},
	{ID: gkeCreateNodePool, Doc: sdk.EventDoc{
		When:       "Baseline: a person creates a temporary `batch-<hex>` node pool with gcloud for a batch job (`gcp.gke.batch_node_pool`). Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → cluster → Nodes → Add node pool, or `gcloud container node-pools create`.",
		Transitive: "GKE creates the pool's instances (Compute Engine, by GKE's service agent, not modelled).",
	}},
	{ID: gkeSetNodePoolSize, Doc: sdk.EventDoc{
		When:       "Baseline: Terraform deploys change a managed node pool's `node_count`, and people resize unmanaged node pools with gcloud. Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → cluster → Nodes → node pool → Resize, or `gcloud container clusters resize --node-pool`.",
		Transitive: "Instances are added or drained and removed (Compute Engine entries by GKE's service agent, not modelled).",
	}},
	{ID: gkeDeleteNodePool, Doc: sdk.EventDoc{
		When:       "Baseline: the person who created a `batch-<hex>` node pool deletes it after the job (`gcp.gke.batch_node_pool.keep_minutes`). Admin Activity entry (always on).",
		UI:         "Kubernetes Engine console → cluster → Nodes → node pool → Delete, or `gcloud container node-pools delete`.",
		Transitive: "The pool's nodes are drained and their instances deleted.",
	}},
}

// gkeRules are the GKE value rules.
func gkeRules() []sanity.Rule {
	return []sanity.Rule{{
		ID: "gcp.gke_request", Source: Kind, Citation: citeGKEClusters,
		Description: "A GKE entry's request is the RPC's request message (@type type.googleapis.com/google.container.v1.<RPC>Request) naming the resource the entry is about: a create's parent is the resourceName's parent and the new cluster or node pool carries its last segment; every other request's name is the resourceName (node pool RPCs: " + citeGKENodePools + "). resource.labels cluster_name, location and (gke_nodepool) nodepool_name are the resourceName's.",
		Event: func(x *sanity.Env, r *sanity.Rec) []string {
			m := sanity.Str(r.M, "protoPayload.methodName")
			if !strings.HasPrefix(m, gkeRPC) {
				return nil
			}
			var out []string
			if t, want := sanity.Str(r.M, "protoPayload.request.@type"), "type.googleapis.com/google.container.v1."+strings.TrimPrefix(m, gkeRPC)+"Request"; t != want {
				out = append(out, fmt.Sprintf("request @type %q, want %q", t, want))
			}
			rn := sanity.Str(r.M, "protoPayload.resourceName")
			parent, last := rn[:max(strings.LastIndexByte(rn, '/'), 0)], rn[strings.LastIndexByte(rn, '/')+1:]
			parent = strings.TrimSuffix(strings.TrimSuffix(parent, "/nodePools"), "/clusters")
			switch m {
			case gkeCreateCluster, gkeCreateNodePool:
				if p := sanity.Str(r.M, "protoPayload.request.parent"); p != parent {
					out = append(out, fmt.Sprintf("request parent %q, want %q", p, parent))
				}
				n := sanity.Str(r.M, "protoPayload.request.cluster.name")
				if m == gkeCreateNodePool {
					n = sanity.Str(r.M, "protoPayload.request.nodePool.name")
				}
				if n != last {
					out = append(out, fmt.Sprintf("created %q, but resourceName names %q", n, last))
				}
			default:
				if n := sanity.Str(r.M, "protoPayload.request.name"); n != rn {
					out = append(out, fmt.Sprintf("request name %q is not the resourceName %q", n, rn))
				}
			}
			seg := strings.Split(rn, "/") // projects/<p>/locations/<l>/clusters/<c>[/nodePools/<n>]
			want := map[string]string{}
			if len(seg) >= 6 {
				want["location"], want["cluster_name"] = seg[3], seg[5]
			}
			if len(seg) == 8 {
				want["nodepool_name"] = seg[7]
			}
			for _, k := range []string{"location", "cluster_name", "nodepool_name"} {
				if got := sanity.Str(r.M, "resource.labels."+k); got != want[k] {
					out = append(out, fmt.Sprintf("resource.labels.%s %q, want %q", k, got, want[k]))
				}
			}
			return out
		},
	}}
}
