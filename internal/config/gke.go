package config

import (
	"fmt"
	"regexp"
)

// Google Kubernetes Engine (GKE) in the gcp section: the clusters and node pools a project has (gcp.resources[].
// gke_clusters) and the knobs that shape their traffic (gcp.gke). The gcp source writes their Admin Activity
// entries (container.googleapis.com); see sources/gcp/gke.go.

// GKECluster is a GKE cluster with its node pools.
type GKECluster struct {
	Name      string        `yaml:"name" req:"1" doc:"Cluster name: 1 to 40 lowercase letters, digits and dashes, starting with a letter."`
	Location  string        `yaml:"location" req:"1" doc:"Region (regional cluster) or zone (zonal cluster), for example us-central1."`
	Terraform string        `yaml:"terraform,omitempty" doc:"Resource name in Terraform state (google_container_cluster); left out, the cluster is not managed in Terraform."`
	NodePools []GKENodePool `yaml:"node_pools" req:"1" doc:"The cluster's node pools; at least one."`
}

// GKENodePool is one node pool of a GKE cluster.
type GKENodePool struct {
	Name      string `yaml:"name" req:"1" doc:"Node pool name."`
	Nodes     int    `yaml:"nodes" req:"1" doc:"Node count at the start of the run, >= 1."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state (google_container_node_pool); left out, the node pool is not managed in Terraform."`
}

// GCPGKE shapes GKE traffic.
type GCPGKE struct {
	NodeCount     IntRange      `yaml:"node_count" req:"1" doc:"Node counts a node pool is resized to (SetNodePoolSize) and a new node pool starts with."`
	MachineTypes  []string      `yaml:"machine_types" req:"1" doc:"Compute Engine machine types of the node pools and clusters the generator creates."`
	BatchNodePool GKETemporary  `yaml:"batch_node_pool" req:"1" doc:"A person creates a temporary node pool (batch-<hex>) in a cluster with gcloud for a batch job, and deletes it again (CreateNodePool, then DeleteNodePool)."`
	TestCluster   GKETemporary  `yaml:"test_cluster" req:"1" doc:"Terraform in CI creates a short-lived cluster (ci-test-<hex>) in the staging project for integration tests, and deletes it again (CreateCluster, then DeleteCluster)."`
	Lookalikes    GKELookalikes `yaml:"lookalikes" req:"1" doc:"Benign, unlabelled GKE changes that resemble the planted GKE scenarios; they follow the clock."`
}

// GKETemporary is a GKE object that is created and deleted again.
type GKETemporary struct {
	Rate        `yaml:",inline"`
	KeepMinutes Range `yaml:"keep_minutes" req:"1" doc:"Minutes from creating it to deleting it."`
}

// GKELookalikes are benign GKE changes that resemble a planted GKE scenario.
type GKELookalikes struct {
	AuthorizedNetworks Planned `yaml:"authorized_networks" req:"1" doc:"Terraform in CI sets a managed cluster's control-plane authorized networks to the company's VPN and CI ranges (UpdateCluster). The planted gcp_gke_control_plane_open_to_world adds 0.0.0.0/0 from the console."`
	LegacyABACOff      Planned `yaml:"legacy_abac_off" req:"1" doc:"Terraform in CI turns legacy ABAC off on a managed cluster (SetLegacyAbac with enabled false); an apply finding it already off sets the cluster's authorized networks instead (the authorized_networks lookalike's write). The planted gcp_gke_legacy_abac_enabled turns it on with gcloud."`
}

var (
	gkeNameRe     = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,38}[a-z0-9])?$`)
	gkeLocationRe = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9](-[a-z])?$`)
	machineTypeRe = regexp.MustCompile(`^[a-z][a-z0-9]*-[a-z0-9-]+$`)
)

// gkeClusters checks the clusters of one project (path is gcp.resources[i].gke_clusters).
func (v *validator) gkeClusters(path string, cs []GKECluster) {
	unique(v, path, cs, func(x GKECluster) string { return x.Name })
	for i, c := range cs {
		p := fmt.Sprintf("%s[%d]", path, i)
		if !gkeNameRe.MatchString(c.Name) {
			v.addf(p+".name", "%q is not a GKE cluster name (1 to 40 lowercase letters, digits and dashes, starting with a letter)", c.Name)
		}
		if !gkeLocationRe.MatchString(c.Location) {
			v.addf(p+".location", "%q is neither a region nor a zone", c.Location)
		}
		if len(c.NodePools) == 0 {
			v.addf(p+".node_pools", "needs at least one node pool")
		}
		unique(v, p+".node_pools", c.NodePools, func(x GKENodePool) string { return x.Name })
		for j, np := range c.NodePools {
			q := fmt.Sprintf("%s.node_pools[%d]", p, j)
			if !gkeNameRe.MatchString(np.Name) {
				v.addf(q+".name", "%q is not a node pool name", np.Name)
			}
			if np.Nodes < 1 {
				v.addf(q+".nodes", "must be >= 1, got %d", np.Nodes)
			}
		}
	}
}

// validateGKE checks gcp.gke and that the prod project has a cluster managed in Terraform: the GKE scenarios and
// lookalikes change one.
func (v *validator) validateGKE(g *GCP) {
	k := g.GKE
	p := "gcp.gke"
	if k == nil { // GKE is optional: without the section no project may list clusters
		for _, r := range g.Resources {
			if len(r.GKEClusters) > 0 {
				v.addf(p, "is required when gcp.resources lists gke_clusters (project %s)", r.Project)
			}
		}
		return
	}
	v.irng(p+".node_count", k.NodeCount, maxNodeCount)
	if len(k.MachineTypes) == 0 {
		v.addf(p+".machine_types", "needs at least one machine type")
	}
	for i, m := range k.MachineTypes {
		if !machineTypeRe.MatchString(m) {
			v.addf(fmt.Sprintf("%s.machine_types[%d]", p, i), "%q is not a machine type", m)
		}
	}
	v.rate(p+".batch_node_pool", k.BatchNodePool.Rate)
	v.rng(p+".batch_node_pool.keep_minutes", k.BatchNodePool.KeepMinutes, 0)
	v.rate(p+".test_cluster", k.TestCluster.Rate)
	v.rng(p+".test_cluster.keep_minutes", k.TestCluster.KeepMinutes, 0)
	v.rate(p+".lookalikes.authorized_networks", k.Lookalikes.AuthorizedNetworks.Rate)
	v.rate(p+".lookalikes.legacy_abac_off", k.Lookalikes.LegacyABACOff.Rate)
	managed := false
	for _, r := range g.Resources {
		for _, c := range r.GKEClusters {
			managed = managed || (r.Project == "prod" && c.Terraform != "")
		}
	}
	if !managed {
		v.addf("gcp.resources", "the prod project needs a GKE cluster managed in Terraform (gke_clusters; the GKE scenarios and lookalikes change it)")
	}
}

// maxNodeCount bounds gcp.gke.node_count so a typo cannot plan an absurd node pool size.
const maxNodeCount = 1000
