package config

import (
	"strings"
	"testing"
)

// Each edit breaks one GKE rule; the error names the key path and the problem.
func TestValidateGKE(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(c *Config)
		want []string
	}{
		{"cluster fields", func(c *Config) {
			k := &c.GCP.Resources[0].GKEClusters[0]
			k.Name, k.Location, k.NodePools = "Bad_Name", "mars", nil
		}, []string{`gcp.resources[0].gke_clusters[0].name: "Bad_Name" is not a GKE cluster name`,
			`gcp.resources[0].gke_clusters[0].location: "mars" is neither a region nor a zone`,
			"gcp.resources[0].gke_clusters[0].node_pools: needs at least one node pool"}},
		{"node pools", func(c *Config) {
			nps := c.GCP.Resources[0].GKEClusters[0].NodePools
			nps[0].Name, nps[1].Nodes = "-bad", 0
			nps[2].Name = nps[1].Name
		}, []string{`gcp.resources[0].gke_clusters[0].node_pools[0].name: "-bad" is not a node pool name`,
			"gcp.resources[0].gke_clusters[0].node_pools[1].nodes: must be >= 1, got 0",
			`gcp.resources[0].gke_clusters[0].node_pools[2]: duplicate "workers"`}},
		{"duplicate cluster", func(c *Config) {
			r := &c.GCP.Resources[0]
			r.GKEClusters = append(r.GKEClusters, r.GKEClusters[0])
		}, []string{`gcp.resources[0].gke_clusters[1]: duplicate "prod-main"`}},
		{"no managed prod cluster", func(c *Config) { c.GCP.Resources[0].GKEClusters = nil },
			[]string{"gcp.resources: the prod project needs a GKE cluster managed in Terraform"}},
		{"knobs", func(c *Config) {
			k := c.GCP.GKE
			k.NodeCount = IntRange{Min: 0, Max: 3}
			k.MachineTypes = nil
			k.BatchNodePool.Rate = Rate{}
			k.TestCluster.KeepMinutes = Range{Min: 5, Max: 1}
			k.Lookalikes.LegacyABACOff.Rate = Rate{}
		}, []string{"gcp.gke.node_count.min: must be within [1, 1000], got 0", "gcp.gke.machine_types: needs at least one machine type",
			"gcp.gke.batch_node_pool: needs exactly one of", "gcp.gke.test_cluster.keep_minutes", "gcp.gke.lookalikes.legacy_abac_off: needs exactly one of"}},
		{"clusters without gcp.gke", func(c *Config) { c.GCP.GKE = nil },
			[]string{"gcp.gke: is required when gcp.resources lists gke_clusters (project prod)"}},
		{"machine type", func(c *Config) { c.GCP.GKE.MachineTypes = []string{"big box"} },
			[]string{`gcp.gke.machine_types[0]: "big box" is not a machine type`}},
	} {
		c := Default()
		tc.edit(c)
		msg := validateStruct(c, Options{})
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
}

// Without gcp.gke and without clusters the configuration is valid: GKE is optional, as for configurations written
// before the gcp source knew it.
func TestGKEOptional(t *testing.T) {
	t.Parallel()
	c := Default()
	c.GCP.GKE = nil
	for i := range c.GCP.Resources {
		c.GCP.Resources[i].GKEClusters = nil
	}
	if msg := validateStruct(c, Options{}); msg != "" {
		t.Fatalf("a configuration without gcp.gke and clusters should validate: %s", msg)
	}
}
