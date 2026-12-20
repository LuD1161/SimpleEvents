package world

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// GKE clusters and node pools become resources named the way the GKE API names them; a node pool carries its
// cluster and size, and each is managed exactly when it has a Terraform name.
func TestGKEResources(t *testing.T) {
	t.Parallel()
	rs := gkeResources([]config.GKECluster{{Name: "c1", Location: "us-central1", Terraform: "c1",
		NodePools: []config.GKENodePool{{Name: "p1", Nodes: 3, Terraform: "c1_p1"}, {Name: "p2", Nodes: 1}}}}, "example-prod-111111")
	if len(rs) != 3 {
		t.Fatalf("%d resources", len(rs))
	}
	c, p1, p2 := rs[0], rs[1], rs[2]
	if c.Kind != "google_container_cluster" || c.ARN != "projects/example-prod-111111/locations/us-central1/clusters/c1" || !c.Managed || c.Region != "us-central1" {
		t.Fatalf("cluster %+v", c)
	}
	if p1.Kind != "google_container_node_pool" || p1.ARN != c.ARN+"/nodePools/p1" || !p1.Managed || p1.Extra["cluster"] != "c1" || p1.Extra["nodes"] != "3" {
		t.Fatalf("node pool %+v", p1)
	}
	if p2.Managed || p2.TFName != "" {
		t.Fatalf("unmanaged node pool %+v", p2)
	}
	n := 0
	for _, r := range Default().Resources {
		if r.Kind == "google_container_cluster" || r.Kind == "google_container_node_pool" {
			n++
		}
	}
	if n == 0 {
		t.Fatal("the default world has no GKE resources")
	}
}
