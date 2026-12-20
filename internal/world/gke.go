package world

import (
	"fmt"
	"strconv"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// gkeResources are the GKE clusters of project proj and their node pools, named the way the GKE API names them:
// projects/<p>/locations/<l>/clusters/<c> and .../nodePools/<n>. A node pool's Extra carries its cluster, the
// cluster's location and its size at the start of the run.
func gkeResources(cs []config.GKECluster, proj string) []Resource {
	var out []Resource
	for _, c := range cs {
		rn := fmt.Sprintf("projects/%s/locations/%s/clusters/%s", proj, c.Location, c.Name)
		out = append(out, Resource{"google_container_cluster", c.Name, rn, c.Location, proj, c.Terraform != "", c.Terraform, nil})
		for _, np := range c.NodePools {
			out = append(out, Resource{"google_container_node_pool", np.Name, rn + "/nodePools/" + np.Name, c.Location, proj,
				np.Terraform != "", np.Terraform, map[string]string{"cluster": c.Name, "nodes": strconv.Itoa(np.Nodes)}})
		}
	}
	return out
}
