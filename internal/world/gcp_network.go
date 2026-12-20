package world

import (
	"fmt"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// gcpNetworkResources are the VPC networks and subnetworks of one project. ARN is the resource name Compute
// Engine audit entries carry (projects/<p>/global/networks/<n>, projects/<p>/regions/<r>/subnetworks/<n>).
// Extra holds what the gcp source needs to write to them: a network's peer, a subnetwork's network and range.
func gcpNetworkResources(set config.GCPProjectRes, proj string) []Resource {
	var out []Resource
	for _, n := range set.Networks {
		out = append(out, Resource{"google_compute_network", n.Name, fmt.Sprintf("projects/%s/global/networks/%s", proj, n.Name), "global", proj,
			n.Terraform != "", n.Terraform, map[string]string{"peer": n.Peer}})
	}
	for _, s := range set.Subnetworks {
		out = append(out, Resource{"google_compute_subnetwork", s.Name, fmt.Sprintf("projects/%s/regions/%s/subnetworks/%s", proj, s.Region, s.Name), s.Region, proj,
			s.Terraform != "", s.Terraform, map[string]string{"network": s.Network, "cidr": s.CIDR}})
	}
	return out
}
