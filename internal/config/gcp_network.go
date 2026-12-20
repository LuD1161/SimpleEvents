package config

import (
	"fmt"
	"net/netip"
	"regexp"
)

// GCP VPC networks, subnetworks and routes: the resources each project holds (GCPProjectRes.Networks and
// Subnetworks) and how the gcp source changes them (GCP.Network). Kept in its own file so the other GCP
// sections stay as they are.

// GCPNetwork is a VPC network (google_compute_network).
type GCPNetwork struct {
	Name      string `yaml:"name" req:"1" doc:"Network name."`
	Peer      string `yaml:"peer" req:"1" doc:"Another network of the same project this one peers with. A deploy or hand change of the network adds the peering when it is absent and removes it when present (v1.compute.networks.addPeering / removePeering)."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the network is not managed in Terraform."`
}

// GCPSubnetwork is a regional subnetwork of a configured network (google_compute_subnetwork).
type GCPSubnetwork struct {
	Name      string `yaml:"name" req:"1" doc:"Subnetwork name."`
	Network   string `yaml:"network" req:"1" doc:"The networks entry of the same project the subnetwork belongs to."`
	Region    string `yaml:"region" req:"1" doc:"Region of the subnetwork: one of gcp.regions."`
	CIDR      string `yaml:"cidr" req:"1" doc:"Primary IPv4 range (ipCidrRange), a private (RFC 1918) prefix."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the subnetwork is not managed in Terraform."`
}

// GCPNetworking shapes how the gcp source changes VPC networks, subnetworks and routes.
type GCPNetworking struct {
	FlowLogs  []GCPFlowLog        `yaml:"flow_logs" req:"1" doc:"The VPC flow log settings (logConfig) a subnetwork moves between when a deploy or hand change patches it (v1.compute.subnetworks.patch). Every setting keeps flow logs on: turning them off is the gcp_vpc_flow_logs_disabled scenario. At least two when gcp.writes.repeat_identical is false."`
	Ephemeral GCPEphemeralNetwork `yaml:"ephemeral" req:"1" doc:"Terraform in CI creates a short-lived network with one subnetwork and one route (a preview or test environment), and destroys all three again."`
}

// GCPFlowLog is one VPC flow log setting of a subnetwork (Subnetwork.logConfig with enable true).
type GCPFlowLog struct {
	AggregationInterval string  `yaml:"aggregation_interval" req:"1" doc:"logConfig.aggregationInterval: INTERVAL_5_SEC, INTERVAL_30_SEC, INTERVAL_1_MIN, INTERVAL_5_MIN, INTERVAL_10_MIN or INTERVAL_15_MIN."`
	FlowSampling        float64 `yaml:"flow_sampling" req:"1" doc:"logConfig.flowSampling: the share of flows logged, in (0, 1]."`
	Metadata            string  `yaml:"metadata" req:"1" doc:"logConfig.metadata: INCLUDE_ALL_METADATA or EXCLUDE_ALL_METADATA."`
}

// GCPEphemeralNetwork shapes the short-lived network CI creates and destroys.
type GCPEphemeralNetwork struct {
	Rate            `yaml:",inline"`
	KeepHours       Range    `yaml:"keep_hours" req:"1" doc:"Hours from creating the network to destroying it."`
	GapSeconds      Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two writes of one apply or destroy (network, subnetwork, route; then route, subnetwork, network)."`
	CIDRs           []string `yaml:"cidrs" req:"1" doc:"Primary ranges the subnetwork is created with, private (RFC 1918) prefixes; one is drawn per network."`
	RouteDestRanges []string `yaml:"route_dest_ranges" req:"1" doc:"Destination ranges of the route (destRange, next hop the default internet gateway): 0.0.0.0/0, private (RFC 1918) or documentation (RFC 5737) prefixes; one is drawn per network."`
}

var (
	gcpAggIntervals = []string{"INTERVAL_5_SEC", "INTERVAL_30_SEC", "INTERVAL_1_MIN", "INTERVAL_5_MIN", "INTERVAL_10_MIN", "INTERVAL_15_MIN"}
	gcpFlowMetadata = []string{"INCLUDE_ALL_METADATA", "EXCLUDE_ALL_METADATA"}
	// gcpResNameRe is a Compute Engine resource name (RFC 1035): Network.name, Subnetwork.name.
	gcpResNameRe = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// docPrefixes are the RFC 5737 documentation ranges.
	docPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
)

// gcpPrefix parses a CIDR and checks it is private (RFC 1918), or with doc set a documentation range or 0.0.0.0/0.
func gcpPrefix(s string, doc bool) error {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Masked() != p || !p.Addr().Is4() {
		return fmt.Errorf("%q is not an IPv4 network prefix", s)
	}
	if p.Addr().IsPrivate() {
		return nil
	}
	if doc {
		if p.Bits() == 0 {
			return nil
		}
		for _, d := range docPrefixes {
			if d.Bits() <= p.Bits() && d.Contains(p.Addr()) {
				return nil
			}
		}
		return fmt.Errorf("%q is neither 0.0.0.0/0, a private (RFC 1918) nor a documentation (RFC 5737) prefix", s)
	}
	return fmt.Errorf("%q is not a private (RFC 1918) prefix", s)
}

// validateGCPNetwork checks gcp.network and the networks and subnetworks of every project.
func (v *validator) validateGCPNetwork() {
	g := v.c.GCP
	hasNet := false
	for i, r := range g.Resources {
		path := fmt.Sprintf("gcp.resources[%d]", i)
		nets := unique(v, path+".networks", r.Networks, func(x GCPNetwork) string { return x.Name })
		unique(v, path+".subnetworks", r.Subnetworks, func(x GCPSubnetwork) string { return x.Region + "/" + x.Name })
		for j, n := range r.Networks {
			p := fmt.Sprintf("%s.networks[%d]", path, j)
			if !gcpResNameRe.MatchString(n.Name) {
				v.addf(p+".name", "%q is not a network name (RFC 1035)", n.Name)
			}
			if !nets[n.Peer] || n.Peer == n.Name {
				v.addf(p+".peer", "%q is not another networks entry of this project", n.Peer)
			}
		}
		for j, s := range r.Subnetworks {
			p := fmt.Sprintf("%s.subnetworks[%d]", path, j)
			if !gcpResNameRe.MatchString(s.Name) {
				v.addf(p+".name", "%q is not a subnetwork name (RFC 1035)", s.Name)
			}
			if !nets[s.Network] {
				v.addf(p+".network", "%q is not a networks entry of this project", s.Network)
			}
			if !contains(g.Regions, s.Region) {
				v.addf(p+".region", "%q is not one of gcp.regions", s.Region)
			}
			if err := gcpPrefix(s.CIDR, false); err != nil {
				v.addf(p+".cidr", "%v", err)
			}
		}
		hasNet = hasNet || len(r.Networks) > 0 || len(r.Subnetworks) > 0
	}
	n := g.Network
	if n == nil {
		if hasNet {
			v.addf("gcp.network", "needed: gcp.resources lists networks or subnetworks")
		}
		return
	}
	p := "gcp.network"
	if len(n.FlowLogs) == 0 {
		v.addf(p+".flow_logs", "needs at least one setting")
	} else if len(n.FlowLogs) < 2 && !g.Writes.RepeatIdentical {
		v.addf(p+".flow_logs", "needs at least two settings: with gcp.writes.repeat_identical false a patch moves a subnetwork to another one")
	}
	for i, f := range n.FlowLogs {
		fp := fmt.Sprintf("%s.flow_logs[%d]", p, i)
		if !contains(gcpAggIntervals, f.AggregationInterval) {
			v.addf(fp+".aggregation_interval", "%q is not one of %v", f.AggregationInterval, gcpAggIntervals)
		}
		if !(f.FlowSampling > 0 && f.FlowSampling <= 1) {
			v.addf(fp+".flow_sampling", "%v is not in (0, 1]", f.FlowSampling)
		}
		if !contains(gcpFlowMetadata, f.Metadata) {
			v.addf(fp+".metadata", "%q is not one of %v", f.Metadata, gcpFlowMetadata)
		}
	}
	e := n.Ephemeral
	v.rate(p+".ephemeral", e.Rate)
	v.rng(p+".ephemeral.keep_hours", e.KeepHours, 0)
	v.rng(p+".ephemeral.gap_seconds", e.GapSeconds, 0)
	if len(e.CIDRs) == 0 {
		v.addf(p+".ephemeral.cidrs", "needs at least one prefix")
	}
	for i, c := range e.CIDRs {
		if err := gcpPrefix(c, false); err != nil {
			v.addf(fmt.Sprintf("%s.ephemeral.cidrs[%d]", p, i), "%v", err)
		}
	}
	if len(e.RouteDestRanges) == 0 {
		v.addf(p+".ephemeral.route_dest_ranges", "needs at least one prefix")
	}
	for i, c := range e.RouteDestRanges {
		if err := gcpPrefix(c, true); err != nil {
			v.addf(fmt.Sprintf("%s.ephemeral.route_dest_ranges[%d]", p, i), "%v", err)
		}
	}
}
