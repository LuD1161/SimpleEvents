package config

import (
	"strings"
	"testing"
)

// Each edit breaks one gcp.network or network resource rule; the error names the key path and the problem.
func TestValidateGCPNetwork(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(c *Config)
		want []string
	}{
		{"network names and peers", func(c *Config) {
			r := &c.GCP.Resources[0]
			r.Networks[0].Name, r.Networks[1].Peer = "Bad_Name", "nowhere"
			r.Networks = append(r.Networks, r.Networks[1])
		}, []string{`gcp.resources[0].networks[0].name: "Bad_Name" is not a network name`,
			`gcp.resources[0].networks[1].peer: "nowhere" is not another networks entry`, `gcp.resources[0].networks[2]: duplicate`}},
		{"self peer", func(c *Config) { c.GCP.Resources[0].Networks[0].Peer = c.GCP.Resources[0].Networks[0].Name },
			[]string{"gcp.resources[0].networks[0].peer:"}},
		{"subnetworks", func(c *Config) {
			s := &c.GCP.Resources[0].Subnetworks[0]
			s.Name, s.Network, s.Region, s.CIDR = "-x", "other", "mars-central1", "8.8.8.0/24"
			c.GCP.Resources[0].Subnetworks[1].CIDR = "10.0.0.1/8"
		}, []string{`subnetworks[0].name: "-x" is not a subnetwork name`, `subnetworks[0].network: "other" is not a networks entry`,
			`subnetworks[0].region: "mars-central1" is not one of gcp.regions`, `subnetworks[0].cidr: "8.8.8.0/24" is not a private (RFC 1918) prefix`,
			`subnetworks[1].cidr: "10.0.0.1/8" is not an IPv4 network prefix`}},
		{"section missing", func(c *Config) { c.GCP.Network = nil }, []string{"gcp.network: needed: gcp.resources lists networks or subnetworks"}},
		{"flow logs", func(c *Config) {
			c.GCP.Network.FlowLogs = []GCPFlowLog{{AggregationInterval: "INTERVAL_2_SEC", FlowSampling: 0, Metadata: "SOME"}}
		}, []string{"gcp.network.flow_logs: needs at least two settings", `flow_logs[0].aggregation_interval: "INTERVAL_2_SEC" is not one of`,
			"flow_logs[0].flow_sampling: 0 is not in (0, 1]", `flow_logs[0].metadata: "SOME" is not one of`}},
		{"no flow logs", func(c *Config) { c.GCP.Network.FlowLogs = nil }, []string{"gcp.network.flow_logs: needs at least one setting"}},
		{"ephemeral", func(c *Config) {
			e := &c.GCP.Network.Ephemeral
			e.KeepHours = Range{Min: 3, Max: 1}
			e.CIDRs, e.RouteDestRanges = []string{"203.0.113.0/24"}, []string{"8.8.8.0/24", "0.0.0.0/0", "192.0.2.0/25", "nope"}
		}, []string{"gcp.network.ephemeral.keep_hours", `ephemeral.cidrs[0]: "203.0.113.0/24" is not a private`,
			`ephemeral.route_dest_ranges[0]: "8.8.8.0/24" is neither`, `ephemeral.route_dest_ranges[3]: "nope" is not an IPv4 network prefix`}},
		{"ephemeral empty", func(c *Config) { c.GCP.Network.Ephemeral.CIDRs, c.GCP.Network.Ephemeral.RouteDestRanges = nil, nil },
			[]string{"gcp.network.ephemeral.cidrs: needs at least one prefix", "gcp.network.ephemeral.route_dest_ranges: needs at least one prefix"}},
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
	// One flow log setting is enough when identical writes may repeat; no network resources need no section.
	c := Default()
	c.GCP.Writes.RepeatIdentical = true
	c.GCP.Network.FlowLogs = c.GCP.Network.FlowLogs[:1]
	if msg := validateStruct(c, Options{}); msg != "" {
		t.Fatalf("one setting with repeat_identical: %s", msg)
	}
	c = Default()
	c.GCP.Network = nil
	for i := range c.GCP.Resources {
		c.GCP.Resources[i].Networks, c.GCP.Resources[i].Subnetworks = nil, nil
	}
	if msg := validateStruct(c, Options{}); msg != "" {
		t.Fatalf("no networks, no section: %s", msg)
	}
}
