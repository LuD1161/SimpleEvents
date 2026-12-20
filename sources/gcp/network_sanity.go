package gcp

import (
	"fmt"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	// citeSubnetworks: Subnetwork.logConfig (enable, aggregationInterval, flowSampling in [0, 1], metadata) and
	// fingerprint ("must be provided in order to update the Subnetwork").
	citeSubnetworks = "https://cloud.google.com/compute/docs/reference/rest/v1/subnetworks"
	// citeAddPeering: the addPeering request body (name, networkPeering{name, network, exchangeSubnetRoutes}).
	citeAddPeering = "https://cloud.google.com/compute/docs/reference/rest/v1/networks/addPeering"
)

var (
	flowIntervals = []string{"INTERVAL_5_SEC", "INTERVAL_30_SEC", "INTERVAL_1_MIN", "INTERVAL_5_MIN", "INTERVAL_10_MIN", "INTERVAL_15_MIN"}
	flowMetadata  = []string{"INCLUDE_ALL_METADATA", "EXCLUDE_ALL_METADATA", "CUSTOM_METADATA"}
)

// netResourceIDs checks the monitored-resource labels of a network, subnetwork or route entry (part of
// gcp.resource_ids): ids are decimal uint64s, and a subnetwork's name and location are those in resourceName.
func netResourceIDs(r *sanity.Rec) []string {
	var out []string
	id := func(label string) {
		if v := sanity.Str(r.M, "resource.labels."+label); !gcpDecimalRe.MatchString(v) {
			out = append(out, fmt.Sprintf("%s %q is not a decimal uint64", label, v))
		}
	}
	switch sanity.Str(r.M, "resource.type") {
	case "gce_network":
		id("network_id")
	case "gce_route":
		id("route_id")
	case "gce_subnetwork":
		id("subnetwork_id")
		rn := sanity.Str(r.M, "protoPayload.resourceName")
		want := "/regions/" + sanity.Str(r.M, "resource.labels.location") + "/subnetworks/" + sanity.Str(r.M, "resource.labels.subnetwork_name")
		if !strings.HasSuffix(rn, want) {
			out = append(out, fmt.Sprintf("subnetwork labels name %s, resourceName is %s", want, rn))
		}
	}
	return out
}

// netRules are the value rules of network, subnetwork and route entries.
func netRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "gcp.subnetwork_log_config", Source: Kind, Citation: citeSubnetworks,
			Description: "A subnetworks.patch carries the fingerprint it locks on and a logConfig; a logConfig with enable false (flow logs off) carries nothing else, one with enable true names a documented aggregationInterval and metadata and a flowSampling in (0, 1].",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				m := sanity.Str(r.M, "protoPayload.methodName")
				if m != "v1.compute.subnetworks.patch" && m != "v1.compute.subnetworks.insert" {
					return nil
				}
				req, _ := sanity.Get(r.M, "protoPayload.request").(map[string]any)
				lc, ok := req["logConfig"].(map[string]any)
				if !ok {
					return []string{m + " without a logConfig"}
				}
				var out []string
				if _, ok := req["fingerprint"].(string); m == "v1.compute.subnetworks.patch" && !ok {
					out = append(out, "subnetworks.patch without a fingerprint")
				}
				on, ok := lc["enable"].(bool)
				switch {
				case !ok:
					out = append(out, "logConfig.enable is not a boolean")
				case !on:
					if len(lc) != 1 {
						out = append(out, "logConfig with enable false carries other settings")
					}
				default:
					if s, _ := lc["aggregationInterval"].(string); !slices.Contains(flowIntervals, s) {
						out = append(out, fmt.Sprintf("logConfig.aggregationInterval %q", s))
					}
					if s, _ := lc["metadata"].(string); !slices.Contains(flowMetadata, s) {
						out = append(out, fmt.Sprintf("logConfig.metadata %q", s))
					}
					n, _ := sanity.Num(lc, "flowSampling")
					if f, err := n.Float64(); err != nil || f <= 0 || f > 1 {
						out = append(out, fmt.Sprintf("logConfig.flowSampling %v is not in (0, 1]", lc["flowSampling"]))
					}
				}
				return out
			},
		},
		{
			ID: "gcp.network_peering", Source: Kind, Citation: citeAddPeering,
			Description: "An addPeering request names the peering and, in networkPeering, the same name, a peer network URL other than the network itself, and exchangeSubnetRoutes; a removePeering request names the peering.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				m := sanity.Str(r.M, "protoPayload.methodName")
				if m != "v1.compute.networks.addPeering" && m != "v1.compute.networks.removePeering" {
					return nil
				}
				req, _ := sanity.Get(r.M, "protoPayload.request").(map[string]any)
				name, _ := req["name"].(string)
				if name == "" {
					return []string{m + " request names no peering"}
				}
				if m == "v1.compute.networks.removePeering" {
					return nil
				}
				np, _ := req["networkPeering"].(map[string]any)
				var out []string
				if n, _ := np["name"].(string); n != name {
					out = append(out, fmt.Sprintf("networkPeering.name %q, request name %q", n, name))
				}
				peer, _ := np["network"].(string)
				if !strings.HasPrefix(peer, computeAPI+"projects/") || strings.HasSuffix(peer, "/"+sanity.Str(r.M, "protoPayload.resourceName")) {
					out = append(out, fmt.Sprintf("networkPeering.network %q is not another network's URL", peer))
				}
				if _, ok := np["exchangeSubnetRoutes"].(bool); !ok {
					out = append(out, "networkPeering.exchangeSubnetRoutes missing")
				}
				return out
			},
		},
	}
}
