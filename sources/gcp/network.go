package gcp

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
)

// VPC networks, subnetworks and routes (google_compute_network, google_compute_subnetwork, routes).
//
// Every write here is a Compute Engine Admin Activity entry (ADMIN_WRITE: networks.insert, delete, addPeering,
// removePeering; subnetworks.insert, delete, patch; routes.insert, delete), per the method table of
// https://cloud.google.com/compute/docs/logging/audit-logging. Those methods are long-running operations, so a real
// change logs an operation.first and an operation.last entry; as for firewalls (catalog.go), each change here is
// the single-entry form without the operation field. resourceName is the resource the method acts on
// (https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog), the monitored
// resource is gce_network (network_id), gce_subnetwork (subnetwork_id, subnetwork_name, location) or gce_route
// (route_id) (https://cloud.google.com/logging/docs/api/v2/resource-list), and the request carries the fields of
// the REST request body:
//   - networks:    https://cloud.google.com/compute/docs/reference/rest/v1/networks (insert, delete) and
//     .../networks/addPeering (name, networkPeering{name, network, exchangeSubnetRoutes}), .../networks/removePeering (name)
//   - subnetworks: https://cloud.google.com/compute/docs/reference/rest/v1/subnetworks (logConfig{enable,
//     aggregationInterval, flowSampling, metadata}; fingerprint for optimistic locking on patch)
//   - routes:      https://cloud.google.com/compute/docs/reference/rest/v1/routes (destRange, priority, nextHopGateway,
//     tags; routes have no update method, only insert and delete)
//
// Each successful write carries its timeline truth row (truth.go, methodChanges). Rates, ranges and flow log
// settings are configuration (gcp.network); the code here is mechanics.

const (
	computeAPI = "https://www.googleapis.com/compute/v1/"
	// routeDefaultPriority is Route.priority's documented default ("Default value is 1000"), what Terraform sends
	// when the configuration names none.
	routeDefaultPriority = 1000
)

// netID is the server-assigned uint64 id of a network, subnetwork or route ("string (uint64 format)"), stable per
// kind and key, so every entry about one resource carries the same id.
func netID(c *sdk.Ctx, kind, key string) string {
	return fmt.Sprint(1_000_000_000_000_000_000 + c.Stable("gcp-"+kind+"-id", key)%8_000_000_000_000_000_000)
}

// fingerprint is a Subnetwork.fingerprint: a base64 hash of the resource the caller read before patching.
func fingerprint(c *sdk.Ctx) string {
	b, err := hex.DecodeString(c.Hex(16))
	if err != nil {
		panic("gcp: fingerprint " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(b)
}

// netState is what the baseline knows about one network or subnetwork, so a write is always a change.
type netState struct {
	peered bool // network: the peering with its configured peer exists
	flow   int  // subnetwork: index of its current gcp.network.flow_logs setting
}

func netStateOf(c *sdk.Ctx, r sdk.Resource) *netState {
	m, ok := c.Sessions["gcp.net.state"].(map[string]*netState)
	if !ok {
		m = map[string]*netState{}
		c.Sessions["gcp.net.state"] = m
	}
	k := r.Account + "|" + r.ARN
	s, ok := m[k]
	if !ok {
		h := c.Stable("gcp-net-state", k)
		s = &netState{peered: h%2 == 0}
		if n := len(c.World.GCP.Network.FlowLogs); n > 0 {
			s.flow = int((h >> 8) % uint64(n))
		}
		m[k] = s
	}
	return s
}

// flowLogConfig is a subnetwork's logConfig with flow logs on, at configured setting i.
func flowLogConfig(c *sdk.Ctx, i int) map[string]any {
	f := c.World.GCP.Network.FlowLogs[i]
	return map[string]any{"enable": true, "aggregationInterval": f.AggregationInterval, "flowSampling": f.FlowSampling,
		"metadata": f.Metadata}
}

// nextFlow is the setting a patch moves to from cur: any other, or with gcp.writes.repeat_identical any at all.
func nextFlow(c *sdk.Ctx, cur int) int {
	n := len(c.World.GCP.Network.FlowLogs)
	if c.World.GCP.Writes.RepeatIdentical || n < 2 {
		return c.Intn(n)
	}
	return (cur + 1 + c.Intn(n-1)) % n
}

func networkURL(project, name string) string {
	return computeAPI + "projects/" + project + "/global/networks/" + name
}

func networkLabels(c *sdk.Ctx, rn string) map[string]string {
	return map[string]string{"network_id": netID(c, "network", rn)}
}

func subnetLabels(c *sdk.Ctx, rn, name, region string) map[string]string {
	return map[string]string{"subnetwork_id": netID(c, "subnetwork", rn), "subnetwork_name": name, "location": region}
}

// peeringName is the name of the peering from network to peer.
func peeringName(network, peer string) string { return "peer-" + network + "-to-" + peer }

// netWrite is one write to a configured network or subnetwork, from its current state: a network adds or removes
// the peering with its configured peer; a subnetwork moves to another flow log setting. ok is false for any other
// kind.
func netWrite(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, scenario, incident string) (sdk.Ev, bool) {
	switch r.Kind {
	case "google_compute_network":
		s := netStateOf(c, r)
		s.peered = !s.peered
		peer := r.Extra["peer"]
		name := peeringName(r.Name, peer)
		method, perm := "v1.compute.networks.addPeering", "compute.networks.addPeering"
		req := mustStruct(map[string]any{"name": name, "networkPeering": map[string]any{"name": name,
			"network": networkURL(r.Account, peer), "exchangeSubnetRoutes": true}})
		if !s.peered {
			method, perm = "v1.compute.networks.removePeering", "compute.networks.removePeering"
			req = mustStruct(map[string]any{"name": name})
		}
		e := ev(c, ts, a, r.Account, "compute.googleapis.com", method, r.ARN, "gce_network", networkLabels(c, r.ARN), perm,
			true, r.Managed, req, nil, nil, false, scenario, incident, nil)
		return e, true
	case "google_compute_subnetwork":
		s := netStateOf(c, r)
		s.flow = nextFlow(c, s.flow)
		req := mustStruct(map[string]any{"logConfig": flowLogConfig(c, s.flow), "fingerprint": fingerprint(c)})
		return subnetPatch(c, ts, a, r, req, scenario, incident, nil), true
	}
	return sdk.Ev{}, false
}

// subnetPatch is one v1.compute.subnetworks.patch of the configured subnetwork r with request req.
func subnetPatch(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, req *structpb.Struct, scenario, incident string, dets []string) sdk.Ev {
	e := ev(c, ts, a, r.Account, "compute.googleapis.com", "v1.compute.subnetworks.patch", r.ARN, "gce_subnetwork",
		subnetLabels(c, r.ARN, r.Name, r.Region), "compute.subnetworks.update", true, r.Managed, req, nil, nil, false,
		scenario, incident, dets)
	return e
}

// networkSpecs are the planned network sequences (gcp.network), none when the section is left out.
func networkSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	n := w.GCP.Network
	if n == nil {
		return nil
	}
	return []cadence.Spec{
		{Kind: "network.ephemeral", Rate: n.Ephemeral.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: ephemeralNetwork(pickProject(r))}
		}},
	}
}

// ephemeralNetwork is a short-lived network Terraform in CI creates in project and destroys again: the apply
// (after the token exchange) creates the network, a subnetwork and a route; the destroy, gcp.network.ephemeral.keep_hours later, deletes them
// in reverse order, as Terraform orders dependants first.
func ephemeralNetwork(project string) cadence.Next {
	var a actor
	var rp sdk.CIRepo
	var name, region, netRN, subRN, routeRN, subName, routeName string
	step := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		e := c.World.GCP.Network.Ephemeral
		step++
		if step == 1 {
			name = "preview-" + c.Hex(6)
			region = sdk.Pick(c, c.World.GCPRegions)
			subName, routeName = name+"-"+region, name+"-egress"
			netRN = "projects/" + project + "/global/networks/" + name
			subRN = "projects/" + project + "/regions/" + region + "/subnetworks/" + subName
			routeRN = "projects/" + project + "/global/routes/" + routeName
		}
		gap := cadence.Gap(c, e.GapSeconds)
		var out sdk.Ev
		switch step {
		case 1, 6:
			// Each pipeline run (the apply, then the destroy) first exchanges its GitHub OIDC token and gets an
			// access token for the deploy service account, as every CI deploy does (changes.go, deploy).
			rp = sdk.Pick(c, c.World.CIRepos)
			a = ciActor(c, project, &rp)
			out = exchangeToken(c, ts, a, project, rp, "baseline", "")
		case 2, 7:
			out = accessToken(c, ts, federatedActor(a, wifPrincipal(c, project, rp)), deploySA(project), "baseline", "")
		case 3:
			req := mustStruct(map[string]any{"name": name, "autoCreateSubnetworks": false,
				"routingConfig": map[string]any{"routingMode": "REGIONAL"}})
			out = ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.networks.insert", netRN, "gce_network",
				networkLabels(c, netRN), "compute.networks.create", true, true, req, nil, nil, false, "baseline", "", nil)
		case 4:
			req := mustStruct(map[string]any{"name": subName, "network": networkURL(project, name),
				"ipCidrRange": sdk.Pick(c, e.CIDRs), "region": computeAPI + "projects/" + project + "/regions/" + region,
				"privateIpGoogleAccess": true, "logConfig": flowLogConfig(c, c.Intn(len(c.World.GCP.Network.FlowLogs)))})
			out = ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.subnetworks.insert", subRN, "gce_subnetwork",
				subnetLabels(c, subRN, subName, region), "compute.subnetworks.create", true, true, req, nil, nil, false, "baseline", "", nil)
		case 5:
			req := mustStruct(map[string]any{"name": routeName, "network": networkURL(project, name),
				"destRange": sdk.Pick(c, e.RouteDestRanges), "priority": routeDefaultPriority,
				"nextHopGateway": computeAPI + "projects/" + project + "/global/gateways/default-internet-gateway",
				"tags":           []any{name}})
			out = ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.routes.insert", routeRN, "gce_route",
				map[string]string{"route_id": netID(c, "route", routeRN)}, "compute.routes.create", true, true, req, nil, nil, false, "baseline", "", nil)
			return out, 3600 * c.Uniform(e.KeepHours.Min, e.KeepHours.Max), false
		case 8:
			out = ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.routes.delete", routeRN, "gce_route",
				map[string]string{"route_id": netID(c, "route", routeRN)}, "compute.routes.delete", true, true, nil, nil, nil, false, "baseline", "", nil)
		case 9:
			out = ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.subnetworks.delete", subRN, "gce_subnetwork",
				subnetLabels(c, subRN, subName, region), "compute.subnetworks.delete", true, true, nil, nil, nil, false, "baseline", "", nil)
		default:
			out = ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.networks.delete", netRN, "gce_network",
				networkLabels(c, netRN), "compute.networks.delete", true, true, nil, nil, nil, false, "baseline", "", nil)
			return out, 0, true
		}
		return out, gap, false
	}
}

// networkScenarios are the scenarios of VPC networks.
func networkScenarios() []sdk.Scenario {
	return []sdk.Scenario{
		{Name: "gcp_vpc_flow_logs_disabled", Source: Kind, Summary: "A person turns VPC flow logs off on a prod subnetwork from the console (subnetworks.patch with logConfig.enable false), outside change control. When the subnetwork is Terraform-managed, the change is also unplanned.", Detections: []string{"gcp_vpc_flow_logs_disabled"}, Attack: "T1562.008", GenAt: scFlowLogsOff, Class: sdk.ClassAttack},
	}
}

// scFlowLogsOff: a person turns VPC flow logs off on a prod subnetwork from the console, outside change control
// (subnetworks.patch with logConfig.enable false). A Terraform-managed subnetwork is preferred, so the change is
// also unplanned drift; with no prod subnetwork configured the scenario plants nothing.
func scFlowLogsOff(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	subs := c.World.Res("google_compute_subnetwork", sdk.Query{Account: prod(c), Managed: sdk.Managed(true)})
	if len(subs) == 0 {
		subs = c.World.Res("google_compute_subnetwork", sdk.Query{Account: prod(c)})
	}
	if len(subs) == 0 {
		return nil
	}
	s := sdk.Pick(c, subs)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	dets := []string{"gcp_vpc_flow_logs_disabled"}
	if s.Managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	req := mustStruct(map[string]any{"logConfig": map[string]any{"enable": false}, "fingerprint": fingerprint(c)})
	return []sdk.Ev{subnetPatch(c, ts, a, s, req, "gcp_vpc_flow_logs_disabled", inc, dets)}
}
