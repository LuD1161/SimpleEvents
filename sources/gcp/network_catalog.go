package gcp

import "github.com/LuD1161/SimpleEvents/sdk"

// netOperation is the note every Compute Engine network row shares: the method is a long-running operation.
const netOperation = " A long-running operation, so a real change emits two audit entries (`operation.first`, then `operation.last`); our record is the single-entry form without the `operation` field, as for firewalls."

// netEventRows document the VPC network, subnetwork and route entries (network.go). Methods and their
// ADMIN_WRITE type: https://cloud.google.com/compute/docs/logging/audit-logging.
var netEventRows = []sdk.EventRow{
	{ID: "v1.compute.networks.insert", Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates a short-lived preview network (`gcp.network.ephemeral`). Admin Activity entry (always on).",
		UI:         "VPC network console → VPC networks → Create VPC network.",
		Transitive: "A custom-mode network starts with no subnetworks; Google adds the default route to the internet gateway (not an audit entry here)." + netOperation,
	}},
	{ID: "v1.compute.networks.delete", Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI destroys the preview network, after its route and subnetwork (`gcp.network.ephemeral`). Admin Activity entry (always on).",
		UI:         "VPC network console → VPC networks → network → Delete VPC network.",
		Transitive: "Fails while subnetworks or other dependants remain, so it comes last in a destroy." + netOperation,
	}},
	{ID: "v1.compute.networks.addPeering", Doc: sdk.EventDoc{
		When:       "Baseline Terraform deploys and gcloud hand changes add the peering between a configured network and its `peer` when it is absent. Admin Activity entry (always on).",
		UI:         "VPC network console → VPC network peering → Create connection.",
		Transitive: "The peering is ACTIVE only once the peer network peers back; subnet routes are then exchanged (`exchangeSubnetRoutes`)." + netOperation,
	}},
	{ID: "v1.compute.networks.removePeering", Doc: sdk.EventDoc{
		When:       "Baseline Terraform deploys and gcloud hand changes remove the peering between a configured network and its `peer` when it exists. Admin Activity entry (always on).",
		UI:         "VPC network console → VPC network peering → connection → Delete.",
		Transitive: "Routes learned over the peering are withdrawn on both sides; the peer's own peering goes INACTIVE." + netOperation,
	}},
	{ID: "v1.compute.subnetworks.insert", Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates the preview network's subnetwork, flow logs on (`gcp.network.ephemeral`). Admin Activity entry (always on).",
		UI:         "VPC network console → network → Subnets → Add subnet.",
		Transitive: "VPC flow logs for the range start with the `logConfig` given (written to the `compute.googleapis.com/vpc_flows` log, not an audit entry)." + netOperation,
	}},
	{ID: "v1.compute.subnetworks.patch", Doc: sdk.EventDoc{
		When:       "The `gcp_vpc_flow_logs_disabled` scenario turns flow logs off from the console (`logConfig.enable` false). Also in the baseline: Terraform deploys and gcloud hand changes move a subnetwork to another flow log setting from `gcp.network.flow_logs`, flow logs kept on. Admin Activity entry (always on).",
		UI:         "VPC network console → network → Subnets → subnet → Edit → Flow logs.",
		Transitive: "With flow logs off the subnet's `vpc_flows` entries stop: the evidence is a silence, as for a deleted sink." + netOperation,
	}},
	{ID: "v1.compute.subnetworks.delete", Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI destroys the preview subnetwork (`gcp.network.ephemeral`). Admin Activity entry (always on).",
		UI:         "VPC network console → network → Subnets → subnet → Delete.",
		Transitive: "Its flow logs end with it." + netOperation,
	}},
	{ID: "v1.compute.routes.insert", Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI creates the preview network's egress route to the default internet gateway (`gcp.network.ephemeral`). Admin Activity entry (always on).",
		UI:         "VPC network console → Routes → Create route.",
		Transitive: "Traffic from instances with the route's tags follows it at once. Routes have no update method: Terraform replaces one by delete and insert." + netOperation,
	}},
	{ID: "v1.compute.routes.delete", Doc: sdk.EventDoc{
		When:       "Baseline: Terraform in CI destroys the preview network's route (`gcp.network.ephemeral`). Admin Activity entry (always on).",
		UI:         "VPC network console → Routes → route → Delete.",
		Transitive: "Matching traffic falls back to the next most specific route." + netOperation,
	}},
}
