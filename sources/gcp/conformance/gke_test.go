package conformance_test

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
	"github.com/LuD1161/SimpleEvents/sources/gcp/conformance"
)

// gkeLine is a GKE record with method and request, in the envelope the scenarios write.
func gkeLine(t *testing.T, method string, req map[string]any) []byte {
	t.Helper()
	sc, ok := sdk.ScenarioByName("gcp_gke_legacy_abac_enabled")
	if !ok {
		t.Fatal("gcp_gke_legacy_abac_enabled not registered")
	}
	m := decode(t, sdk.GenerateIncident(sdktest.Ctx(3), sc, 1793491200, "x-1")[0].Record)
	pp := m["protoPayload"].(map[string]any)
	pp["methodName"] = "google.container.v1.ClusterManager." + method
	if req == nil {
		delete(pp, "request")
	} else {
		pp["request"] = req
	}
	return enc(m)
}

// TestGKERequest: each GKE request is decoded into its container/v1 type with unknown fields rejected.
func TestGKERequest(t *testing.T) {
	t.Parallel()
	ok := []struct {
		method string
		req    map[string]any
	}{
		{"CreateCluster", map[string]any{"@type": "x", "parent": "projects/p/locations/l", "cluster": map[string]any{"name": "c",
			"nodePools": []any{map[string]any{"name": "default-pool", "initialNodeCount": 3, "config": map[string]any{"machineType": "e2-standard-4"}}}}}},
		{"UpdateCluster", map[string]any{"name": "n", "update": map[string]any{"desiredControlPlaneEndpointsConfig": map[string]any{
			"ipEndpointsConfig": map[string]any{"authorizedNetworksConfig": map[string]any{"enabled": true,
				"cidrBlocks": []any{map[string]any{"displayName": "vpn", "cidrBlock": "198.51.100.0/24"}}}}}}}},
		{"SetLegacyAbac", map[string]any{"name": "n", "enabled": true}},
		{"CreateNodePool", map[string]any{"parent": "p", "nodePool": map[string]any{"name": "np", "initialNodeCount": 1}}},
		{"SetNodePoolSize", map[string]any{"name": "n", "nodeCount": 4}},
		{"DeleteCluster", map[string]any{"name": "n"}},
		{"DeleteNodePool", map[string]any{"name": "n"}},
	}
	for _, c := range ok {
		if v := conformance.GCP(gkeLine(t, c.method, c.req)); len(v) != 0 {
			t.Errorf("%s: %v", c.method, v)
		}
	}
	bad := []struct {
		method string
		req    map[string]any
	}{
		{"CreateCluster", map[string]any{"cluster": map[string]any{"inventedField": 1}}},
		{"SetNodePoolSize", map[string]any{"name": "n", "nodeCount": "four"}},
		{"DeleteNodePool", map[string]any{"name": "n", "force": true}},
		{"SetMasterAuth", map[string]any{"name": "n"}}, // no reference type
		{"SetLegacyAbac", nil}, // no request
	}
	for _, c := range bad {
		if v := conformance.GKERequest(gkeLine(t, c.method, c.req)); len(v) == 0 {
			t.Errorf("%s %v: accepted", c.method, c.req)
		}
	}
	// Records of other services and unreadable lines are left to the LogEntry check.
	if v := conformance.GKERequest(enc(records(t)[0])); len(v) != 0 {
		t.Errorf("non-GKE record: %v", v)
	}
	if v := conformance.GKERequest([]byte("{")); len(v) != 0 {
		t.Errorf("unreadable line: %v", v)
	}
}
