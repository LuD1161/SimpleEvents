package conformance

import (
	"bytes"
	"encoding/json"
	"strings"

	container "google.golang.org/api/container/v1"

	"github.com/LuD1161/SimpleEvents/sdk/conformance"
)

// gkeRPC prefixes the methodName of every GKE Admin Activity entry.
const gkeRPC = "google.container.v1.ClusterManager."

// gkeDeleteRequest is DeleteClusterRequest and DeleteNodePoolRequest. Both are HTTP DELETEs without a body, so the
// REST package has no type for them; the fields are the proto messages' own, in JSON form
// (https://cloud.google.com/kubernetes-engine/docs/reference/rpc/google.container.v1#google.container.v1.DeleteClusterRequest
// and #google.container.v1.DeleteNodePoolRequest).
type gkeDeleteRequest struct {
	ProjectID  string `json:"projectId,omitempty"`
	Zone       string `json:"zone,omitempty"`
	ClusterID  string `json:"clusterId,omitempty"`
	NodePoolID string `json:"nodePoolId,omitempty"`
	Name       string `json:"name"`
}

// gkeRequestType is the reference type of each GKE RPC's request: Google's container/v1 REST types, whose JSON
// names are the proto JSON names the audit log's request carries.
func gkeRequestType(rpc string) any {
	switch rpc {
	case "CreateCluster":
		return &container.CreateClusterRequest{}
	case "UpdateCluster":
		return &container.UpdateClusterRequest{}
	case "SetLegacyAbac":
		return &container.SetLegacyAbacRequest{}
	case "CreateNodePool":
		return &container.CreateNodePoolRequest{}
	case "SetNodePoolSize":
		return &container.SetNodePoolSizeRequest{}
	case "DeleteCluster", "DeleteNodePool":
		return &gkeDeleteRequest{}
	}
	return nil
}

// GKERequest checks a GKE entry's protoPayload.request against the RPC's request type with unknown fields
// rejected. The request is a google.protobuf.Struct in AuditLog, so the LogEntry check alone accepts any keys.
// Other records pass untouched.
func GKERequest(line []byte) []conformance.Violation {
	var rec struct {
		ProtoPayload struct {
			MethodName string                     `json:"methodName"`
			Request    map[string]json.RawMessage `json:"request"`
		} `json:"protoPayload"`
	}
	if err := json.Unmarshal(line, &rec); err != nil {
		return nil // the LogEntry check reports unreadable records
	}
	m := rec.ProtoPayload.MethodName
	if !strings.HasPrefix(m, gkeRPC) {
		return nil
	}
	ref := gkeRequestType(strings.TrimPrefix(m, gkeRPC))
	if ref == nil {
		return []conformance.Violation{{Check: "gke_request", Detail: "no reference type for " + m}}
	}
	if rec.ProtoPayload.Request == nil {
		return []conformance.Violation{{Check: "gke_request", Detail: m + " has no request"}}
	}
	delete(rec.ProtoPayload.Request, "@type") // the Any type URL, checked by the sanity rule gcp.gke_request
	body, err := json.Marshal(rec.ProtoPayload.Request)
	if err != nil {
		return []conformance.Violation{{Check: "gke_request", Detail: err.Error()}}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(ref); err != nil {
		return []conformance.Violation{{Check: "gke_request", Detail: m + ": " + conformance.FirstLine(err.Error())}}
	}
	return nil
}
