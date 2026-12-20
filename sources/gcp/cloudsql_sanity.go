package gcp

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	// citeSQLSample: Google's sample Cloud SQL audit entry (resource cloudsql_database, database_id
	// "<project>:<instance>", resourceName projects/<p>/instances/<i>).
	citeSQLSample = "https://cloud.google.com/chronicle/docs/ingestion/default-parsers/gcp-cloudsql"
	// citeSQLInstances: IpConfiguration.authorizedNetworks[] of AclEntry {value, name, kind "sql#aclEntry"}.
	citeSQLInstances = "https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances"
)

// sqlInstanceRe is the resourceName of every Cloud SQL entry: the instance.
var sqlInstanceRe = regexp.MustCompile(`^projects/([^/]+)/instances/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)

// sqlRules are the value rules of Cloud SQL entries.
func sqlRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "gcp.cloudsql_resource", Source: Kind, Citation: citeSQLSample,
			Description: "A cloudsql_database entry's database_id is <project_id>:<instance>, the instance its resourceName names, its region label is set, and its request names the same project and instance.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "resource.type") != sqlRType {
					return nil
				}
				rn := sanity.Str(r.M, "protoPayload.resourceName")
				inst := rn[strings.LastIndexByte(rn, '/')+1:]
				p := sanity.Str(r.M, "resource.labels.project_id")
				var out []string
				if id := sanity.Str(r.M, "resource.labels.database_id"); id != p+":"+inst {
					out = append(out, fmt.Sprintf("database_id %q, want %q", id, p+":"+inst))
				}
				if sanity.Str(r.M, "resource.labels.region") == "" {
					out = append(out, "no region label")
				}
				if sanity.Str(r.M, "protoPayload.request.project") != p || sanity.Str(r.M, "protoPayload.request.instance") != inst {
					out = append(out, "request names another project or instance")
				}
				return out
			},
		},
		{
			ID: "gcp.cloudsql_authorized_networks", Source: Kind, Citation: citeSQLInstances,
			Description: "Each authorized network in a Cloud SQL request is an AclEntry of kind sql#aclEntry whose value is an IPv4 prefix in CIDR notation.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				nets, ok := sanity.Get(r.M, "protoPayload.request.body.settings.ipConfiguration.authorizedNetworks").([]any)
				if !ok {
					return nil
				}
				var out []string
				for _, n := range nets {
					m, _ := n.(map[string]any)
					if m["kind"] != sqlAclKind {
						out = append(out, fmt.Sprintf("authorized network kind %v", m["kind"]))
					}
					v, _ := m["value"].(string)
					if p, err := netip.ParsePrefix(v); err != nil || p.Masked() != p {
						out = append(out, fmt.Sprintf("authorized network value %q is not a CIDR prefix", v))
					}
				}
				return out
			},
		},
	}
}
