package gcp

import (
	"fmt"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// Value rules of the System Event and Policy Denied entries (streams.go; sources in streams_doc.go), and the severity
// every stream carries.

const (
	citeComputeAudit = "https://cloud.google.com/compute/docs/audit-logging"
	citeVPCSCAudit   = "https://cloud.google.com/vpc-service-controls/docs/audit-logging"
	citeVPCSCTrouble = "https://cloud.google.com/vpc-service-controls/docs/troubleshooting"
	citeOrgDryRun    = "https://docs.cloud.google.com/organization-policy/test-policies"
)

// vpcscReasons are the violationReason values of the VPC Service Controls troubleshooting page.
var vpcscReasons = []string{"NETWORK_NOT_IN_SAME_SERVICE_PERIMETER", "RESOURCES_NOT_IN_SAME_SERVICE_PERIMETER",
	"NO_MATCHING_ACCESS_LEVEL", "SERVICE_NOT_ALLOWED_FROM_VPC"}

// systemEventMethods are the methods the source writes to the System Event log.
var systemEventMethods = []string{seMigrate, seHostError, seRestart}

// logType is the audit log type of a record's logName: activity, data_access, system_event or policy.
func logType(r *sanity.Rec) string {
	if sm := gcpLogNameRe.FindStringSubmatch(sanity.Str(r.M, "logName")); sm != nil {
		return sm[2]
	}
	return ""
}

func isPolicyLog(r *sanity.Rec) bool { return logType(r) == streamPolicy }

func streamRules() []sanity.Rule {
	return []sanity.Rule{
		{
			ID: "gcp.system_event", Source: Kind, Citation: citeComputeAudit,
			Description: "A System Event entry is a Compute Engine host event (compute.instances.migrateOnHostMaintenance, hostError, automaticRestart) on a gce_instance, by Google's system principal system@google.com, severity INFO, and those methods appear in no other log.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				m := sanity.Str(r.M, "protoPayload.methodName")
				sys := logType(r) == streamSystemEvent
				if !sys {
					if slices.Contains(systemEventMethods, m) {
						return []string{fmt.Sprintf("%s in the %s log, want system_event", m, logType(r))}
					}
					return nil
				}
				var out []string
				if !slices.Contains(systemEventMethods, m) {
					out = append(out, fmt.Sprintf("%s is no System Event method", m))
				}
				if p := sanity.Str(r.M, "protoPayload.authenticationInfo.principalEmail"); p != systemPrincipal {
					out = append(out, fmt.Sprintf("System Event by %q, want %s", p, systemPrincipal))
				}
				if s := sanity.Str(r.M, "severity"); s != "INFO" {
					out = append(out, fmt.Sprintf("System Event severity %s, want INFO", s))
				}
				if t := sanity.Str(r.M, "resource.type"); t != "gce_instance" {
					out = append(out, fmt.Sprintf("System Event on resource.type %q, want gce_instance", t))
				}
				return out
			},
		},
		{
			ID: "gcp.policy_denied", Source: Kind, Citation: citeVPCSCTrouble,
			Description: "A Policy Denied entry is a refused call (status.code 7) on audited_resource. A VPC Service Controls denial has severity ERROR, metadata typed VpcServiceControlAuditMetadata with a documented violationReason, resourceName projects/<project number>, a google.rpc.PreconditionFailure detail of type VPC_SERVICE_CONTROLS whose description is metadata.vpcServiceControlsUniqueId and is named in status.message, and ingress violations on securityPolicyInfo's perimeter (" + citeVPCSCAudit + "). An organization policy dry-run violation has severity WARNING, metadata typed OrgPolicyDryRunAuditMetadata with a constraints/ constraint and dryRunResult DENIED (" + citeOrgDryRun + ").",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if !isPolicyLog(r) {
					return nil
				}
				var out []string
				if c, _ := sanity.Num(r.M, "protoPayload.status.code"); c != "7" {
					out = append(out, fmt.Sprintf("Policy Denied status.code %q, want 7", c))
				}
				if t := sanity.Str(r.M, "resource.type"); t != "audited_resource" {
					out = append(out, fmt.Sprintf("Policy Denied on resource.type %q, want audited_resource", t))
				}
				sev := sanity.Str(r.M, "severity")
				switch typ := sanity.Str(r.M, "protoPayload.metadata.@type"); typ {
				case vpcscType:
					out = append(out, vpcscProblems(x, r, sev)...)
				case orgDryRunType:
					if sev != "WARNING" {
						out = append(out, fmt.Sprintf("dry-run violation severity %s, want WARNING", sev))
					}
					if !strings.HasPrefix(sanity.Str(r.M, "protoPayload.metadata.constraint"), "constraints/") ||
						sanity.Str(r.M, "protoPayload.metadata.dryRunResult") != "DENIED" {
						out = append(out, "dry-run metadata needs a constraints/ constraint and dryRunResult DENIED")
					}
				default:
					out = append(out, fmt.Sprintf("Policy Denied metadata @type %q", typ))
				}
				return out
			},
		},
		{
			ID: "gcp.stream_severity", Source: Kind, Citation: citeLogEntry,
			Description: "severity follows the entry's log and outcome: a successful Admin Activity entry is NOTICE, a Data Access entry INFO, a refused Admin Activity or Data Access call ERROR; System Event and Policy Denied severities are checked by their own rules.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				lt := logType(r)
				if lt != "activity" && lt != "data_access" {
					return nil
				}
				want := map[string]string{"activity": "NOTICE", "data_access": "INFO"}[lt]
				if sanity.Has(r.M, "protoPayload.status.code") {
					want = "ERROR"
				}
				if s := sanity.Str(r.M, "severity"); s != want {
					return []string{fmt.Sprintf("%s entry with severity %s, want %s", lt, s, want)}
				}
				return nil
			},
		},
	}
}

// vpcscProblems checks one VPC Service Controls denial.
func vpcscProblems(x *sanity.Env, r *sanity.Rec, sev string) []string {
	var out []string
	if sev != "ERROR" {
		out = append(out, fmt.Sprintf("VPC Service Controls denial severity %s, want ERROR", sev))
	}
	if v := sanity.Str(r.M, "protoPayload.metadata.violationReason"); !slices.Contains(vpcscReasons, v) {
		out = append(out, fmt.Sprintf("violationReason %q is not a documented reason", v))
	}
	if num, ok := x.World.GCPProjects[gcpProject(r)]; ok {
		if rn := sanity.Str(r.M, "protoPayload.resourceName"); rn != "projects/"+num {
			out = append(out, fmt.Sprintf("resourceName %q, want projects/%s", rn, num))
		}
	}
	uid := sanity.Str(r.M, "protoPayload.metadata.vpcServiceControlsUniqueId")
	if uid == "" || sanity.Str(r.M, "protoPayload.status.details.0.@type") != "type.googleapis.com/google.rpc.PreconditionFailure" ||
		sanity.Str(r.M, "protoPayload.status.details.0.violations.0.type") != vpcscViolType ||
		sanity.Str(r.M, "protoPayload.status.details.0.violations.0.description") != uid ||
		sanity.Str(r.M, "protoPayload.status.message") != vpcscMessage+uid {
		out = append(out, "status is not the documented PreconditionFailure VPC_SERVICE_CONTROLS shape naming metadata.vpcServiceControlsUniqueId")
	}
	p := sanity.Str(r.M, "protoPayload.metadata.securityPolicyInfo.servicePerimeterName")
	if !strings.HasPrefix(p, "accessPolicies/") || !strings.Contains(p, "/servicePerimeters/") {
		out = append(out, fmt.Sprintf("servicePerimeterName %q", p))
	}
	for i, v := range sanity.Arr(r.M, "protoPayload.metadata.ingressViolations") {
		if sanity.Str(v, "servicePerimeter") != p {
			out = append(out, fmt.Sprintf("ingressViolations[%d] names perimeter %q, not %q", i, sanity.Str(v, "servicePerimeter"), p))
		}
	}
	return out
}
