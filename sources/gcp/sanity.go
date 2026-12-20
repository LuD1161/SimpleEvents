package gcp

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

const (
	citeAuditLog    = "https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog"
	citeReqMeta     = "https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog#requestmetadata"
	citeAuditTypes  = "https://cloud.google.com/logging/docs/audit#types"
	citeLogEntry    = "https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry"
	citeServiceAgts = "https://cloud.google.com/iam/docs/service-agents"
	citeSAs         = "https://cloud.google.com/iam/docs/service-account-overview"
	// citeSAKeyLog: IAM's example audit entry for creating a service account key.
	citeSAKeyLog = "https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts"
	// citeResources: monitored resource labels (service_account unique_id "113948692397867021414";
	// gce_firewall_rule firewall_rule_id).
	citeResources = "https://docs.cloud.google.com/logging/docs/api/v2/resource-list"
	// citeFirewall: Firewall.id is "string (uint64 format)".
	citeFirewall = "https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls"
	// citeGCloudUA: gcloud's MakeUserAgentString writes command/<cmd>, the command that ran.
	citeGCloudUA = "https://github.com/twistedpair/google-cloud-sdk/blob/master/google-cloud-sdk/lib/googlecloudsdk/core/transport.py"
)

// gcpMethodResource maps a method (by prefix, longest first) to the resourceName pattern and the monitored
// resource type its audit entries carry. The project part is captured as group 1 when the name has one.
type gcpMethod struct {
	prefix string
	name   *regexp.Regexp
	rtype  string
}

var gcpMethods = []gcpMethod{
	// Cloud Storage: bucket-level methods (objects.list lists a bucket) name the bucket; object methods the object.
	{"storage.objects.list", regexp.MustCompile(`^projects/_/buckets/[a-z0-9][a-z0-9._-]{1,220}$`), "gcs_bucket"},
	{"storage.objects.", regexp.MustCompile(`^projects/_/buckets/[a-z0-9][a-z0-9._-]{1,220}/objects/.+$`), "gcs_bucket"},
	{"storage.", regexp.MustCompile(`^projects/_/buckets/[a-z0-9][a-z0-9._-]{1,220}$`), "gcs_bucket"},
	{"v1.compute.firewalls.list", regexp.MustCompile(`^projects/([^/]+)/global/firewalls$`), "gce_firewall_rule"},
	{"v1.compute.firewalls.", regexp.MustCompile(`^projects/([^/]+)/global/firewalls/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`), "gce_firewall_rule"},
	// VPC networks (network.go): networks and routes are global, subnetworks regional.
	{"v1.compute.networks.", regexp.MustCompile(`^projects/([^/]+)/global/networks/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`), "gce_network"},
	{"v1.compute.subnetworks.", regexp.MustCompile(`^projects/([^/]+)/regions/[a-z]+-[a-z]+[0-9]/subnetworks/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`), "gce_subnetwork"},
	{"v1.compute.routes.", regexp.MustCompile(`^projects/([^/]+)/global/routes/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`), "gce_route"},
	{"v1.compute.instances.list", regexp.MustCompile(`^projects/([^/]+)/zones/[a-z]+-[a-z]+[0-9]-[a-z]/instances$`), "gce_instance"},
	{"v1.compute.instances.", regexp.MustCompile(`^projects/([^/]+)/zones/[a-z]+-[a-z]+[0-9]-[a-z]/instances/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`), "gce_instance"},
	{"google.iam.admin.v1.", regexp.MustCompile(`^projects/([^/]+)/serviceAccounts/[^/]+(/keys/[^/]+)?$`), "service_account"},
	{"google.logging.v2.ConfigServiceV2.", regexp.MustCompile(`^projects/([^/]+)/sinks/[A-Za-z0-9_.-]+$`), "logging_sink"},
	// Workload Identity Federation: the token exchange names the provider (projects/<number>/...: no project id to
	// capture) on resource type audited_resource; GenerateAccessToken names the service account by unique id
	// (https://cloud.google.com/iam/docs/audit-logging/examples-workload-identity).
	{"google.identity.sts.v1.SecurityTokenService.ExchangeToken", regexp.MustCompile(`^projects/[0-9]+/locations/global/workloadIdentityPools/[a-z0-9-]+/providers/[a-z0-9-]+$`), "audited_resource"},
	{"GenerateAccessToken", regexp.MustCompile(`^projects/-/serviceAccounts/[0-9]{21}$`), "service_account"},
	{"GetIamPolicy", regexp.MustCompile(`^projects/([^/]+)$`), "project"},
	// Cloud Run and Cloud Functions (serverless.go). Cloud Functions' SetIamPolicy shares the bare methodName with
	// the project's, so gcpMethodKey prefixes it with its service.
	{fnService + "/" + fnSetIam, fnNameRe, fnRType},
	{"SetIamPolicy", regexp.MustCompile(`^projects/([^/]+)$`), "project"},
	{runPrefix, runNameRe, runRType},
	{fnPrefix, fnNameRe, fnRType},
	// Secret Manager (secretmanager.go).
	{smList, secretProjectRe, secretRType}, {smCreate, secretProjectRe, secretRType},
	{smAdd, secretRe, secretRType}, {smDelete, secretRe, secretRType}, {smSetIam, secretRe, secretRType},
	{smAccess, secretVersionRe, secretRType}, {smDestroy, secretVersionRe, secretRType},
	// The organization policy dry-run violation (streams.go) names the project the policy guards.
	{orgDryRunMethod, regexp.MustCompile(`^projects/([a-z][-a-z0-9]{4,28}[a-z0-9])$`), "audited_resource"},
	// System Event host events (streams.go): the instance, as for the v1.compute.instances methods.
	{"compute.instances.", regexp.MustCompile(`^projects/([^/]+)/zones/[a-z]+-[a-z]+[0-9]-[a-z]/instances/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`), "gce_instance"},
	// GKE (gke.go): node pool methods name a node pool under its cluster; the other ClusterManager methods the cluster.
	{gkeCreateNodePool, gkeNodePoolRe, "gke_nodepool"},
	{gkeDeleteNodePool, gkeNodePoolRe, "gke_nodepool"},
	{gkeSetNodePoolSize, gkeNodePoolRe, "gke_nodepool"},
	{gkeRPC, gkeClusterRe, "gke_cluster"},
	// BigQuery (bigquery.go): datasets and tables on bigquery_dataset, jobs on bigquery_project.
	{bqPrefix + "DatasetService.", bqDatasetRe, bqDatasetRType},
	{bqPrefix + "TableService.", bqTableRe, bqDatasetRType},
	{bqPrefix + "JobService.", bqJobRe, bqProjectRType},
	{bqSetIam, bqPolicyRe, bqDatasetRType},
	// Cloud SQL (cloudsql.go): every method names the instance.
	{"cloudsql.", sqlInstanceRe, sqlRType},
}

// gcpMethodKey is the gcpMethods key of an entry: its methodName, prefixed with its service where two services log
// the same bare methodName (Cloud Functions' SetIamPolicy).
func gcpMethodKey(r *sanity.Rec) string {
	m := sanity.Str(r.M, "protoPayload.methodName")
	if s := sanity.Str(r.M, "protoPayload.serviceName"); s == fnService && m == fnSetIam {
		return s + "/" + m
	}
	return m
}

// Resource names of Cloud Run services and functions (serverless.go): projects/<p>/locations/<region>/services|functions/<id>.
var (
	runNameRe = regexp.MustCompile(`^projects/([^/]+)/locations/[a-z]+-[a-z]+[0-9]/services/[a-z]([-a-z0-9]{0,47}[a-z0-9])?$`)
	fnNameRe  = regexp.MustCompile(`^projects/([^/]+)/locations/[a-z]+-[a-z]+[0-9]/functions/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

func gcpMethodOf(m string) (gcpMethod, bool) {
	for _, g := range gcpMethods {
		if strings.HasPrefix(m, g.prefix) {
			return g, true
		}
	}
	return kmsMethodOf(m) // Cloud KMS methods have short names of their own (kms.go)
}

// gcpMethodFor is gcpMethodOf for an entry of service: Cloud KMS names its SetIamPolicy like the project's, so a
// cloudkms.googleapis.com entry looks in kmsMethods first.
func gcpMethodFor(service, m string) (gcpMethod, bool) {
	if service == kmsService {
		return kmsMethodOf(m)
	}
	return gcpMethodOf(m)
}

func kmsMethodOf(m string) (gcpMethod, bool) {
	for _, g := range kmsMethods {
		if g.prefix == m {
			return g, true
		}
	}
	return gcpMethod{}, false
}

// gcpDataAccess are methods that are no get or list but are logged in the Data Access log: the token exchange
// and short-lived credentials (https://cloud.google.com/iam/docs/audit-logging/examples-workload-identity).
var gcpDataAccess = map[string]bool{"google.identity.sts.v1.SecurityTokenService.ExchangeToken": true, "GenerateAccessToken": true,
	bqInsertJob: true, kmsEncrypt: true, kmsDecrypt: true} // BigQuery jobs (https://cloud.google.com/bigquery/docs/reference/auditlogs) and Cloud KMS Encrypt and Decrypt (https://cloud.google.com/kms/docs/audit-logging) are Data Access

// gcpRead reports whether a method only reads (its entries go to the Data Access log).
func gcpRead(method string) bool {
	if gcpDataAccess[method] {
		return true
	}
	last := method[strings.LastIndexByte(method, '.')+1:]
	l := strings.ToLower(last)
	// access: Secret Manager's AccessSecretVersion is a DATA_READ (https://cloud.google.com/secret-manager/docs/audit-logging).
	return strings.HasPrefix(l, "get") || strings.HasPrefix(l, "list") || strings.HasPrefix(l, "testiampermissions") ||
		strings.HasPrefix(l, "access")
}

var (
	gcpLogNameRe = regexp.MustCompile(`^projects/([^/]+)/logs/cloudaudit\.googleapis\.com%2F(activity|data_access|system_event|policy)$`)
	// Service account and service agent address forms.
	gcpUserSARe   = regexp.MustCompile(`^[a-z]([-a-z0-9]{4,28}[a-z0-9])@([a-z][-a-z0-9]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com$`)
	gcpAgentRe    = regexp.MustCompile(`^service-([0-9]+)@[a-z0-9-]+\.iam\.gserviceaccount\.com$`)
	gcpAPIsSARe   = regexp.MustCompile(`^([0-9]+)@cloudservices\.gserviceaccount\.com$`)
	gcpComputeSA  = regexp.MustCompile(`^([0-9]+)-compute@developer\.gserviceaccount\.com$`)
	gcpCallerSpec = map[string]bool{"private": true, "gce-internal-ip": true}
	gcpUniqueIDRe = regexp.MustCompile(`^[0-9]{21}$`)
	gcpDecimalRe  = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	gcpGCloudRe   = regexp.MustCompile(`(?:^| )gcloud/[^ ]+ command/([^ ]+)`)
)

func gcpProject(r *sanity.Rec) string { return sanity.Str(r.M, "resource.labels.project_id") }

// GCPRules are the Cloud Audit Logs value rules.
func init() { sanity.Register(Kind, GCPRules) }

func GCPRules() []sanity.Rule {
	return append([]sanity.Rule{
		{
			ID: "gcp.resource_name_method", Source: Kind, Citation: citeAuditLog,
			Description: "protoPayload.resourceName has the form of the resource or collection the method acts on (AuditLog.resourceName: a list names the collection, so objects.list names the bucket; a bucket for bucket methods and objects.list, an object for object reads, projects/<p>/global/firewalls/<name>, projects/<p>/zones/<zone>/instances[/<name>], projects/<p>/serviceAccounts/<email>, projects/<p>/sinks/<name>, projects/<p>), and resource.type is that resource's monitored-resource type.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				m, rn := sanity.Str(r.M, "protoPayload.methodName"), sanity.Str(r.M, "protoPayload.resourceName")
				if isPolicyLog(r) {
					return nil // a Policy Denied entry names the project the policy guards: gcp.policy_denied
				}
				g, ok := gcpMethodFor(sanity.Str(r.M, "protoPayload.serviceName"), gcpMethodKey(r))
				if !ok {
					return []string{fmt.Sprintf("method %q has no known resource form", m)}
				}
				var out []string
				if !g.name.MatchString(rn) {
					out = append(out, fmt.Sprintf("%s on resourceName %q, want %s", m, rn, g.name))
				}
				if t := sanity.Str(r.M, "resource.type"); t != g.rtype {
					out = append(out, fmt.Sprintf("%s with resource.type %q, want %q", m, t, g.rtype))
				}
				return out
			},
		},
		{
			ID: "gcp.project_consistency", Source: Kind, Citation: citeAuditLog,
			Description: "resource.labels.project_id is a configured project; the project in resourceName (when not _ or -) and in logName is that project; service agent addresses carry that project's number and user-managed service accounts a configured project id.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				p := gcpProject(r)
				num, ok := x.World.GCPProjects[p]
				if !ok {
					return []string{fmt.Sprintf("resource.labels.project_id %q is not a configured project", p)}
				}
				var out []string
				if g, ok := gcpMethodFor(sanity.Str(r.M, "protoPayload.serviceName"), gcpMethodKey(r)); ok {
					if sm := g.name.FindStringSubmatch(sanity.Str(r.M, "protoPayload.resourceName")); len(sm) > 1 && sm[1] != "_" && sm[1] != "-" && sm[1] != p {
						out = append(out, fmt.Sprintf("resourceName names project %s but project_id is %s", sm[1], p))
					}
				}
				if sm := gcpLogNameRe.FindStringSubmatch(sanity.Str(r.M, "logName")); sm != nil && sm[1] != p {
					out = append(out, fmt.Sprintf("logName in project %s but project_id is %s", sm[1], p))
				}
				e := sanity.Str(r.M, "protoPayload.authenticationInfo.principalEmail")
				for _, re := range []*regexp.Regexp{gcpAgentRe, gcpAPIsSARe, gcpComputeSA} {
					if sm := re.FindStringSubmatch(e); sm != nil && sm[1] != num {
						out = append(out, fmt.Sprintf("service agent %s carries project number %s, but %s is number %s", e, sm[1], p, num))
					}
				}
				if sm := gcpUserSARe.FindStringSubmatch(e); sm != nil && !gcpAgentRe.MatchString(e) {
					if _, ok := x.World.GCPProjects[sm[2]]; !ok {
						out = append(out, fmt.Sprintf("service account %s belongs to unconfigured project %s", e, sm[2]))
					}
				}
				return out
			},
		},
		{
			ID: "gcp.principal_email", Source: Kind, Citation: citeServiceAgts,
			Description: "authenticationInfo.principalEmail is a user address (user@domain), a user-managed service account (<name>@<project-id>.iam.gserviceaccount.com) or a Google service agent (service-<number>@<agent>.iam.gserviceaccount.com, <number>@cloudservices.gserviceaccount.com, <number>-compute@developer.gserviceaccount.com).",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				e := sanity.Str(r.M, "protoPayload.authenticationInfo.principalEmail")
				if e == "" {
					return nil // anonymous or redacted callers carry no address
				}
				if err := sanity.ValidEmail(e); err != nil {
					return []string{err.Error()}
				}
				_, d, _ := strings.Cut(e, "@")
				if strings.HasSuffix(d, "gserviceaccount.com") {
					for _, re := range []*regexp.Regexp{gcpUserSARe, gcpAgentRe, gcpAPIsSARe, gcpComputeSA} {
						if re.MatchString(e) {
							return nil
						}
					}
					return []string{fmt.Sprintf("%s is under gserviceaccount.com but is no documented service account form", e)}
				}
				return nil
			},
		},
		{
			ID: "gcp.insert_id_unique", Source: Kind, Citation: citeLogEntry,
			Description: "insertId is present and unique in the run (re-deliveries excepted): Logging uses it to drop duplicates.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "insertId") == "" {
					return []string{"no insertId"}
				}
				return nil
			},
			Run: func(x *sanity.Env, rs []*sanity.Rec) []sanity.Violation {
				return sanity.UniqueBy("gcp.insert_id_unique", rs, func(r *sanity.Rec) string { return sanity.Str(r.M, "insertId") })
			},
		},
		{
			ID: "gcp.log_name_type", Source: Kind, Citation: citeAuditTypes,
			Description: "logName is projects/<p>/logs/cloudaudit.googleapis.com%2F<activity|data_access|system_event|policy>, and a read method (get/list) is in data_access while a change is in activity.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ln := sanity.Str(r.M, "logName")
				sm := gcpLogNameRe.FindStringSubmatch(ln)
				if sm == nil {
					return []string{fmt.Sprintf("logName %q is not a Cloud Audit Logs name", ln)}
				}
				m := sanity.Str(r.M, "protoPayload.methodName")
				want := "activity"
				if gcpRead(m) || sqlDataWrite[m] { // Cloud SQL users: DATA_WRITE (cloudsql.go)
					want = "data_access"
				}
				if sm[2] != want && sm[2] != "system_event" && sm[2] != "policy" {
					return []string{fmt.Sprintf("%s in the %s log, want %s", m, sm[2], want)}
				}
				return nil
			},
		},
		{
			ID: "gcp.timestamp", Source: Kind, Citation: citeLogEntry,
			Description: "timestamp and receiveTimestamp are RFC 3339 UTC, receiveTimestamp is not before timestamp, and timestamp is the event's own time.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				t, err := sanity.RFC3339UTC(sanity.Str(r.M, "timestamp"), -1)
				if err != nil {
					return []string{"timestamp: " + err.Error()}
				}
				var out []string
				if rt, err := sanity.RFC3339UTC(sanity.Str(r.M, "receiveTimestamp"), -1); err != nil {
					out = append(out, "receiveTimestamp: "+err.Error())
				} else if rt < t {
					out = append(out, "receiveTimestamp is before timestamp")
				}
				if !sanity.Near(t, r.Ev.TS, 0.001) {
					out = append(out, fmt.Sprintf("timestamp %s is not the event time %.6f", sanity.Str(r.M, "timestamp"), r.Ev.TS))
				}
				return out
			},
		},
		{
			ID: "gcp.sa_key_create", Source: Kind, Citation: citeSAKeyLog,
			Description: "CreateServiceAccountKey has the documented shape: resourceName projects/-/serviceAccounts/<unique id> with that id in resource.labels.unique_id, a request typed google.iam.admin.v1.CreateServiceAccountKeyRequest naming projects/-/serviceAccounts/<email>, and a response typed google.iam.admin.v1.ServiceAccountKey.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "protoPayload.methodName") != "google.iam.admin.v1.CreateServiceAccountKey" {
					return nil
				}
				var out []string
				uid := sanity.Str(r.M, "resource.labels.unique_id")
				if rn := sanity.Str(r.M, "protoPayload.resourceName"); rn != "projects/-/serviceAccounts/"+uid || !gcpUniqueIDRe.MatchString(uid) {
					out = append(out, fmt.Sprintf("resourceName %q is not projects/-/serviceAccounts/<unique_id %q>", rn, uid))
				}
				if t := sanity.Str(r.M, "protoPayload.request.@type"); t != "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest" {
					out = append(out, fmt.Sprintf("request @type %q", t))
				}
				if n, e := sanity.Str(r.M, "protoPayload.request.name"), sanity.Str(r.M, "resource.labels.email_id"); n != "projects/-/serviceAccounts/"+e {
					out = append(out, fmt.Sprintf("request name %q is not projects/-/serviceAccounts/%s", n, e))
				}
				if sanity.Has(r.M, "protoPayload.response") {
					if t := sanity.Str(r.M, "protoPayload.response.@type"); t != "type.googleapis.com/google.iam.admin.v1.ServiceAccountKey" {
						out = append(out, fmt.Sprintf("response @type %q", t))
					}
				}
				return out
			},
		},
		{
			ID: "gcp.resource_ids", Source: Kind, Citation: citeResources,
			Description: "Numeric resource ids are numeric: a service_account's unique_id is 21 digits (documented example 113948692397867021414), and a gce_firewall_rule's firewall_rule_id is the rule's uint64 id in decimal (Firewall.id, " + citeFirewall + "), and so are gce_network network_id, gce_subnetwork subnetwork_id and gce_route route_id (Network.id, Subnetwork.id, Route.id); a gce_subnetwork's subnetwork_name and location are the name and region in resourceName.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				var out []string
				switch sanity.Str(r.M, "resource.type") {
				case "service_account":
					if u := sanity.Str(r.M, "resource.labels.unique_id"); !gcpUniqueIDRe.MatchString(u) {
						out = append(out, fmt.Sprintf("unique_id %q is not 21 digits", u))
					}
				case "gce_firewall_rule":
					if id := sanity.Str(r.M, "resource.labels.firewall_rule_id"); sanity.Has(r.M, "resource.labels.firewall_rule_id") && !gcpDecimalRe.MatchString(id) {
						out = append(out, fmt.Sprintf("firewall_rule_id %q is not a decimal uint64", id))
					}
				default:
					out = append(out, netResourceIDs(r)...) // VPC networks (network_sanity.go)
				}
				return out
			},
		},
		{
			ID: "gcp.gcloud_command", Source: Kind, Citation: citeGCloudUA,
			Description: "A gcloud user agent's command/<cmd> is the command that calls the entry's method (gcp.gcloud_commands), not one fixed command for every call.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				sm := gcpGCloudRe.FindStringSubmatch(sanity.Str(r.M, "protoPayload.requestMetadata.callerSuppliedUserAgent"))
				if sm == nil || x.World == nil || x.World.GCP == nil {
					return nil
				}
				m := sanity.Str(r.M, "protoPayload.methodName")
				for _, c := range x.World.GCP.GCloudCommands {
					if c.Method == m {
						if c.Command != sm[1] {
							return []string{fmt.Sprintf("%s from gcloud command %s, want %s", m, sm[1], c.Command)}
						}
						return nil
					}
				}
				return []string{fmt.Sprintf("%s from gcloud command %s, but gcp.gcloud_commands names no command for it", m, sm[1])}
			},
		},
		{
			ID: "gcp.audited_resource_labels", Source: Kind, Citation: citeResources,
			Description: "An entry on the monitored resource audited_resource carries the labels that resource documents, project_id, service and method, and service and method name the entry's own protoPayload.serviceName and methodName.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				if sanity.Str(r.M, "resource.type") != "audited_resource" {
					return nil
				}
				var out []string
				for _, k := range []struct{ label, field string }{{"service", "serviceName"}, {"method", "methodName"}} {
					if l, f := sanity.Str(r.M, "resource.labels."+k.label), sanity.Str(r.M, "protoPayload."+k.field); l != f {
						out = append(out, fmt.Sprintf("resource.labels.%s %q is not protoPayload.%s %q", k.label, l, k.field, f))
					}
				}
				return out
			},
		},
		{
			ID: "gcp.caller_ip", Source: Kind, Citation: citeReqMeta,
			Description: "requestMetadata.callerIp is an IP address, or one of the documented redactions: private (Google-internal calls) and gce-internal-ip.",
			Event: func(x *sanity.Env, r *sanity.Rec) []string {
				ip := sanity.Str(r.M, "protoPayload.requestMetadata.callerIp")
				if ip == "" || gcpCallerSpec[ip] {
					return nil
				}
				if _, err := netip.ParseAddr(ip); err != nil {
					return []string{fmt.Sprintf("callerIp %q is neither an IP nor a documented redaction", ip)}
				}
				return nil
			},
		},
	}, slices.Concat(netRules(), gkeRules(), streamRules(), bqRules(), sqlRules(), kmsRules())...) // VPC networks (network_sanity.go); GKE (gke_catalog.go); System Event and Policy Denied (streams_sanity.go); BigQuery (bigquery_sanity.go); Cloud SQL (cloudsql_sanity.go); Cloud KMS (kms.go)
}
