// Package gcp generates GCP Cloud Audit Logs: a LogEntry whose protoPayload is a google.cloud.audit.AuditLog,
// built with Google's own proto types and marshalled with protojson, the form Cloud Logging exports.
package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	attributepb "google.golang.org/genproto/googleapis/rpc/context/attribute_context"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"

	iampb "google.golang.org/genproto/googleapis/iam/v1" //nolint:staticcheck // google.iam.v1.logging.AuditData (the wire shape real audit logs carry) has no non-deprecated Go home; its PolicyDelta field types this package
	iamlogpb "google.golang.org/genproto/googleapis/iam/v1/logging"

	logpb "cloud.google.com/go/logging/apiv2/loggingpb"
	monrespb "google.golang.org/genproto/googleapis/api/monitoredres"
	ltype "google.golang.org/genproto/googleapis/logging/type"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

// Kind is the event source id carried in records and labels.
const Kind = "gcp.audit"

// prod and staging are the fictional project ids of envs prod and staging.
func prod(c *sdk.Ctx) string    { return c.World.GCPProd }
func staging(c *sdk.Ctx) string { return c.World.GCPStaging }

// Available: the source needs the gcp section of the configuration.
func (source) Available(w *sdk.World) bool { return w.HasGCP }

// GCloudUA is the user agent gcloud sends for command cmd (gcp.gcloud_commands maps a method to its command). The
// layout follows gcloud's own MakeUserAgentString (googlecloudsdk/core/transport.py): "gcloud/<version>
// command/<cmd> invocation-id/<id> environment/<env>", behind the google-cloud-sdk product token.
func GCloudUA(cmd string) string {
	return "google-cloud-sdk gcloud/498.0.0 command/" + cmd + " invocation-id/0 environment/None"
}

var (
	TerraformUA = "Terraform/1.9.8 (+https://www.terraform.io) Terraform-Plugin-SDK/2.33.0 terraform-provider-google/6.8.0"
	ConsoleUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36,gzip(gfe),gzip(gfe)"
)

// protoJSON is the one marshaller: protojson names and enum strings are the ground truth for  (GCP part).
var protoJSON = protojson.MarshalOptions{}

type actor struct {
	kind        string // user | ci | service | platform
	auth        *auditpb.AuthenticationInfo
	ip, ua      string
	attribution sdk.Attribution
	console     bool
	gcloud      bool // a person on gcloud: the user agent names the command for the method (gcloudCommand)
}

type source struct{}

func init() { sdk.Register(source{}) }

func (source) Name() string { return "gcp" }
func (source) Kind() string { return Kind }

// ---------------------------------------------------------------- actors

// userActor is a person calling from a fresh address: what scenarios use. Baseline traffic uses baselineUser.
func userActor(c *sdk.Ctx, p sdk.Person, console bool) actor {
	return personActor(p, console, c.IPIn(c.World.Net.People))
}

// baselineUser is a person's everyday gcloud caller, from their address of the day (sdk.HomeIP).
func baselineUser(c *sdk.Ctx, ts float64, p sdk.Person) actor {
	return personActor(p, false, sdk.HomeIP(c, p, ts))
}

func personActor(p sdk.Person, console bool, ip string) actor {
	ua := ""
	if console {
		ua = ConsoleUA
	}
	return actor{"user", &auditpb.AuthenticationInfo{PrincipalEmail: p.Email()}, ip, ua,
		sdk.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}, console, !console}
}

// gcloudMethods are the methods a person calls from gcloud; gcp.gcloud_commands must give each its command.
var gcloudMethods = append([]string{
	"storage.objects.get", "storage.objects.list", "v1.compute.instances.list", "google.iam.admin.v1.GetServiceAccount",
	"GetIamPolicy", "storage.buckets.update", "v1.compute.firewalls.patch", "v1.compute.instances.setLabels",
	"google.iam.admin.v1.PatchServiceAccount", "google.logging.v2.ConfigServiceV2.UpdateSink",
	"google.logging.v2.ConfigServiceV2.CreateSink", "google.logging.v2.ConfigServiceV2.DeleteSink",
	"google.iam.admin.v1.CreateServiceAccountKey", "SetIamPolicy",
	// VPC networks (network.go)
	"v1.compute.networks.addPeering", "v1.compute.networks.removePeering", "v1.compute.subnetworks.patch",
}, secretGCloudMethods...)

// gcloudCommand is the gcloud command behind method, from gcp.gcloud_commands (validated to cover gcloudMethods).
func gcloudCommand(c *sdk.Ctx, method string) string {
	m, ok := c.Sessions["gcp.gcloud"].(map[string]string)
	if !ok {
		m = map[string]string{}
		for _, x := range c.World.GCP.GCloudCommands {
			m[x.Method] = x.Command
		}
		c.Sessions["gcp.gcloud"] = m
	}
	cmd, ok := m[method]
	if !ok {
		panic("gcp: gcp.gcloud_commands has no command for " + method)
	}
	return cmd
}

// saUniqueID is a service account's unique id: 21 decimal digits, the form of the documented example
// ("113948692397867021414", monitored resource service_account, label unique_id). Stable per account.
func saUniqueID(c *sdk.Ctx, sa sdk.Resource) string {
	return fmt.Sprintf("1%020d", c.Stable("gcp-sa-unique-id", sa.Account, sa.Name))
}

// firewallID is a firewall rule's id, a uint64 the server assigns (Firewall.id, "string (uint64 format)"), in
// decimal. key names the rule, so every write to one rule carries the same id.
func firewallID(c *sdk.Ctx, key string) string {
	return fmt.Sprint(1_000_000_000_000_000_000 + c.Stable("gcp-firewall-id", key)%8_000_000_000_000_000_000)
}

// ciActor is Terraform in GitHub Actions, impersonating a service account through Workload Identity Federation.
func ciActor(c *sdk.Ctx, project string, repo *sdk.CIRepo) actor {
	if repo == nil {
		r := sdk.Pick(c, c.World.CIRepos)
		repo = &r
	}
	subject := wifPrincipal(c, project, *repo)
	email := deploySA(project).Name
	return actor{"ci",
		&auditpb.AuthenticationInfo{PrincipalEmail: email, ServiceAccountDelegationInfo: []*auditpb.ServiceAccountDelegationInfo{
			{PrincipalSubject: subject}}},
		c.IPIn(c.World.Net.CI), TerraformUA,
		sdk.Attribution{Kind: "repo", Value: repo.Repo + "@" + repo.Ref, Confidence: "high"}, false, false}
}

func serviceAgent(c *sdk.Ctx, project string) actor {
	num := c.World.GCPProjects[project]
	email := sdk.Pick(c, []string{
		"service-" + num + "@compute-system.iam.gserviceaccount.com",
		num + "@cloudservices.gserviceaccount.com",
		"service-" + num + "@gcp-sa-logging.iam.gserviceaccount.com"})
	return actor{"service", &auditpb.AuthenticationInfo{PrincipalEmail: email}, "private", "google-api-go-client/0.5",
		sdk.Attribution{Kind: "gcp_service", Value: email, Confidence: "high"}, false, false}
}

func platformActor(c *sdk.Ctx, project string) actor {
	email := "remediation-bot@" + project + ".iam.gserviceaccount.com"
	return actor{"platform", &auditpb.AuthenticationInfo{PrincipalEmail: email}, c.IPIn(c.World.Net.Platform), "remediation-bot/0.1",
		sdk.Attribution{Kind: "platform", Value: email, Confidence: "high"}, false, false}
}

// ---------------------------------------------------------------- record assembly

// mustAny wraps a message in an Any or panics: our own types, so a failure is a build error.
func mustAny(m proto.Message) *anypb.Any {
	a, err := anypb.New(m)
	if err != nil {
		panic("gcp: any " + err.Error())
	}
	return a
}

// payloadJSON marshals the AuditLog through the vendor's marshaller, wrapped in an Any so protojson writes
// the "@type" that real protoPayload values carry. Returns json.RawMessage: plain JSON for the sinks.
// json.Compact removes protobuf-go's deliberate, per-binary random whitespace (detrand), so the bytes
// depend only on the message, not on which binary produced them.
func payloadJSON(a *auditpb.AuditLog) json.RawMessage {
	raw, err := protoJSON.Marshal(mustAny(a))
	if err != nil {
		panic("gcp: protojson " + err.Error())
	}
	return compact(raw)
}

// compact returns whitespace-free JSON bytes.
func compact(raw []byte) json.RawMessage {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		panic("gcp: compact " + err.Error())
	}
	return buf.Bytes()
}

// repayloadJSON patches a marshalled payload after Retime: decode with protojson, change, re-marshal.
func repayloadJSON(raw json.RawMessage, ts float64) json.RawMessage {
	var anyMsg anypb.Any
	if err := (protojson.UnmarshalOptions{}).Unmarshal(raw, &anyMsg); err != nil {
		panic("gcp: protojson unmarshal " + err.Error())
	}
	msg, err := anyMsg.UnmarshalNew()
	if err != nil {
		panic("gcp: any " + err.Error())
	}
	a := msg.(*auditpb.AuditLog)
	a.RequestMetadata.RequestAttributes.Time = timestamppb.New(sdk.FromEpoch(ts))
	return payloadJSON(a)
}

// protoTS formats an epoch the way protojson formats a Timestamp: RFC 3339 with nanos trimmed to 0/3/6/9
// digits. protojson emits a JSON string literal (quotes included), so the quotes come off; storing the raw
// bytes as a Go string would double-encode them the next time the record is marshaled. The content of the
// literal is an RFC 3339 timestamp and never contains a quote of its own.
func protoTS(ts float64) string {
	b := compact(mustTSTS(ts))
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		panic("gcp: protojson timestamp " + string(b))
	}
	return string(b[1 : len(b)-1])
}

func mustTSTS(ts float64) []byte {
	raw, err := protoJSON.Marshal(timestamppb.New(sdk.FromEpoch(ts)))
	if err != nil {
		panic("gcp: protojson " + err.Error())
	}
	return raw
}

// entryRecord marshals the whole LogEntry with protojson (every top-level JSON name comes from Google's
// own types) and returns it as plain JSON values (map/slice/scalar) the sinks can encode.
func entryRecord(e *logpb.LogEntry) map[string]any {
	raw, err := protoJSON.Marshal(e)
	if err != nil {
		panic("gcp: protojson " + err.Error())
	}
	raw = compact(raw)
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		panic("gcp: json " + err.Error())
	}
	return rec
}

// ev builds one Cloud Audit Log record. serviceData (IAM policy deltas) and request/response go through
// their vendor types or a Struct; the JSON names come from protojson, never from us.
func ev(c *sdk.Ctx, ts float64, a actor, project, service, method, resourceName, rtype string,
	rlabels map[string]string, permission string, write bool, managed bool,
	request, response *structpb.Struct, serviceData proto.Message, denied bool,
	scenario, incident string, detections []string) sdk.Ev {
	return emit(c, ts, a, call{project: project, service: service, method: method, resourceName: resourceName,
		rtype: rtype, labels: rlabels, permission: permission, write: write, managed: managed, request: request,
		response: response, serviceData: serviceData, denied: denied, scenario: scenario, incident: incident,
		detections: detections})
}

// call is everything one audit log entry says besides its actor and time. Fields left zero are left out of the
// record, as Cloud Logging leaves out empty fields.
type call struct {
	project, service, method, resourceName, rtype string
	labels                                        map[string]string // resource.labels besides project_id
	permission                                    string
	// authz replaces the one authorizationInfo entry built from resourceName and permission (STS writes a
	// sts.identityProviders.checkLogging entry instead).
	authz       []*auditpb.AuthorizationInfo
	write       bool // a change: the Admin Activity log. Otherwise the Data Access log.
	managed     bool // the resource is in Terraform state
	denied      bool
	request     *structpb.Struct
	response    *structpb.Struct
	metadata    *structpb.Struct // AuditLog.metadata, the successor of serviceData
	serviceData proto.Message
	// dataWrite: a change whose permission is DATA_WRITE, logged in the Data Access log (Cloud SQL users).
	dataWrite bool
	// scenario, incident, story and person label the entry; detections are kept only on a successful write.
	scenario, incident, story, person string
	detections                        []string
	// System Event and Policy Denied entries (streams.go): stream names the log when it is neither activity nor
	// data_access, severity and status replace the ones emit derives, and neither stream is a change.
	stream   string
	severity ltype.LogSeverity
	status   *statuspb.Status
}

// emit builds one Cloud Audit Log record from a and x.
func emit(c *sdk.Ctx, ts float64, a actor, x call) sdk.Ev {
	ua := a.ua
	if a.gcloud {
		ua = GCloudUA(gcloudCommand(c, x.method))
	}
	log := "activity"
	if !x.write || x.dataWrite {
		log = "data_access"
	}
	if x.stream != "" {
		log = x.stream
	}
	al := &auditpb.AuditLog{
		Status:             &statuspb.Status{},
		AuthenticationInfo: a.auth,
		RequestMetadata: &auditpb.RequestMetadata{
			CallerIp:                a.ip,
			CallerSuppliedUserAgent: ua,
			RequestAttributes:       &attributepb.AttributeContext_Request{Time: timestamppb.New(sdk.FromEpoch(ts)), Auth: &attributepb.AttributeContext_Auth{}},
			DestinationAttributes:   &attributepb.AttributeContext_Peer{},
		},
		ServiceName:  x.service,
		MethodName:   x.method,
		Request:      x.request,
		Response:     x.response,
		Metadata:     x.metadata,
		ResourceName: x.resourceName,
	}
	if x.denied {
		al.Status = &statuspb.Status{Code: 7, Message: "PERMISSION_DENIED"}
		al.Response = nil
	}
	if x.status != nil {
		al.Status = x.status
	}
	al.AuthorizationInfo = x.authz
	if al.AuthorizationInfo == nil {
		al.AuthorizationInfo = []*auditpb.AuthorizationInfo{
			{Resource: x.resourceName, Permission: x.permission, Granted: !x.denied,
				ResourceAttributes: &attributepb.AttributeContext_Resource{}}}
	}
	if x.serviceData != nil {
		al.ServiceData = mustAny(x.serviceData) //nolint:staticcheck // real audit logs carry serviceData (the deprecated field); we emit what real records carry
	}

	insert := c.Hex(12)
	labels := map[string]string{"project_id": x.project}
	for k, v := range x.labels {
		labels[k] = v
	}
	sev := ltype.LogSeverity_INFO
	if x.write && !x.dataWrite { // a Data Access entry is INFO, a DATA_WRITE change too (Cloud SQL users)
		sev = ltype.LogSeverity_NOTICE
	}
	if x.denied {
		sev = ltype.LogSeverity_ERROR
	}
	if x.severity != ltype.LogSeverity_DEFAULT {
		sev = x.severity
	}
	region := "global"
	for _, k := range []string{"zone", "location", "region"} { // region: cloud_function (serverless.go)
		if v, ok := x.labels[k]; ok && region == "global" {
			region = v
		}
	}
	// The entry is marshalled without its payload: protoPayload is set from payloadJSON below, so packing the
	// AuditLog into the entry as well would marshal it twice for the same bytes.
	entry := &logpb.LogEntry{
		InsertId:         insert,
		Resource:         &monrespb.MonitoredResource{Type: x.rtype, Labels: labels},
		Timestamp:        timestamppb.New(sdk.FromEpoch(ts)),
		Severity:         sev,
		LogName:          "projects/" + x.project + "/logs/cloudaudit.googleapis.com%2F" + log,
		ReceiveTimestamp: timestamppb.New(sdk.FromEpoch(ts + cadence.Gap(c, c.World.GCP.Baseline.ReceiveLagSeconds))),
	}
	rec := entryRecord(entry)
	rec["protoPayload"] = payloadJSON(al) // keep the payload as RawMessage so Retime re-marshals it typed

	isWrite := x.write && !x.denied && x.stream == "" // System Event and Policy Denied entries are no change (streams.go)
	dets := x.detections
	if !isWrite {
		dets = nil
	}
	lab := sdk.NewLabel(x.project+"/"+insert, Kind, sdk.LabelOpts{
		Scenario: x.scenario, Incident: x.incident, Story: x.story, Person: x.person, Write: isWrite, Attribution: a.attribution,
		Managed: x.managed, CI: a.kind == "ci", Console: a.console, Platform: a.kind == "platform",
		Detections: dets})
	e := sdk.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: x.project, Region: region,
		Log: "cloudaudit.googleapis.com%2F" + log}
	if isWrite {
		e.Changes = truthChanges(c, a, x)
	}
	return e
}

// change builds the write record for one managed/unmanaged resource, per resource kind.
func change(c *sdk.Ctx, ts float64, a actor, r sdk.Resource, scenario, incident string) sdk.Ev {
	if e, ok := netWrite(c, ts, a, r, scenario, incident); ok { // VPC networks (network.go)
		return e
	}
	p := r.Account
	managed := r.Managed
	switch r.Kind {
	case "google_storage_bucket":
		req := mustStruct(map[string]any{"labels": map[string]any{"cost-center": c.Hex(3)}})
		return ev(c, ts, a, p, "storage.googleapis.com", "storage.buckets.update", r.ARN, "gcs_bucket",
			map[string]string{"bucket_name": r.Name, "location": "us"}, "storage.buckets.update", true, managed,
			req, nil, nil, false, scenario, incident, nil)
	case "google_compute_firewall":
		req := mustStruct(map[string]any{"sourceRanges": []any{"10.0.0.0/8"}})
		return ev(c, ts, a, p, "compute.googleapis.com", "v1.compute.firewalls.patch", r.ARN, "gce_firewall_rule",
			map[string]string{"firewall_rule_id": firewallID(c, r.Account+"|"+r.ARN)}, "compute.firewalls.update", true, managed,
			req, nil, nil, false, scenario, incident, nil)
	case "google_compute_instance":
		zone := r.Region
		req := mustStruct(map[string]any{"labels": []any{
			map[string]any{"key": "owner", "value": "platform"}}})
		return ev(c, ts, a, p, "compute.googleapis.com", "v1.compute.instances.setLabels", r.ARN, "gce_instance",
			map[string]string{"zone": zone, "instance_id": r.Extra["instance_id"]}, "compute.instances.setLabels",
			true, managed, req, nil, nil, false, scenario, incident, nil)
	case "google_service_account":
		req := mustStruct(map[string]any{"service_account": map[string]any{"description": "managed by terraform"}})
		return ev(c, ts, a, p, "iam.googleapis.com", "google.iam.admin.v1.PatchServiceAccount", r.ARN,
			"service_account", map[string]string{"email_id": r.Name, "unique_id": saUniqueID(c, r)},
			"iam.serviceAccounts.update", true, managed, req, nil, nil, false, scenario, incident, nil)
	case gkeClusterKind, gkeNodePoolKind:
		return gkeStateful(c, ts, a, r, scenario, incident)
	case sqlKind: // Cloud SQL (cloudsql.go)
		return sqlWrite(c, ts, a, r, scenario, incident)
	default: // google_logging_project_sink
		return ev(c, ts, a, p, "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.UpdateSink", r.ARN,
			"logging_sink", map[string]string{"name": r.Name}, "logging.sinks.update", true, managed,
			nil, nil, nil, false, scenario, incident, nil)
	}
}

func mustStruct(m map[string]any) *structpb.Struct {
	s, err := structpb.NewStruct(m)
	if err != nil {
		panic("gcp: struct " + err.Error())
	}
	return s
}

// ---------------------------------------------------------------- baseline

type read struct{ service, method, permission, rtype string }

// reads is the catalog of baseline reads: what each method touches. How often each is made is gcp.baseline.reads
// in the configuration.
var reads = []read{
	{"storage.googleapis.com", "storage.objects.get", "storage.objects.get", "gcs_bucket"},
	{"storage.googleapis.com", "storage.objects.list", "storage.objects.list", "gcs_bucket"},
	{"compute.googleapis.com", "v1.compute.instances.list", "compute.instances.list", "gce_instance"},
	{"iam.googleapis.com", "google.iam.admin.v1.GetServiceAccount", "iam.serviceAccounts.get", "service_account"},
	{"cloudresourcemanager.googleapis.com", "GetIamPolicy", "resourcemanager.projects.getIamPolicy", "project"},
	secretRead, // Secret Manager (secretmanager.go)
	bqRead,     // BigQuery (bigquery.go)
}

// Baseline is one everyday audit log entry, shaped by gcp.baseline in the configuration. A planned change (a
// deploy step or a hand-made change, see changes.go) takes the slot when one is due; otherwise it is a read.
func (source) Baseline(c *sdk.Ctx, ts float64) sdk.Ev {
	if e, ok := queue(c).Next(c, ts); ok {
		return e
	}
	b := c.World.GCPBaseline
	project := prod(c)
	if c.Float() >= b.ProdShare {
		project = staging(c)
	}
	var a actor
	switch sdk.Choose(c, b.Readers.ServiceAgents, b.Readers.People, b.Readers.CI) {
	case 0:
		a = serviceAgent(c, project)
	case 1:
		a = baselineUser(c, ts, sdk.PersonAt(c, ts))
	default:
		a = ciActor(c, project, nil)
	}
	r := pickRead(c)
	if r == secretRead {
		return secretBaselineRead(c, ts, project)
	}
	if r == bqRead {
		return bqBaselineJob(c, ts, project) // BigQuery (bigquery.go)
	}
	if r.service == kmsService { // Cloud KMS Encrypt and Decrypt (kms.go)
		return kmsBaselineRead(c, ts, project, r)
	}
	var name string
	var labels map[string]string
	switch r.rtype {
	case "gcs_bucket":
		b := sdk.Pick(c, c.World.Res("google_storage_bucket", sdk.Query{Account: project}))
		// AuditLog.resourceName is "the resource or collection that is the target of the operation": a get
		// names one object, a list names the collection it lists, the bucket (projects/_/buckets/<bucket>).
		name = b.ARN
		if r.method == "storage.objects.get" {
			name += "/objects/reports/" + c.Hex(8) + ".csv"
		}
		labels = map[string]string{"bucket_name": b.Name, "location": "us"}
	case "gce_instance":
		name = "projects/" + project + "/zones/" + sdk.Pick(c, []string{"us-central1-b", "europe-west1-b"}) + "/instances"
		labels = map[string]string{}
	case "service_account":
		sa := sdk.Pick(c, c.World.Res("google_service_account", sdk.Query{Account: project}))
		name = sa.ARN
		labels = map[string]string{"email_id": sa.Name, "unique_id": saUniqueID(c, sa)}
	default:
		name = "projects/" + project
		labels = map[string]string{}
	}
	return ev(c, ts, a, project, r.service, r.method, name, r.rtype, labels, r.permission, false, false,
		nil, nil, nil, c.Float() < b.PermissionDenied, "baseline", "", nil)
}

// ---------------------------------------------------------------- scenarios

// iamAuditData builds the serviceData for storage.setIamPermissions, with the vendor types for the Any. The
// deprecated google.iam.v1 package stays: google.iam.v1.logging.AuditData (the wire shape real audit logs
// carry) has no non-deprecated Go home, and its PolicyDelta field types the deprecated package.
func iamAuditData(action iampb.BindingDelta_Action, role, member string) proto.Message { //nolint:staticcheck // see above
	return &iamlogpb.AuditData{PolicyDelta: &iampb.PolicyDelta{BindingDeltas: []*iampb.BindingDelta{ //nolint:staticcheck // see above
		{Action: action, Role: role, Member: member}}}}
}

func (source) Scenarios() []sdk.Scenario {
	return append(append([]sdk.Scenario{
		{Name: "gcp_ci_terraform_apply", Source: Kind, Summary: "Terraform in GitHub Actions changes managed resources through Workload Identity Federation (planned in code, attribution high).", GenAt: scCIApply, Class: sdk.ClassAttributionCase},
		{Name: "gcs_bucket_made_public", Source: Kind, Summary: "A bucket is granted to allUsers from the console. When the bucket is Terraform-managed, the change is also unplanned.", Detections: []string{"gcs_bucket_public"}, Attack: "T1530", GenAt: scBucketPublic, Class: sdk.ClassAttack},
		{Name: "gcp_service_account_key_created", Source: Kind, Summary: "A user mints a long-lived service account key.", Detections: []string{"gcp_sa_key_created"}, Stratus: "gcp.persistence.create-service-account-key", Attack: "T1098", GenAt: scSAKey, Class: sdk.ClassAttack},
		{Name: "gcp_firewall_open_to_world", Source: Kind, Summary: "A console-created firewall rule opens SSH/RDP to 0.0.0.0/0.", Detections: []string{"gcp_firewall_open_world"}, Attack: "T1578", GenAt: scFirewallOpen, Class: sdk.ClassMisconfiguration},
		{Name: "gcp_logging_sink_deleted", Source: Kind, Summary: "The SIEM export sink is deleted.", Detections: []string{"gcp_logging_sink_deleted"}, Stratus: "gcp.defense-evasion.delete-logging-sink", Attack: "T1562.001", GenAt: scSinkDeleted, Class: sdk.ClassAttack},
		{Name: "gcp_platform_remediation", Source: Kind, Summary: "The remediation tool's own service account removes a public binding; must be tagged actor_is_platform.", GenAt: scPlatform, Class: sdk.ClassBenignControl},
	}, append(append(append(actorScenarios(), secretBulkAccessScenario), networkScenarios()...), append(append(gkeScenarios(), bqScenarios()...), sqlScenarios()...)...)...), // Secret Manager: secretmanager.go; VPC networks: network.go; GKE: gke.go; BigQuery: bigquery.go; Cloud SQL: cloudsql.go
		perimeterProbeScenario, publicInvokerScenario, kmsDestructionScenario) // Policy Denied: streams.go; Cloud Run: serverless.go; Cloud KMS: kms.go
}

func scBucketPublic(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	b := sdk.Pick(c, c.World.Res("google_storage_bucket", sdk.Query{Account: prod(c)}))
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	dets := []string{"gcs_bucket_public"}
	if b.Managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	return []sdk.Ev{ev(c, ts, a, prod(c), "storage.googleapis.com", "storage.setIamPermissions", b.ARN, "gcs_bucket",
		map[string]string{"bucket_name": b.Name, "location": "us"}, "storage.buckets.setIamPolicy", true, b.Managed,
		nil, nil, iamAuditData(iampb.BindingDelta_ADD, "roles/storage.objectViewer", "allUsers"), false, //nolint:staticcheck // deprecated google.iam.v1 consts: only home of the real wire shape (see iamAuditData)
		"gcs_bucket_made_public", inc, dets)}
}

func scSAKey(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	sa := sdk.Pick(c, c.World.Res("google_service_account", sdk.Query{Account: prod(c)}))
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), false)
	return []sdk.Ev{saKeyCreate(c, ts, a, prod(c), sa, "gcp_service_account_key_created", inc, []string{"gcp_sa_key_created"})}
}

// saKeyCreate is one CreateServiceAccountKey entry, the planted attack and the rotation lookalike alike, in the
// form of IAM's documented example ("Logs for creating a service account key"): the request is a typed
// CreateServiceAccountKeyRequest naming projects/-/serviceAccounts/<email>, and resourceName is
// projects/-/serviceAccounts/<unique id>. The response is the ServiceAccountKey the method returns, typed the
// way IAM's other examples type theirs (CreateServiceAccount's response is a google.iam.admin.v1.ServiceAccount).
func saKeyCreate(c *sdk.Ctx, ts float64, a actor, project string, sa sdk.Resource, scenario, inc string, dets []string) sdk.Ev {
	uid := saUniqueID(c, sa)
	req := mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest",
		"name": "projects/-/serviceAccounts/" + sa.Name, "privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE"})
	resp := mustStruct(map[string]any{"@type": "type.googleapis.com/google.iam.admin.v1.ServiceAccountKey",
		"name": sa.ARN + "/keys/" + c.Hex(40), "keyAlgorithm": "KEY_ALG_RSA_2048",
		"keyOrigin": "GOOGLE_PROVIDED", "keyType": "USER_MANAGED"})
	return ev(c, ts, a, project, "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey",
		"projects/-/serviceAccounts/"+uid, "service_account", map[string]string{"email_id": sa.Name, "unique_id": uid},
		"iam.serviceAccountKeys.create", true, sa.Managed, req, resp, nil, false, scenario, inc, dets)
}

func scFirewallOpen(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	project := sdk.Pick(c, []string{prod(c), staging(c)})
	name := "allow-debug-" + c.Hex(4)
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), true)
	rn := "projects/" + project + "/global/firewalls/" + name
	req := mustStruct(map[string]any{"name": name, "direction": "INGRESS", "sourceRanges": []any{"0.0.0.0/0"},
		"allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []any{"22", "3389"}}}})
	return []sdk.Ev{ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.firewalls.insert", rn,
		"gce_firewall_rule", map[string]string{"firewall_rule_id": firewallID(c, rn+c.Hex(8))}, "compute.firewalls.create",
		true, false, req, nil, nil, false, "gcp_firewall_open_to_world", inc, []string{"gcp_firewall_open_world"})}
}

func scSinkDeleted(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	sink := c.World.Res("google_logging_project_sink", sdk.Query{Account: prod(c)})[0]
	a := userActor(c, sdk.PickPresent(c, c.World.ActivePeople, ts), false)
	req := mustStruct(map[string]any{"sinkName": sink.ARN})
	return []sdk.Ev{ev(c, ts, a, prod(c), "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink",
		sink.ARN, "logging_sink", map[string]string{"name": sink.Name}, "logging.sinks.delete", true, sink.Managed,
		req, nil, nil, false, "gcp_logging_sink_deleted", inc, []string{"gcp_logging_sink_deleted"})}
}

// scCIApply is one terraform apply in GitHub Actions through Workload Identity Federation, as the documented
// sequence (https://cloud.google.com/iam/docs/audit-logging/examples-workload-identity): the run exchanges its
// OIDC token at STS, gets an access token for the deploy service account, then changes resources as that
// account with its own identity in serviceAccountDelegationInfo.principalSubject.
func scCIApply(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	repo := c.World.CIRepos[0]
	a := ciActor(c, prod(c), &repo)
	fed := federatedActor(a, wifPrincipal(c, prod(c), repo))
	pre := []sdk.Ev{exchangeToken(c, ts, a, prod(c), repo, "gcp_ci_terraform_apply", inc)}
	ts += c.Uniform(1, 3)
	pre = append(pre, accessToken(c, ts, fed, deploySA(prod(c)), "gcp_ci_terraform_apply", inc))
	var managed []sdk.Resource
	for _, r := range c.World.Resources {
		if r.Account == prod(c) && r.Managed {
			managed = append(managed, r)
		}
	}
	// Three distinct resources, in a seed-deterministic order.
	c.RNG.Shuffle(len(managed), func(i, j int) { managed[i], managed[j] = managed[j], managed[i] })
	out := pre
	for _, r := range managed[:3] {
		ts += c.Uniform(2, 20)
		out = append(out, change(c, ts, a, r, "gcp_ci_terraform_apply", inc))
	}
	return out
}

func scPlatform(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	b := sdk.Pick(c, c.World.Res("google_storage_bucket", sdk.Query{Account: prod(c), Managed: sdk.Managed(false)}))
	a := platformActor(c, prod(c))
	return []sdk.Ev{ev(c, ts, a, prod(c), "storage.googleapis.com", "storage.setIamPermissions", b.ARN, "gcs_bucket",
		map[string]string{"bucket_name": b.Name, "location": "us"}, "storage.buckets.setIamPolicy", true, b.Managed,
		nil, nil, iamAuditData(iampb.BindingDelta_REMOVE, "roles/storage.objectViewer", "allUsers"), false, //nolint:staticcheck // deprecated google.iam.v1 consts: only home of the real wire shape (see iamAuditData)
		"gcp_platform_remediation", inc, nil)}
}

// ---------------------------------------------------------------- retime

func (source) Retime(e *sdk.Ev, ts, delta float64) {
	rec := e.Record.(map[string]any)
	receive, err := sdk.ParseISO(rec["receiveTimestamp"].(string))
	if err != nil {
		panic("gcp: receiveTimestamp " + err.Error())
	}
	rec["timestamp"] = protoTS(ts)
	rec["receiveTimestamp"] = protoTS(receive + delta) // delivery latency stays what it was
	rec["protoPayload"] = repayloadJSON(rec["protoPayload"].(json.RawMessage), ts)
	e.TS = ts
}

func init() {
	var names []string
	for _, r := range reads {
		names = append(names, r.method)
	}
	cfg.RegisterCatalog("gcp.baseline.reads", names)
	cfg.RegisterCatalog("gcp.gcloud_commands", gcloudMethods)
}

// readMix is the configured read mix resolved against the catalog, built once per run.
type readMix struct {
	reads   []read
	weights []float64
}

func pickRead(c *sdk.Ctx) read {
	m, ok := c.Sessions["gcp.reads"].(*readMix)
	if !ok {
		m = &readMix{}
		for _, w := range c.World.GCP.Baseline.Reads {
			for _, r := range reads {
				if r.method == w.Call {
					m.reads, m.weights = append(m.reads, r), append(m.weights, w.Weight)
				}
			}
		}
		c.Sessions["gcp.reads"] = m
	}
	return m.reads[cfg.ChooseWeighted(c.Float(), m.weights...)]
}
