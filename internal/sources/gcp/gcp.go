// Package gcp generates GCP Cloud Audit Logs: a LogEntry whose protoPayload is a google.cloud.audit.AuditLog,
// built with Google's own proto types and marshalled with protojson, the form Cloud Logging exports.
package gcp

import (
	"bytes"
	"encoding/json"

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

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Kind is the event source id carried in records and labels.
const Kind = "gcp.audit"

// prod and staging are the fictional project ids of envs prod and staging.
func prod(c *core.Ctx) string    { return c.World.GCPProd }
func staging(c *core.Ctx) string { return c.World.GCPStaging }

// Available: the source needs the gcp section of the configuration.
func (source) Available(w *world.World) bool { return w.HasGCP }

var (
	GCloudUA    = "google-cloud-sdk gcloud/498.0.0 command/gcloud.compute.instances.list invocation-id/0 environment/None"
	TerraformUA = "Terraform/1.9.8 (+https://www.terraform.io) Terraform-Plugin-SDK/2.33.0 terraform-provider-google/6.8.0"
	ConsoleUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36,gzip(gfe),gzip(gfe)"
)

// protoJSON is the one marshaller: protojson names and enum strings are the ground truth for  (GCP part).
var protoJSON = protojson.MarshalOptions{}

type actor struct {
	kind        string // user | ci | service | platform
	auth        *auditpb.AuthenticationInfo
	ip, ua      string
	attribution core.Attribution
	console     bool
}

type source struct{}

func init() { core.Default.Register(source{}) }

func (source) Name() string { return "gcp" }
func (source) Kind() string { return Kind }

// ---------------------------------------------------------------- actors

// userActor is a person calling from a fresh address: what scenarios use. Baseline traffic uses baselineUser.
func userActor(c *core.Ctx, p world.Person, console bool) actor {
	return personActor(p, console, c.IPIn(c.World.Net.People))
}

// baselineUser is a person's everyday gcloud caller, from their address of the day (core.HomeIP).
func baselineUser(c *core.Ctx, ts float64, p world.Person) actor {
	return personActor(p, false, core.HomeIP(c, p, ts))
}

func personActor(p world.Person, console bool, ip string) actor {
	ua := GCloudUA
	if console {
		ua = ConsoleUA
	}
	return actor{"user", &auditpb.AuthenticationInfo{PrincipalEmail: p.Email()}, ip, ua,
		core.Attribution{Kind: "person", Value: p.Email(), Confidence: "high"}, console}
}

// ciActor is Terraform in GitHub Actions, impersonating a service account through Workload Identity Federation.
func ciActor(c *core.Ctx, project string, repo *world.CIRepo) actor {
	if repo == nil {
		r := core.Pick(c, c.World.CIRepos)
		repo = &r
	}
	num := c.World.GCPProjects[project]
	subject := "principal://iam.googleapis.com/projects/" + num + "/locations/global/workloadIdentityPools/" +
		c.World.GCPWifPool + "/subject/repo:" + repo.Repo + ":ref:" + repo.Ref
	email := "terraform@" + project + ".iam.gserviceaccount.com"
	return actor{"ci",
		&auditpb.AuthenticationInfo{PrincipalEmail: email, ServiceAccountDelegationInfo: []*auditpb.ServiceAccountDelegationInfo{
			{PrincipalSubject: subject}}},
		c.IPIn(c.World.Net.CI), TerraformUA,
		core.Attribution{Kind: "repo", Value: repo.Repo + "@" + repo.Ref, Confidence: "high"}, false}
}

func serviceAgent(c *core.Ctx, project string) actor {
	num := c.World.GCPProjects[project]
	email := core.Pick(c, []string{
		"service-" + num + "@compute-system.iam.gserviceaccount.com",
		num + "@cloudservices.gserviceaccount.com",
		"service-" + num + "@gcp-sa-logging.iam.gserviceaccount.com"})
	return actor{"service", &auditpb.AuthenticationInfo{PrincipalEmail: email}, "private", "google-api-go-client/0.5",
		core.Attribution{Kind: "gcp_service", Value: email, Confidence: "high"}, false}
}

func platformActor(c *core.Ctx, project string) actor {
	email := "simplified-remediation@" + project + ".iam.gserviceaccount.com"
	return actor{"platform", &auditpb.AuthenticationInfo{PrincipalEmail: email}, c.IPIn(c.World.Net.Platform), "simplified-respond/0.1",
		core.Attribution{Kind: "platform", Value: email, Confidence: "high"}, false}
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
	a.RequestMetadata.RequestAttributes.Time = timestamppb.New(core.FromEpoch(ts))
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
	raw, err := protoJSON.Marshal(timestamppb.New(core.FromEpoch(ts)))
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
func ev(c *core.Ctx, ts float64, a actor, project, service, method, resourceName, rtype string,
	rlabels map[string]string, permission string, write bool, managed bool,
	request, response *structpb.Struct, serviceData proto.Message, denied bool,
	scenario, incident string, detections []string) core.Ev {

	log := "activity"
	if !write {
		log = "data_access"
	}
	al := &auditpb.AuditLog{
		Status:             &statuspb.Status{},
		AuthenticationInfo: a.auth,
		RequestMetadata: &auditpb.RequestMetadata{
			CallerIp:                a.ip,
			CallerSuppliedUserAgent: a.ua,
			RequestAttributes:       &attributepb.AttributeContext_Request{Time: timestamppb.New(core.FromEpoch(ts)), Auth: &attributepb.AttributeContext_Auth{}},
			DestinationAttributes:   &attributepb.AttributeContext_Peer{},
		},
		ServiceName:  service,
		MethodName:   method,
		Request:      request,
		Response:     response,
		ResourceName: resourceName,
	}
	if denied {
		al.Status = &statuspb.Status{Code: 7, Message: "PERMISSION_DENIED"}
		al.Response = nil
	}
	al.AuthorizationInfo = []*auditpb.AuthorizationInfo{
		{Resource: resourceName, Permission: permission, Granted: !denied,
			ResourceAttributes: &attributepb.AttributeContext_Resource{}}}
	if serviceData != nil {
		al.ServiceData = mustAny(serviceData) //nolint:staticcheck // real audit logs carry serviceData (the deprecated field); we emit what real records carry
	}

	insert := c.Hex(12)
	labels := map[string]string{"project_id": project}
	for k, v := range rlabels {
		labels[k] = v
	}
	sev := ltype.LogSeverity_INFO
	if write {
		sev = ltype.LogSeverity_NOTICE
	}
	if denied {
		sev = ltype.LogSeverity_ERROR
	}
	region := "global"
	for _, k := range []string{"zone", "location"} {
		if v, ok := rlabels[k]; ok && region == "global" {
			region = v
		}
	}
	entry := &logpb.LogEntry{
		Payload:          &logpb.LogEntry_ProtoPayload{ProtoPayload: mustAny(al)},
		InsertId:         insert,
		Resource:         &monrespb.MonitoredResource{Type: rtype, Labels: labels},
		Timestamp:        timestamppb.New(core.FromEpoch(ts)),
		Severity:         sev,
		LogName:          "projects/" + project + "/logs/cloudaudit.googleapis.com%2F" + log,
		ReceiveTimestamp: timestamppb.New(core.FromEpoch(ts + c.Uniform(0.2, 3.0))),
	}
	rec := entryRecord(entry)
	rec["protoPayload"] = payloadJSON(al) // keep the payload as RawMessage so Retime re-marshals it typed

	isWrite := write && !denied
	dets := detections
	if !isWrite {
		dets = nil
	}
	lab := core.NewLabel(project+"/"+insert, Kind, core.LabelOpts{
		Scenario: scenario, Incident: incident, Write: isWrite, Attribution: a.attribution,
		Managed: managed, CI: a.kind == "ci", Console: a.console, Platform: a.kind == "platform",
		Detections: dets})
	return core.Ev{TS: ts, Source: Kind, Record: rec, Label: lab, Account: project, Region: region,
		Log: "cloudaudit.googleapis.com%2F" + log}
}

// change builds the write record for one managed/unmanaged resource, per resource kind.
func change(c *core.Ctx, ts float64, a actor, r world.Resource, scenario, incident string) core.Ev {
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
			map[string]string{"firewall_rule_id": c.Hex(16)}, "compute.firewalls.update", true, managed,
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
			"service_account", map[string]string{"email_id": r.Name, "unique_id": c.Hex(21)},
			"iam.serviceAccounts.update", true, managed, req, nil, nil, false, scenario, incident, nil)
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

var reads = []struct {
	service, method, permission, rtype string
}{
	{"storage.googleapis.com", "storage.objects.get", "storage.objects.get", "gcs_bucket"},
	{"storage.googleapis.com", "storage.objects.list", "storage.objects.list", "gcs_bucket"},
	{"compute.googleapis.com", "v1.compute.instances.list", "compute.instances.list", "gce_instance"},
	{"iam.googleapis.com", "google.iam.admin.v1.GetServiceAccount", "iam.serviceAccounts.get", "service_account"},
	{"cloudresourcemanager.googleapis.com", "GetIamPolicy", "resourcemanager.projects.getIamPolicy", "project"},
}

// Baseline is one everyday audit log entry, shaped by gcp.baseline in the configuration.
func (source) Baseline(c *core.Ctx, ts float64) core.Ev {
	b := c.World.GCPBaseline
	project := prod(c)
	if c.Float() >= b.ProdShare {
		project = staging(c)
	}
	kind := core.Choose(c, b.Events.Reads, b.Events.CIChanges, b.Events.UserChanges)
	if kind == 0 {
		var a actor
		switch core.Choose(c, b.Readers.ServiceAgents, b.Readers.People, b.Readers.CI) {
		case 0:
			a = serviceAgent(c, project)
		case 1:
			a = baselineUser(c, ts, core.PersonAt(c, ts))
		default:
			a = ciActor(c, project, nil)
		}
		r := core.Pick(c, reads)
		var name string
		var labels map[string]string
		switch r.rtype {
		case "gcs_bucket":
			b := core.Pick(c, c.World.Res("google_storage_bucket", world.Query{Account: project}))
			name = b.ARN + "/objects/reports/" + c.Hex(8) + ".csv"
			labels = map[string]string{"bucket_name": b.Name, "location": "us"}
		case "gce_instance":
			name = "projects/" + project + "/zones/" + core.Pick(c, []string{"us-central1-b", "europe-west1-b"}) + "/instances"
			labels = map[string]string{}
		case "service_account":
			sa := core.Pick(c, c.World.Res("google_service_account", world.Query{Account: project}))
			name = sa.ARN
			labels = map[string]string{"email_id": sa.Name, "unique_id": ""}
		default:
			name = "projects/" + project
			labels = map[string]string{}
		}
		return ev(c, ts, a, project, r.service, r.method, name, r.rtype, labels, r.permission, false, false,
			nil, nil, nil, c.Float() < b.PermissionDenied, "baseline", "", nil)
	}
	if kind == 1 {
		var pool []world.Resource
		for _, r := range c.World.Resources {
			if r.Account == project && r.Managed {
				pool = append(pool, r)
			}
		}
		return change(c, ts, ciActor(c, project, nil), core.Pick(c, pool), "baseline", "")
	}
	var pool []world.Resource
	for _, r := range c.World.Resources {
		if r.Account == project && !r.Managed {
			pool = append(pool, r)
		}
	}
	return change(c, ts, baselineUser(c, ts, core.PersonAt(c, ts)), core.Pick(c, pool), "baseline", "")
}

// ---------------------------------------------------------------- scenarios

// iamAuditData builds the serviceData for storage.setIamPermissions, with the vendor types for the Any. The
// deprecated google.iam.v1 package stays: google.iam.v1.logging.AuditData (the wire shape real audit logs
// carry) has no non-deprecated Go home, and its PolicyDelta field types the deprecated package.
func iamAuditData(action iampb.BindingDelta_Action, role, member string) proto.Message { //nolint:staticcheck // see above
	return &iamlogpb.AuditData{PolicyDelta: &iampb.PolicyDelta{BindingDeltas: []*iampb.BindingDelta{ //nolint:staticcheck // see above
		{Action: action, Role: role, Member: member}}}}
}

func (source) Scenarios() []core.Scenario {
	return []core.Scenario{
		{Name: "gcp_ci_terraform_apply", Source: Kind, Summary: "Terraform in GitHub Actions changes managed resources through Workload Identity Federation (planned in code, attribution high).", Gen: scCIApply},
		{Name: "gcs_bucket_made_public", Source: Kind, Summary: "A bucket is granted to allUsers from the console.", Detections: []string{"gcs_bucket_public"}, Attack: "T1530", Gen: scBucketPublic},
		{Name: "gcp_service_account_key_created", Source: Kind, Summary: "A user mints a long-lived service account key.", Detections: []string{"gcp_sa_key_created"}, Stratus: "gcp.persistence.create-service-account-key", Attack: "T1098", Gen: scSAKey},
		{Name: "gcp_firewall_open_to_world", Source: Kind, Summary: "A console-created firewall rule opens SSH/RDP to 0.0.0.0/0.", Detections: []string{"gcp_firewall_open_world"}, Attack: "T1578", Gen: scFirewallOpen},
		{Name: "gcp_logging_sink_deleted", Source: Kind, Summary: "The SIEM export sink is deleted.", Detections: []string{"gcp_logging_sink_deleted"}, Stratus: "gcp.defense-evasion.delete-logging-sink", Attack: "T1562.001", Gen: scSinkDeleted},
		{Name: "gcp_platform_remediation", Source: Kind, Summary: "The platform's remediation account removes a public binding; must be tagged actor_is_platform.", Gen: scPlatform},
	}
}

func scBucketPublic(c *core.Ctx, ts float64, inc string) []core.Ev {
	b := core.Pick(c, c.World.Res("google_storage_bucket", world.Query{Account: prod(c)}))
	a := userActor(c, core.Pick(c, c.World.ActivePeople), true)
	dets := []string{"gcs_bucket_public"}
	if b.Managed {
		dets = append(dets, "unplanned_change_managed_resource")
	}
	return []core.Ev{ev(c, ts, a, prod(c), "storage.googleapis.com", "storage.setIamPermissions", b.ARN, "gcs_bucket",
		map[string]string{"bucket_name": b.Name, "location": "us"}, "storage.buckets.setIamPolicy", true, b.Managed,
		nil, nil, iamAuditData(iampb.BindingDelta_ADD, "roles/storage.objectViewer", "allUsers"), false, //nolint:staticcheck // deprecated google.iam.v1 consts: only home of the real wire shape (see iamAuditData)
		"gcs_bucket_made_public", inc, dets)}
}

func scSAKey(c *core.Ctx, ts float64, inc string) []core.Ev {
	sa := core.Pick(c, c.World.Res("google_service_account", world.Query{Account: prod(c)}))
	a := userActor(c, core.Pick(c, c.World.ActivePeople), false)
	req := mustStruct(map[string]any{"name": sa.ARN, "privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE"})
	key := c.Hex(40)
	resp := mustStruct(map[string]any{"name": sa.ARN + "/keys/" + key, "keyAlgorithm": "KEY_ALG_RSA_2048",
		"keyOrigin": "GOOGLE_PROVIDED", "keyType": "USER_MANAGED"})
	return []core.Ev{ev(c, ts, a, prod(c), "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey",
		sa.ARN, "service_account", map[string]string{"email_id": sa.Name, "unique_id": c.Hex(21)},
		"iam.serviceAccountKeys.create", true, sa.Managed, req, resp, nil, false,
		"gcp_service_account_key_created", inc, []string{"gcp_sa_key_created"})}
}

func scFirewallOpen(c *core.Ctx, ts float64, inc string) []core.Ev {
	project := core.Pick(c, []string{prod(c), staging(c)})
	name := "allow-debug-" + c.Hex(4)
	a := userActor(c, core.Pick(c, c.World.ActivePeople), true)
	rn := "projects/" + project + "/global/firewalls/" + name
	req := mustStruct(map[string]any{"name": name, "direction": "INGRESS", "sourceRanges": []any{"0.0.0.0/0"},
		"allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []any{"22", "3389"}}}})
	return []core.Ev{ev(c, ts, a, project, "compute.googleapis.com", "v1.compute.firewalls.insert", rn,
		"gce_firewall_rule", map[string]string{"firewall_rule_id": c.Hex(16)}, "compute.firewalls.create",
		true, false, req, nil, nil, false, "gcp_firewall_open_to_world", inc, []string{"gcp_firewall_open_world"})}
}

func scSinkDeleted(c *core.Ctx, ts float64, inc string) []core.Ev {
	sink := c.World.Res("google_logging_project_sink", world.Query{Account: prod(c)})[0]
	a := userActor(c, core.Pick(c, c.World.ActivePeople), false)
	req := mustStruct(map[string]any{"sinkName": sink.ARN})
	return []core.Ev{ev(c, ts, a, prod(c), "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink",
		sink.ARN, "logging_sink", map[string]string{"name": sink.Name}, "logging.sinks.delete", true, sink.Managed,
		req, nil, nil, false, "gcp_logging_sink_deleted", inc, []string{"gcp_logging_sink_deleted"})}
}

func scCIApply(c *core.Ctx, ts float64, inc string) []core.Ev {
	a := ciActor(c, prod(c), &c.World.CIRepos[0])
	var managed []world.Resource
	for _, r := range c.World.Resources {
		if r.Account == prod(c) && r.Managed {
			managed = append(managed, r)
		}
	}
	// Three distinct resources, in a seed-deterministic order.
	c.RNG.Shuffle(len(managed), func(i, j int) { managed[i], managed[j] = managed[j], managed[i] })
	out := make([]core.Ev, 0, 3)
	for _, r := range managed[:3] {
		ts += c.Uniform(2, 20)
		out = append(out, change(c, ts, a, r, "gcp_ci_terraform_apply", inc))
	}
	return out
}

func scPlatform(c *core.Ctx, ts float64, inc string) []core.Ev {
	b := core.Pick(c, c.World.Res("google_storage_bucket", world.Query{Account: prod(c), Managed: world.Managed(false)}))
	a := platformActor(c, prod(c))
	return []core.Ev{ev(c, ts, a, prod(c), "storage.googleapis.com", "storage.setIamPermissions", b.ARN, "gcs_bucket",
		map[string]string{"bucket_name": b.Name, "location": "us"}, "storage.buckets.setIamPolicy", true, b.Managed,
		nil, nil, iamAuditData(iampb.BindingDelta_REMOVE, "roles/storage.objectViewer", "allUsers"), false, //nolint:staticcheck // deprecated google.iam.v1 consts: only home of the real wire shape (see iamAuditData)
		"gcp_platform_remediation", inc, nil)}
}

// ---------------------------------------------------------------- retime

func (source) Retime(e *core.Ev, ts, delta float64) {
	rec := e.Record.(map[string]any)
	receive, err := core.ParseISO(rec["receiveTimestamp"].(string))
	if err != nil {
		panic("gcp: receiveTimestamp " + err.Error())
	}
	rec["timestamp"] = protoTS(ts)
	rec["receiveTimestamp"] = protoTS(receive + delta) // delivery latency stays what it was
	rec["protoPayload"] = repayloadJSON(rec["protoPayload"].(json.RawMessage), ts)
	e.TS = ts
}
