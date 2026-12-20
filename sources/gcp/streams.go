package gcp

// The System Event and Policy Denied audit log streams: Google's own systems acting on an instance, and calls a
// security policy refused. They go through the same emit as every gcp entry, with their own log, severity and
// status. Record shapes, the pages they rest on, and what no page shows: streams_doc.go.

import (
	"math/rand/v2"
	"slices"

	"google.golang.org/protobuf/types/known/anypb"

	auditpb "google.golang.org/genproto/googleapis/cloud/audit"
	ltype "google.golang.org/genproto/googleapis/logging/type"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/cadence"
	"github.com/LuD1161/SimpleEvents/sdk/cfg"
)

const (
	streamSystemEvent = "system_event"
	streamPolicy      = "policy"
	// systemPrincipal is the principal of System Event entries: Google's own systems (our reading, streams_doc.go).
	systemPrincipal = "system@google.com"

	seMigrate   = "compute.instances.migrateOnHostMaintenance"
	seHostError = "compute.instances.hostError"
	seRestart   = "compute.instances.automaticRestart"

	vpcscType     = "type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata"
	vpcscMessage  = "Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: "
	vpcscReason   = "NO_MATCHING_ACCESS_LEVEL"
	vpcscViolType = "VPC_SERVICE_CONTROLS"
	orgDryRunType = "type.googleapis.com/google.cloud.audit.OrgPolicyDryRunAuditMetadata"
	// orgDryRunService and orgDryRunMethod are the call of the documented dry-run example.
	orgDryRunService = "appengine.googleapis.com"
	orgDryRunMethod  = "google.api.appengine.v1.appengine.apps.services.get"
	computeService   = "compute.googleapis.com"
)

// systemEventCalls are the host events gcp.audit_streams.system_event.calls may name. A host error is followed by
// the automatic restart, so seRestart is never drawn on its own.
var systemEventCalls = []string{seMigrate, seHostError}

// policyCall is one call a perimeter may deny.
type policyCall struct{ method, service string }

// policyCalls are the calls gcp.audit_streams.policy.calls may name: reads of the prod project's data the source
// already writes as Data Access entries.
var policyCalls = []policyCall{
	{smAccess, secretService},
	{"storage.objects.list", "storage.googleapis.com"},
	{"storage.objects.get", "storage.googleapis.com"},
}

func init() {
	cfg.RegisterCatalog("gcp.audit_streams.system_event.calls", systemEventCalls)
	names := make([]string, len(policyCalls))
	for i, p := range policyCalls {
		names[i] = p.method
	}
	cfg.RegisterCatalog("gcp.audit_streams.policy.calls", names)
}

// ---------------------------------------------------------------- System Event

// systemActor is Google's own system: no person, no address, no client.
func systemActor() actor {
	return actor{kind: "google", auth: &auditpb.AuthenticationInfo{PrincipalEmail: systemPrincipal},
		attribution: sdk.Attribution{Kind: "gcp_service", Value: systemPrincipal, Confidence: "high"}}
}

// systemEv is one System Event entry for instance inst.
func systemEv(c *sdk.Ctx, ts float64, inst sdk.Resource, method string) sdk.Ev {
	return emit(c, ts, systemActor(), call{project: inst.Account, service: computeService, method: method,
		resourceName: inst.ARN, rtype: "gce_instance", labels: map[string]string{"zone": inst.Region, "instance_id": inst.Extra["instance_id"]},
		authz: []*auditpb.AuthorizationInfo{}, managed: inst.Managed, stream: streamSystemEvent, severity: ltype.LogSeverity_INFO,
		scenario: "baseline"})
}

// hostEvent is one host event on inst: a live migration, or a host error and the automatic restart after it.
func hostEvent(inst sdk.Resource) cadence.Next {
	var method string
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		se := c.World.GCP.AuditStreams.SystemEvent
		if method == seHostError {
			return systemEv(c, ts, inst, seRestart), 0, true
		}
		method = pickWeighted(c, "gcp.system_event.calls", se.Calls, nil)
		e := systemEv(c, ts, inst, method)
		if method == seHostError {
			return e, cadence.Gap(c, se.RestartAfterSeconds), false
		}
		return e, 0, true
	}
}

// weightedMix is a configured call mix, resolved once per run.
type weightedMix struct {
	calls   []string
	weights []float64
}

// pickWeighted draws a call of the configured mix ws (kept in the run's sessions under key). keep, when set, drops
// the calls it rejects; with none left, fallback (every call weighted alike) is drawn from instead.
func pickWeighted(c *sdk.Ctx, key string, ws []cfg.Weighted, keep func(string) bool, fallback ...string) string {
	m, ok := c.Sessions[key].(*weightedMix)
	if !ok {
		m = &weightedMix{}
		for _, w := range ws {
			if keep == nil || keep(w.Call) {
				m.calls, m.weights = append(m.calls, w.Call), append(m.weights, w.Weight)
			}
		}
		if len(m.calls) == 0 || !slices.ContainsFunc(m.weights, func(w float64) bool { return w > 0 }) {
			m = &weightedMix{calls: fallback, weights: make([]float64, len(fallback))}
			for i := range m.weights {
				m.weights[i] = 1
			}
		}
		c.Sessions[key] = m
	}
	return m.calls[cfg.ChooseWeighted(c.Float(), m.weights...)]
}

// ---------------------------------------------------------------- Policy Denied

// perimeterName is the full name of the configured service perimeter.
func perimeterName(c *sdk.Ctx) string {
	d := c.World.GCP.AuditStreams.Policy
	return "accessPolicies/" + d.AccessPolicy + "/servicePerimeters/" + d.Perimeter
}

// vpcscUniqueID is a VPC Service Controls denial id: 54 characters of the URL-safe base64 alphabet, the form of the
// documented example.
func vpcscUniqueID(c *sdk.Ctx) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	b := make([]byte, 54)
	for i := range b {
		b[i] = alphabet[c.Intn(len(alphabet))]
	}
	return string(b)
}

// vpcscDenial is one call by a from outside the perimeter around the prod project, refused because no access level
// matches the caller: a Policy Denied entry naming the prod project by its number.
func vpcscDenial(c *sdk.Ctx, ts float64, a actor, scenario, inc string) sdk.Ev {
	d := c.World.GCP.AuditStreams.Policy
	project := prod(c)
	target := "projects/" + c.World.GCPProjects[project]
	// Without gcp.secret_manager the project has no Secret Manager, so no Secret Manager call to deny.
	method := pickWeighted(c, "gcp.policy.calls", d.Calls, func(m string) bool { return m != smAccess || c.World.GCP.SecretManager != nil },
		"storage.objects.list", "storage.objects.get")
	var pc policyCall
	for _, x := range policyCalls {
		if x.method == method {
			pc = x
		}
	}
	uid := vpcscUniqueID(c)
	perimeter := perimeterName(c)
	md := mustStruct(map[string]any{"@type": vpcscType, "violationReason": vpcscReason, "resourceNames": []any{target},
		"securityPolicyInfo": map[string]any{"servicePerimeterName": perimeter, "organizationId": d.OrganizationID},
		"deviceState":        "Unknown", "vpcServiceControlsUniqueId": uid,
		"ingressViolations": []any{map[string]any{"targetResource": target, "servicePerimeter": perimeter}}})
	st := &statuspb.Status{Code: 7, Message: vpcscMessage + uid, Details: []*anypb.Any{mustAny(&errdetails.PreconditionFailure{
		Violations: []*errdetails.PreconditionFailure_Violation{{Type: vpcscViolType, Description: uid}}})}}
	return emit(c, ts, a, call{project: project, service: pc.service, method: pc.method, resourceName: target,
		rtype: "audited_resource", labels: map[string]string{"service": pc.service, "method": pc.method},
		authz: []*auditpb.AuthorizationInfo{}, metadata: md, denied: true, status: st, stream: streamPolicy,
		severity: ltype.LogSeverity_ERROR, scenario: scenario, incident: inc})
}

// ciDenials is the lookalike of gcp_vpc_sc_perimeter_probe: Terraform in GitHub Actions, through workload identity,
// calls the prod project from a runner outside the perimeter, is denied, and retries a few times.
func ciDenials() cadence.Next {
	var a *actor
	left := 0
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		d := c.World.GCP.AuditStreams.Policy.CIDenials
		if a == nil {
			x := ciActor(c, prod(c), nil)
			a = &x
			left = cadence.IntIn(c.RNG, d.Attempts)
		}
		left--
		return vpcscDenial(c, ts, *a, "baseline", ""), cadence.Gap(c, d.GapSeconds), left <= 0
	}
}

// orgPolicyDryRun is one dry-run violation: a person's call that a dry-run organization policy would deny and the
// live policy allows. As in the documented example the entry names no caller (authenticationInfo is empty), so a
// perfect system can name nobody.
func orgPolicyDryRun(project string) cadence.Next {
	return func(c *sdk.Ctx, ts float64) (sdk.Ev, float64, bool) {
		p := sdk.PersonAt(c, ts)
		a := actor{kind: "user", auth: &auditpb.AuthenticationInfo{}, ip: sdk.HomeIP(c, p, ts),
			attribution: sdk.Attribution{Kind: "none", Confidence: "none"}}
		md := mustStruct(map[string]any{"@type": orgDryRunType, "constraint": c.World.GCP.AuditStreams.Policy.OrgPolicyDry.Constraint,
			"checkedValue": orgDryRunService, "liveResult": "ALLOWED", "dryRunResult": "DENIED"})
		return emit(c, ts, a, call{project: project, service: orgDryRunService, method: orgDryRunMethod,
			resourceName: "projects/" + project, rtype: "audited_resource",
			labels: map[string]string{"service": orgDryRunService, "method": orgDryRunMethod},
			authz:  []*auditpb.AuthorizationInfo{}, metadata: md, denied: true,
			status: &statuspb.Status{Code: 7, Message: "PERMISSION_DENIED"}, stream: streamPolicy,
			severity: ltype.LogSeverity_WARNING, scenario: "baseline"}), 0, true
	}
}

// streamSpecs are the planned System Event and Policy Denied sequences.
func streamSpecs(w *sdk.World, pickProject func(*rand.Rand) string) []cadence.Spec {
	s := w.GCP.AuditStreams
	if s == nil {
		return nil
	}
	insts := w.Res("google_compute_instance", sdk.Query{})
	return []cadence.Spec{
		{Kind: "system_event.host_event", Rate: s.SystemEvent.Rate, Units: max(len(insts), 1), Make: func(_ *rand.Rand, _ float64, unit int) *cadence.Seq {
			if len(insts) == 0 {
				return nil // no instance for Google to act on
			}
			return &cadence.Seq{Next: hostEvent(insts[unit%len(insts)])}
		}},
		{Kind: "policy.org_policy_dry_run", Rate: s.Policy.OrgPolicyDry.Rate, Make: func(r *rand.Rand, _ float64, _ int) *cadence.Seq {
			return &cadence.Seq{Next: orgPolicyDryRun(pickProject(r))}
		}},
		{Kind: "lookalikes.vpc_sc_ci_denial", Rate: s.Policy.CIDenials.Rate, Make: func(*rand.Rand, float64, int) *cadence.Seq {
			return &cadence.Seq{Next: cadence.Lookalike("vpc_sc_ci_denial", ciDenials())}
		}},
	}
}

// ---------------------------------------------------------------- scenario

// perimeterProbeScenario: a service account key stolen from a workload is used from outside the perimeter. Every
// call is refused (NO_MATCHING_ACCESS_LEVEL), and the caller keeps trying other calls. Each denial carries the
// detection.
const probeName, probeDetection = "gcp_vpc_sc_perimeter_probe", "gcp_vpc_sc_perimeter_probe"

var perimeterProbeScenario = sdk.Scenario{Name: probeName, Source: Kind,
	Summary:    "A stolen service account key is used from an unfamiliar network against the prod project's VPC Service Controls perimeter; every call is denied (Policy Denied entries).",
	Detections: []string{probeDetection}, Attack: "T1078.004", GenAt: scPerimeterProbe, Class: sdk.ClassAttack}

// probeActor is the stolen key of one of the prod project's service accounts, signing from an unfamiliar network.
// The principal is the service account, but who holds its key is unknown: attribution low.
func probeActor(c *sdk.Ctx) actor {
	var emails []string
	for _, sa := range c.World.Res("google_service_account", sdk.Query{Account: prod(c)}) {
		if gcpUserSARe.MatchString(sa.Name) { // a service account id is 6 to 30 characters
			emails = append(emails, sa.Name)
		}
	}
	if len(emails) == 0 {
		emails = []string{deploySA(prod(c)).Name}
	}
	email := sdk.Pick(c, emails)
	key := "//iam.googleapis.com/projects/" + prod(c) + "/serviceAccounts/" + email + "/keys/" + c.Hex(40)
	return actor{kind: "service", auth: &auditpb.AuthenticationInfo{PrincipalEmail: email, ServiceAccountKeyName: key},
		ip: c.IPIn(c.World.Net.Unfamiliar), ua: "google-api-go-client/0.5",
		attribution: sdk.Attribution{Kind: "service", Value: email, Confidence: "low"}}
}

func scPerimeterProbe(c *sdk.Ctx, ts float64, inc string) []sdk.Ev {
	p := c.World.GCP.AuditStreams.Policy.PerimeterProbe
	a := probeActor(c)
	n := cadence.IntIn(c.RNG, p.Attempts)
	out := make([]sdk.Ev, 0, n)
	for i := range n {
		if i > 0 {
			ts += cadence.Gap(c, p.GapSeconds)
		}
		e := vpcscDenial(c, ts, a, probeName, inc)
		// emit keeps detections for writes only; here the denied call is the attack.
		e.Label.Detections = []string{probeDetection}
		out = append(out, e)
	}
	return out
}
