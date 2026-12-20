package config

import (
	"fmt"
	"regexp"
	"sync"

	yaml "go.yaml.in/yaml/v3"
)

// The System Event and Policy Denied audit log streams of the gcp source (GCP.AuditStreams): how often Google's own
// systems change an instance, and which calls a security policy denies. Kept in its own file so the other GCP
// sections stay as they are.

// GCPAuditStreams shapes the two audit log streams no person drives: System Event (Google's systems acting on a
// resource) and Policy Denied (a call a security policy refused).
type GCPAuditStreams struct {
	SystemEvent GCPSystemEvents `yaml:"system_event" req:"1" doc:"System Event entries (cloudaudit.googleapis.com%2Fsystem_event): Compute Engine acting on an instance by itself, logged as the Google system principal, severity INFO."`
	Policy      GCPPolicyDenied `yaml:"policy" req:"1" doc:"Policy Denied entries (cloudaudit.googleapis.com%2Fpolicy): calls a VPC Service Controls perimeter refused (severity ERROR) and organization policy dry-run violations (severity WARNING)."`
}

// GCPSystemEvents shapes the System Event stream.
type GCPSystemEvents struct {
	Rate                `yaml:",inline"`
	Calls               []Weighted `yaml:"calls" req:"1" doc:"Which System Event a host event is: each method (from the catalog the gcp source knows) and its relative weight. compute.instances.migrateOnHostMaintenance is a live migration; compute.instances.hostError is a host failure, always followed by compute.instances.automaticRestart."`
	RestartAfterSeconds Range      `yaml:"restart_after_seconds" req:"1" doc:"Seconds from compute.instances.hostError to the compute.instances.automaticRestart that brings the instance back."`
}

// GCPPolicyDenied shapes the Policy Denied stream: the service perimeter that guards the prod project, the calls it
// refuses, the benign denials and the script of the planted probe.
type GCPPolicyDenied struct {
	OrganizationID string              `yaml:"organization_id" req:"1" doc:"Numeric id of the organization the access policy belongs to (metadata.securityPolicyInfo.organizationId)."`
	AccessPolicy   string              `yaml:"access_policy" req:"1" doc:"Numeric name of the access policy that holds the perimeter (accessPolicies/<access_policy>/servicePerimeters/<perimeter>)."`
	Perimeter      string              `yaml:"perimeter" req:"1" doc:"Name of the service perimeter around the prod project: a letter, then letters, digits and underscores, up to 50."`
	Calls          []Weighted          `yaml:"calls" req:"1" doc:"Which calls a perimeter denial is on: each method (from the catalog the gcp source knows) and its relative weight."`
	CIDenials      GCPCIDenials        `yaml:"ci_denials" req:"1" doc:"Benign lookalike of gcp_vpc_sc_perimeter_probe: a CI pipeline whose runner is outside the perimeter calls the prod project through workload identity and is denied a few times (NO_MATCHING_ACCESS_LEVEL), until someone fixes it. The planted probe comes from a network in networks.unfamiliar."`
	OrgPolicyDry   GCPOrgPolicyDryRun  `yaml:"org_policy_dry_run" req:"1" doc:"An organization policy in dry-run mode would deny a person's call that the live policy allows: a Policy Denied entry with liveResult ALLOWED and dryRunResult DENIED. Nothing is refused."`
	PerimeterProbe GCPPerimeterProbing `yaml:"perimeter_probe" req:"1" doc:"The script of the planted gcp_vpc_sc_perimeter_probe scenario: a stolen service account key used from outside the perimeter, denied on every call."`
}

// GCPCIDenials shapes the misconfigured pipeline's denials.
type GCPCIDenials struct {
	Rate       `yaml:",inline"`
	Attempts   IntRange `yaml:"attempts" req:"1" doc:"Denied calls one pipeline run makes before it gives up, 1 to 100."`
	GapSeconds Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two denied calls of one run (the pipeline's retries)."`
}

// GCPOrgPolicyDryRun shapes the dry-run violations.
type GCPOrgPolicyDryRun struct {
	Rate       `yaml:",inline"`
	Constraint string `yaml:"constraint" req:"1" doc:"The list constraint the dry-run policy sets (metadata.constraint), for example constraints/gcp.restrictServiceUsage."`
}

// GCPPerimeterProbing is the script of the planted probe.
type GCPPerimeterProbing struct {
	Attempts   IntRange `yaml:"attempts" req:"1" doc:"Denied calls of one incident, 1 to 100."`
	GapSeconds Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two calls."`
}

var (
	gcpNumericIDRe = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	// gcpPerimeterRe is a service perimeter name: "must begin with a letter and only include alphanumeric and '_'",
	// up to 50 characters (ServicePerimeter.name,
	// https://cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies.servicePerimeters).
	gcpPerimeterRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,49}$`)
	gcpConstraintRe = regexp.MustCompile(`^constraints/[a-zA-Z0-9_.]+$`)
)

// validateGCPAuditStreams checks gcp.audit_streams. The section is filled from the built-in default.yaml when a file
// leaves it out (fillGCPAuditStreams), so it is never nil here unless the gcp section is.
func (v *validator) validateGCPAuditStreams(g *GCP) {
	s := g.AuditStreams
	if s == nil {
		return
	}
	p := "gcp.audit_streams"
	v.rate(p+".system_event", s.SystemEvent.Rate)
	v.mix(p+".system_event.calls", s.SystemEvent.Calls)
	v.rng(p+".system_event.restart_after_seconds", s.SystemEvent.RestartAfterSeconds, 0)
	d := s.Policy
	pp := p + ".policy"
	if !gcpNumericIDRe.MatchString(d.OrganizationID) {
		v.addf(pp+".organization_id", "%q is not a numeric organization id", d.OrganizationID)
	}
	if !gcpNumericIDRe.MatchString(d.AccessPolicy) {
		v.addf(pp+".access_policy", "%q is not a numeric access policy name", d.AccessPolicy)
	}
	if !gcpPerimeterRe.MatchString(d.Perimeter) {
		v.addf(pp+".perimeter", "%q is not a service perimeter name (a letter, then letters, digits and underscores, up to 50)", d.Perimeter)
	}
	v.mix(pp+".calls", d.Calls)
	v.rate(pp+".ci_denials", d.CIDenials.Rate)
	v.irng(pp+".ci_denials.attempts", d.CIDenials.Attempts, 100)
	v.rng(pp+".ci_denials.gap_seconds", d.CIDenials.GapSeconds, 0)
	v.rate(pp+".org_policy_dry_run", d.OrgPolicyDry.Rate)
	if !gcpConstraintRe.MatchString(d.OrgPolicyDry.Constraint) {
		v.addf(pp+".org_policy_dry_run.constraint", "%q is not a constraint name (constraints/<name>)", d.OrgPolicyDry.Constraint)
	}
	v.irng(pp+".perimeter_probe.attempts", d.PerimeterProbe.Attempts, 100)
	v.rng(pp+".perimeter_probe.gap_seconds", d.PerimeterProbe.GapSeconds, 0)
}

// builtinGCPAuditStreams is gcp.audit_streams of the embedded default.yaml, read once.
var builtinGCPAuditStreams = sync.OnceValue(func() *GCPAuditStreams {
	var doc struct {
		GCP struct {
			AuditStreams *GCPAuditStreams `yaml:"audit_streams"`
		} `yaml:"gcp"`
	}
	if err := yaml.Unmarshal(defaultYAML, &doc); err != nil || doc.GCP.AuditStreams == nil {
		panic(fmt.Sprintf("config: embedded default.yaml has no gcp.audit_streams: %v", err)) // a build defect: the embedded file is tested
	}
	return doc.GCP.AuditStreams
})

// fillGCPAuditStreams gives a configuration whose gcp section has no audit_streams (any file written before the gcp
// source wrote these streams) the built-in section, so it keeps loading and gets the same streams as the default.
// A copy: the built-in value is shared.
func fillGCPAuditStreams(c *Config) {
	if c.GCP == nil || c.GCP.AuditStreams != nil {
		return
	}
	b := *builtinGCPAuditStreams()
	b.SystemEvent.Calls = append([]Weighted(nil), b.SystemEvent.Calls...)
	b.Policy.Calls = append([]Weighted(nil), b.Policy.Calls...)
	c.GCP.AuditStreams = &b
}
