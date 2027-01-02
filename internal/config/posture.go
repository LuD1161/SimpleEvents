package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"

	yaml "go.yaml.in/yaml/v3"
)

// ---------------------------------------------------------------- posture drift: settings weakened by hand

// PostureDrift shapes the posture_drift scenario: a person in the console weakens the security settings of a
// set of resources, one change after another, each the documented setting that turns a protection off (a public
// ACL grant, a privileged container, a GuardDuty feature disabled, a role anyone can assume). Every weakening
// record carries the posture checks it breaks as its detections. Which changes an incident makes, the gaps
// between them and the values they write are these keys; how each change is written is the source's mechanics.
type PostureDrift struct {
	Changes           []string `yaml:"changes" req:"1" doc:"Changes each incident makes, in order; the built-in configuration lists every one (docs/config.md). A change that needs a resource the incident has not made yet makes it first (a bucket, a role, a security group, a function)."`
	GapSeconds        Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two records of an incident."`
	PermissionSet     string   `yaml:"permission_set" req:"1" doc:"IAM Identity Center permission set of the person who makes the changes, from aws.sso_permission_sets. It must allow writes to IAM: AdministratorAccess."`
	NamePrefix        string   `yaml:"name_prefix" req:"1" doc:"Prefix of the names of the resources an incident creates (<prefix>-<hex>): lowercase letters, digits and hyphens, 3 to 20 characters."`
	HostCIDR          string   `yaml:"host_cidr" req:"1" doc:"Public /32 a security group rule admits on every port (ingress from one internet address). A documentation (RFC 5737) address unless --allow-real-values."`
	WideCIDR          string   `yaml:"wide_cidr" req:"1" doc:"Wide public range a security group rule admits on SSH (not 0.0.0.0/0). Synthetic values allow at most a documentation (RFC 5737) /24; a wider range such as a /8 needs --allow-real-values."`
	ExternalAccount   string   `yaml:"external_account" req:"1" doc:"Account id outside the organization that a new role trusts (the cross-account ReadOnlyAccess change). 12 digits, one repeated digit unless --allow-real-values, and not one of aws.accounts."`
	HTTPEndpoint      string   `yaml:"http_endpoint" req:"1" doc:"Plain http:// URL an SNS subscription delivers to (no TLS). Its host must be under a reserved example domain unless --allow-real-values."`
	DeprecatedRuntime string   `yaml:"deprecated_runtime" req:"1" doc:"Lambda runtime identifier a new function is created with: one past its deprecation date that Lambda still lets you create functions with (python3.9: deprecated 2025-12-15, function creation blocked from 2027-07-29, https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html)."`
	IAMGroup          string   `yaml:"iam_group" req:"1" doc:"Existing IAM group AdministratorAccess is attached to."`
	AuditRole         string   `yaml:"audit_role" req:"1" doc:"Existing role the security team audits the account with: SecurityAudit is detached from it."`
	// The settings below were added after the scenario first shipped: left out, each takes the built-in value, so
	// a configuration written before them still loads.
	TrailBucket          string   `yaml:"trail_bucket,omitempty" doc:"Bucket the account's trail (aws.resources trails) delivers to, as UpdateTrail answers it. Left out: example-prod-logs."`
	EgressCIDR           string   `yaml:"egress_cidr,omitempty" doc:"Private range an ordinary outbound security group rule allows (the harmless egress change). Left out: 10.20.0.0/16."`
	EgressPort           int      `yaml:"egress_port,omitempty" doc:"TCP port of that ordinary outbound rule, 1 to 65535. Left out: 443."`
	LaunchTemplate       string   `yaml:"launch_template,omitempty" doc:"Existing launch template a new version is added to. Left out: web-asg."`
	ECSCluster           string   `yaml:"ecs_cluster,omitempty" doc:"Existing ECS cluster of the service the ECS service changes update. Left out: prod-apps."`
	ECSService           string   `yaml:"ecs_service,omitempty" doc:"Existing Fargate service on that cluster. Left out: web."`
	GuardDutyFeaturesOff []string `yaml:"guardduty_features_off,omitempty" doc:"GuardDuty features a detector created in a new Region turns off (the features-off change), from S3_DATA_EVENTS, EKS_AUDIT_LOGS, EBS_MALWARE_PROTECTION, RDS_LOGIN_EVENTS, LAMBDA_NETWORK_LOGS, EKS_RUNTIME_MONITORING, RUNTIME_MONITORING and AI_PROTECTION. Left out: every feature but EKS_RUNTIME_MONITORING, which RUNTIME_MONITORING covers."`
	Alarms               []string `yaml:"alarms,omitempty" doc:"Existing metric alarms a composite alarm combines, at least two. Left out: api-5xx-rate, api-p99-latency."`
	RetiredInstances     []string `yaml:"retired_instances,omitempty" doc:"Two existing RDS instances the delete changes remove: the first with a final snapshot (harmless), the second without one. Left out: reports-db, analytics-db."`
	NoncurrentDays       int      `yaml:"noncurrent_days,omitempty" doc:"Days an ordinary lifecycle rule keeps noncurrent object versions. Left out: 90."`
	WeakNoncurrentDays   int      `yaml:"weak_noncurrent_days,omitempty" doc:"Days the weakened lifecycle rule keeps noncurrent object versions: at least 1 and fewer than noncurrent_days. Left out: 1."`
	ExternalBucket       string   `yaml:"external_bucket,omitempty" doc:"Bucket in external_account that the cross-account replication change copies to. Left out: partner-replica-example."`
}

// PostureDriftChanges are the changes posture_drift can make, in the order the built-in configuration lists
// them. The aws source writes each one; TestPostureChangesHaveBuilders checks it knows every name.
var PostureDriftChanges = []string{
	"s3_public_access_block_off", "s3_acls_enabled", "s3_acl_all_users_read", "s3_acl_authenticated_users_write",
	"s3_acl_grant_header_write", "s3_mfa_delete_off", "s3_access_point_public",
	"ecs_privileged_container", "ecs_host_pid_ipc", "ecs_host_network_root", "ecs_log_blocking_mode",
	"guardduty_runtime_monitoring_off", "guardduty_eks_runtime_monitoring_off", "guardduty_lambda_protection_off",
	"guardduty_rds_protection_off", "guardduty_ai_protection_off",
	"launch_template_public_ip", "sg_launch_wizard", "sg_ingress_public_host", "sg_ingress_public_wide",
	"vpc_endpoint_single_subnet", "client_vpn_no_logging", "client_vpn_logging_off", "transit_gateway_auto_accept",
	"transit_gateway_auto_accept_on", "endpoint_service_any_principal", "default_vpc_created", "default_subnet_created",
	"iam_cross_account_readonly", "iam_bedrock_full_access", "iam_cloudshell_full_access", "iam_group_admin",
	"iam_security_audit_detached", "iam_inline_admin", "iam_trust_any_principal", "iam_admin_version_promoted",
	"sns_http_subscription",
	"aurora_mysql_no_backtrack", "docdb_cluster_weak", "neptune_cluster_weak", "rds_read_replica_public",
	"rds_restore_snapshot_public", "rds_restore_pitr_public", "rds_restore_s3_unencrypted",
	"rds_cluster_restore_s3_unencrypted", "rds_cluster_pitr_unprotected",
	"bedrock_agent_no_guardrail", "bedrock_agent_guardrail_removed",
	"lambda_deprecated_runtime", "lambda_url_cors_any_origin",
	// Harmless forms of a call (no detection) next to the weakening forms of the same call.
	"cloudtrail_log_validation_on", "cloudtrail_log_validation_off", "cloudtrail_multi_region_off",
	"sg_egress_internal", "sg_egress_internet_all", "launch_template_version_hardened", "launch_template_version_imdsv1_public_ip",
	"snapshot_block_public_access_on", "snapshot_block_public_access_off", "vpc_endpoint_route_table_added", "vpc_endpoint_policy_full_access",
	"route_private_to_nat", "route_private_to_internet_gateway", "ecs_service_deploy", "ecs_service_public_ip",
	"guardduty_detector_created", "guardduty_detector_features_off", "iam_mfa_device_replaced", "iam_mfa_deactivated",
	"iam_group_inline_scoped", "iam_group_inline_admin", "cloudwatch_composite_alarm", "cloudwatch_composite_alarm_actions_off",
	"rds_delete_final_snapshot", "rds_delete_no_final_snapshot", "s3_bucket_created", "s3_bucket_created_public_read",
	"s3_lifecycle_noncurrent_kept", "s3_lifecycle_noncurrent_short", "s3_replication_same_account", "s3_replication_cross_account",
}

// GuardDutyFeatures are the detector features guardduty_features_off may name (API_DetectorFeatureConfiguration.html).
var GuardDutyFeatures = []string{"S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS",
	"EKS_RUNTIME_MONITORING", "RUNTIME_MONITORING", "AI_PROTECTION"}

var (
	namePrefixRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,18}[a-z0-9]$`)
	lambdaRuntimeRe = regexp.MustCompile(`^[a-z][a-z0-9.]*[0-9x]$`)
	resourceNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

// PostureDriftSettings returns aws.scenarios.posture_drift, or the built-in values when the configuration leaves
// it (or aws.scenarios) out.
func (a AWS) PostureDriftSettings() PostureDrift {
	def := *defaultAWSScenarios().PostureDrift
	if a.Scenarios == nil || a.Scenarios.PostureDrift == nil {
		return def
	}
	return a.Scenarios.PostureDrift.filled(def)
}

// filled is p with every optional setting it leaves out taken from def.
func (p PostureDrift) filled(def PostureDrift) PostureDrift {
	fill := func(s *string, d string) {
		if *s == "" {
			*s = d
		}
	}
	fill(&p.TrailBucket, def.TrailBucket)
	fill(&p.EgressCIDR, def.EgressCIDR)
	fill(&p.LaunchTemplate, def.LaunchTemplate)
	fill(&p.ECSCluster, def.ECSCluster)
	fill(&p.ECSService, def.ECSService)
	fill(&p.ExternalBucket, def.ExternalBucket)
	if p.EgressPort == 0 {
		p.EgressPort = def.EgressPort
	}
	if p.NoncurrentDays == 0 {
		p.NoncurrentDays = def.NoncurrentDays
	}
	if p.WeakNoncurrentDays == 0 {
		p.WeakNoncurrentDays = def.WeakNoncurrentDays
	}
	if p.GuardDutyFeaturesOff == nil {
		p.GuardDutyFeaturesOff = def.GuardDutyFeaturesOff
	}
	if p.Alarms == nil {
		p.Alarms = def.Alarms
	}
	if p.RetiredInstances == nil {
		p.RetiredInstances = def.RetiredInstances
	}
	return p
}

// defaultPostureDrift is the built-in aws.scenarios.posture_drift block, decoded from default.yaml without
// validation. The validator fills a configuration's omitted settings from it before checking them, so rules that
// tie two settings together see the values the run will use. (Default() validates, so the validator cannot call
// it; the built-in block itself is checked when Default() parses default.yaml.)
var defaultPostureDrift = sync.OnceValue(func() PostureDrift {
	var d struct {
		AWS struct {
			Scenarios struct {
				PostureDrift PostureDrift `yaml:"posture_drift"`
			} `yaml:"scenarios"`
		} `yaml:"aws"`
	}
	if err := yaml.Unmarshal(defaultYAML, &d); err != nil {
		panic(err) // the embedded file is tested; failing here is a build defect
	}
	return d.AWS.Scenarios.PostureDrift
})

// postureDrift checks aws.scenarios.posture_drift after filling the settings it leaves out with the built-in
// values, the settings the run uses (AWS.PostureDriftSettings).
func (v *validator) postureDrift(path string, p PostureDrift) {
	p = p.filled(defaultPostureDrift())
	if len(p.Changes) == 0 {
		v.addf(path+".changes", "needs at least one change")
	}
	seen := map[string]bool{}
	for _, ch := range p.Changes {
		switch {
		case !contains(PostureDriftChanges, ch):
			v.addf(path+".changes", "%q is not a posture_drift change (the built-in configuration lists them all)", ch)
		case seen[ch]:
			v.addf(path+".changes", "%q is listed twice", ch)
		}
		seen[ch] = true
	}
	v.rng(path+".gap_seconds", p.GapSeconds, 0)
	if p.PermissionSet != "AdministratorAccess" {
		// PowerUserAccess denies iam:*, and ReadOnlyAccess every write: the IAM changes would be refused.
		v.addf(path+".permission_set", "must be AdministratorAccess (the incident writes to IAM), got %q", p.PermissionSet)
	}
	if !namePrefixRe.MatchString(p.NamePrefix) {
		v.addf(path+".name_prefix", "must be 3 to 20 lowercase letters, digits or hyphens, starting with a letter, got %q", p.NamePrefix)
	}
	v.posturePrefix(path+".host_cidr", p.HostCIDR, 32, 32)
	v.posturePrefix(path+".wide_cidr", p.WideCIDR, 1, 24)
	switch {
	case !digits12.MatchString(p.ExternalAccount):
		v.addf(path+".external_account", "%q is not a 12-digit account id", p.ExternalAccount)
	default:
		v.synthetic(path+".external_account", syntheticNumber(p.ExternalAccount), "%q looks like a real account id; synthetic ids repeat one digit (333333333333)", p.ExternalAccount)
		for _, a := range v.c.AWS.Accounts {
			if a.ID == p.ExternalAccount {
				v.addf(path+".external_account", "%q is one of aws.accounts; the role must trust an account outside the organization", p.ExternalAccount)
			}
		}
	}
	if u, err := url.Parse(p.HTTPEndpoint); err != nil || u.Scheme != "http" || u.Host == "" {
		v.addf(path+".http_endpoint", "must be an http:// URL (an unencrypted endpoint), got %q", p.HTTPEndpoint)
	} else {
		v.synthetic(path+".http_endpoint", SyntheticDomain(u.Hostname()), "%q is not under a reserved example domain", p.HTTPEndpoint)
	}
	if !lambdaRuntimeRe.MatchString(p.DeprecatedRuntime) {
		v.addf(path+".deprecated_runtime", "%q is not a Lambda runtime identifier such as python3.9", p.DeprecatedRuntime)
	}
	for _, f := range []struct{ key, val string }{{"iam_group", p.IAMGroup}, {"audit_role", p.AuditRole}} {
		if f.val == "" || strings.ContainsAny(f.val, "/: ") {
			v.addf(path+"."+f.key, "must be an IAM name, got %q", f.val)
		}
	}
	v.postureDriftAdded(path, p)
}

// postureDriftAdded checks the settings of the changes added after the scenario first shipped. Each is optional:
// p is already filled, so a setting left out is checked as the built-in value it takes, and the rules that tie
// two settings together (noncurrent_days and weak_noncurrent_days) compare the values the run uses.
func (v *validator) postureDriftAdded(path string, p PostureDrift) {
	names := []struct{ key, val string }{{"trail_bucket", p.TrailBucket}, {"launch_template", p.LaunchTemplate}, {"ecs_cluster", p.ECSCluster},
		{"ecs_service", p.ECSService}, {"external_bucket", p.ExternalBucket}}
	for _, f := range names {
		if !resourceNameRe.MatchString(f.val) {
			v.addf(path+"."+f.key, "must be a resource name (letters, digits, dots, hyphens or underscores, 1 to 63 characters), got %q", f.val)
		}
	}
	if e, err := netip.ParsePrefix(p.EgressCIDR); err != nil || !e.Addr().Is4() || !e.Addr().IsPrivate() || e.Masked() != e {
		v.addf(path+".egress_cidr", "must be a private IPv4 range such as 10.20.0.0/16, got %q", p.EgressCIDR)
	}
	if p.EgressPort < 1 || p.EgressPort > 65535 {
		v.addf(path+".egress_port", "must be a port from 1 to 65535, got %d", p.EgressPort)
	}
	if len(p.GuardDutyFeaturesOff) == 0 {
		v.addf(path+".guardduty_features_off", "needs at least one feature")
	}
	for _, f := range p.GuardDutyFeaturesOff {
		if !contains(GuardDutyFeatures, f) {
			v.addf(path+".guardduty_features_off", "%q is not a GuardDuty detector feature (%s)", f, strings.Join(GuardDutyFeatures, ", "))
		}
	}
	if len(p.Alarms) < 2 {
		v.addf(path+".alarms", "a composite alarm combines at least two alarms, got %d", len(p.Alarms))
	}
	if len(p.RetiredInstances) != 2 || p.RetiredInstances[0] == p.RetiredInstances[1] {
		v.addf(path+".retired_instances", "must name two different RDS instances, got %v", p.RetiredInstances)
	}
	for _, list := range []struct {
		key  string
		vals []string
	}{{"alarms", p.Alarms}, {"retired_instances", p.RetiredInstances}} {
		for _, n := range list.vals {
			if !resourceNameRe.MatchString(n) {
				v.addf(path+"."+list.key, "%q is not a resource name", n)
			}
		}
	}
	// A value left out is the built-in one, so setting only one of the two can still break the rule: the message
	// says which values were compared.
	switch {
	case p.NoncurrentDays < 1 || p.WeakNoncurrentDays < 1:
		v.addf(path+".noncurrent_days", "days must be at least 1, got noncurrent_days %d and weak_noncurrent_days %d", p.NoncurrentDays, p.WeakNoncurrentDays)
	case p.WeakNoncurrentDays >= p.NoncurrentDays:
		d := defaultPostureDrift()
		v.addf(path+".weak_noncurrent_days", "must be fewer than noncurrent_days (%d), got %d; a value left out takes the built-in one (noncurrent_days %d, weak_noncurrent_days %d)",
			p.NoncurrentDays, p.WeakNoncurrentDays, d.NoncurrentDays, d.WeakNoncurrentDays)
	}
}

// posturePrefix checks an IPv4 CIDR of posture_drift: a public range of minBits to maxBits bits, inside the
// documentation ranges unless real-looking values are allowed.
func (v *validator) posturePrefix(path, s string, minBits, maxBits int) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		v.addf(path, "%q is not a CIDR range: %v", s, err)
	case !p.Addr().Is4():
		v.addf(path, "%q: only IPv4 ranges are supported", s)
	case p.Masked() != p:
		v.addf(path, "%q has host bits set; did you mean %s?", s, p.Masked())
	case p.Bits() < minBits || p.Bits() > maxBits:
		v.addf(path, "%q must be a /%s", s, bitsText(minBits, maxBits))
	case p.Addr().IsPrivate() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast():
		v.addf(path, "%q is not a public range", s)
	default:
		v.synthetic(path, SyntheticPrefix(p), "%q is outside the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)", s)
	}
}

func bitsText(lo, hi int) string {
	if lo == hi {
		return fmt.Sprint(lo)
	}
	return fmt.Sprintf("%d to /%d", lo, hi)
}
