package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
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
}

var (
	namePrefixRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,18}[a-z0-9]$`)
	lambdaRuntimeRe = regexp.MustCompile(`^[a-z][a-z0-9.]*[0-9x]$`)
)

// PostureDriftSettings returns aws.scenarios.posture_drift, or the built-in values when the configuration leaves
// it (or aws.scenarios) out.
func (a AWS) PostureDriftSettings() PostureDrift {
	if a.Scenarios != nil && a.Scenarios.PostureDrift != nil {
		return *a.Scenarios.PostureDrift
	}
	return *defaultAWSScenarios().PostureDrift
}

func (v *validator) postureDrift(path string, p PostureDrift) {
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
