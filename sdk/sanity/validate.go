package sanity

// Exported validators for single values. The event rules use them, and the configuration validation can call
// them for the values a configuration file supplies (account ids, CIDRs, e-mail addresses, ARNs). Each Valid*
// function returns nil for a well-formed value and an error saying what is wrong otherwise; each Synthetic*
// function reports whether a value is one of the reserved, documentation-only values synthetic data may use.

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	accountRe   = regexp.MustCompile(`^[0-9]{12}$`)
	uuidRe      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	accessKeyRe = regexp.MustCompile(`^(AKIA|ASIA)[A-Z2-7]{16}$`)
	// Email: a practical subset of RFC 5322 addr-spec, the form directories and audit logs carry.
	emailRe   = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*@([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$`)
	gcpProjRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	gcpNumRe  = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	bucketRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	iamNameRe = regexp.MustCompile(`^[\w+=,.@-]{1,128}$`)
	iamPathRe = regexp.MustCompile(`^(/[\x21-\x7e]+)*$`)
	// ec2InstanceRole is the role EC2 names in the credentials of an instance profile, as CloudTrail logs them: an
	// AssumedRole under it (assumed-role/aws:ec2-instance/<instance id>) whose sessionIssuer is a role of that name.
	ec2InstanceRole      = "aws:ec2-instance"
	sgIDRe               = regexp.MustCompile(`^sg-([0-9a-f]{8}|[0-9a-f]{17})$`)
	instanceRe           = regexp.MustCompile(`^i-([0-9a-f]{8}|[0-9a-f]{17})$`)
	managedInstanceHexRe = regexp.MustCompile(`^[0-9a-f]{17}$`)
	// lambdaRe is a Lambda resource as its coverage run logs them: a function (with a version or alias, and a
	// durable execution of it under /durable-execution/<name>/<id>), a layer (with a version), an event source
	// mapping (a UUID), a code signing config (csc- and 17 hex digits) or a capacity provider.
	lambdaRe = regexp.MustCompile(`^(function:[A-Za-z0-9_-]{1,64}(:(\$LATEST|[A-Za-z0-9_-]+))?(/durable-execution/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+)?` +
		`|layer:[A-Za-z0-9_-]{1,140}(:[0-9]+)?|event-source-mapping:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}` +
		`|code-signing-config:csc-[0-9a-f]{17}|capacity-provider:[A-Za-z0-9_-]{1,140})$`)
	secretRe = regexp.MustCompile(`^secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$`)
	kmsRe    = regexp.MustCompile(`^(key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|key/mrk-[0-9a-f]{32}|alias/[A-Za-z0-9/_-]+)$`)
)

// awsRegions are the AWS commercial, China and GovCloud Regions
// (https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html).
var awsRegions = map[string]bool{
	"us-east-1": true, "us-east-2": true, "us-west-1": true, "us-west-2": true,
	"af-south-1": true, "ap-east-1": true, "ap-east-2": true, "ap-south-1": true, "ap-south-2": true,
	"ap-northeast-1": true, "ap-northeast-2": true, "ap-northeast-3": true,
	"ap-southeast-1": true, "ap-southeast-2": true, "ap-southeast-3": true, "ap-southeast-4": true,
	"ap-southeast-5": true, "ap-southeast-6": true, "ap-southeast-7": true,
	"ca-central-1": true, "ca-west-1": true,
	"eu-central-1": true, "eu-central-2": true, "eu-west-1": true, "eu-west-2": true, "eu-west-3": true,
	"eu-north-1": true, "eu-south-1": true, "eu-south-2": true,
	"il-central-1": true, "me-central-1": true, "me-south-1": true, "mx-central-1": true, "sa-east-1": true,
	"cn-north-1": true, "cn-northwest-1": true, "us-gov-east-1": true, "us-gov-west-1": true,
}

// docRanges are the RFC 5737 IPv4 documentation ranges, plus the RFC 3849 IPv6 documentation prefix.
var docRanges = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}

// ValidAccountID checks an AWS account id: exactly 12 digits
// (https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html).
func ValidAccountID(s string) error {
	if !accountRe.MatchString(s) {
		return fmt.Errorf("account id %q is not 12 digits", s)
	}
	return nil
}

// ValidRegion checks an AWS Region code against the published list.
func ValidRegion(s string) error {
	if !awsRegions[s] {
		return fmt.Errorf("%q is not an AWS Region", s)
	}
	return nil
}

// ValidUUID checks a lowercase, hyphenated RFC 9562 UUID.
func ValidUUID(s string) error {
	if !uuidRe.MatchString(s) {
		return fmt.Errorf("%q is not a lowercase hyphenated UUID", s)
	}
	return nil
}

// ValidAccessKeyID checks an AWS access key id: AKIA (long-term) or ASIA (temporary) and 16 base32 characters
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids).
func ValidAccessKeyID(s string) error {
	if !accessKeyRe.MatchString(s) {
		return fmt.Errorf("access key id %q is not AKIA/ASIA followed by 16 characters A-Z, 2-7", s)
	}
	return nil
}

// ValidEmail checks the user@domain form.
func ValidEmail(s string) error {
	if !emailRe.MatchString(s) {
		return fmt.Errorf("%q is not an e-mail address", s)
	}
	return nil
}

// ValidCIDR checks an IPv4 or IPv6 prefix in canonical form (no host bits set).
func ValidCIDR(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("%q is not a CIDR prefix", s)
	}
	if p.Masked() != p {
		return fmt.Errorf("%q has host bits set; the network is %s", s, p.Masked())
	}
	return nil
}

// ValidGCPProjectID checks a Google Cloud project id: 6-30 characters, lowercase letters, digits and hyphens,
// starting with a letter and not ending with a hyphen
// (https://cloud.google.com/resource-manager/docs/creating-managing-projects#before_you_begin).
func ValidGCPProjectID(s string) error {
	if !gcpProjRe.MatchString(s) {
		return fmt.Errorf("%q is not a GCP project id (6-30 of a-z, 0-9, -, starting with a letter)", s)
	}
	return nil
}

// ValidGCPProjectNumber checks a Google Cloud project number: a positive decimal integer.
func ValidGCPProjectNumber(s string) error {
	if !gcpNumRe.MatchString(s) {
		return fmt.Errorf("%q is not a GCP project number", s)
	}
	return nil
}

// ARN is a parsed Amazon Resource Name.
type ARN struct{ Partition, Service, Region, Account, Resource string }

// ParseARN splits s into its six colon-separated parts
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html). It checks only the outline.
func ParseARN(s string) (ARN, error) {
	p := strings.SplitN(s, ":", 6)
	if len(p) != 6 || p[0] != "arn" {
		return ARN{}, fmt.Errorf("%q is not arn:partition:service:region:account-id:resource", s)
	}
	a := ARN{p[1], p[2], p[3], p[4], p[5]}
	switch a.Partition {
	case "aws", "aws-cn", "aws-us-gov":
	default:
		return a, fmt.Errorf("%q: unknown partition %q", s, a.Partition)
	}
	if a.Service == "" || a.Resource == "" {
		return a, fmt.Errorf("%q: empty service or resource", s)
	}
	return a, nil
}

// ValidARN checks an ARN against the documented resource syntax of the services the generator emits: IAM
// (role, user, group, policy including AWS managed policies under account "aws", instance-profile, mfa,
// oidc-provider, saml-provider, root), STS (assumed-role, federated-user), S3 (bucket, object), Lambda
// (function), SSM (parameter, document, managed-instance, association, maintenance window, ...), EC2 (instance,
// security-group), KMS (key, alias), Secrets Manager (secret) and
// CloudTrail (trail). Global services (IAM, STS, S3) carry no Region; regional ones need a valid Region and an
// account id. An ARN of another service is checked only in outline.
// Sources: https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html
func ValidARN(s string) error {
	a, err := ParseARN(s)
	if err != nil {
		return err
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%q: "+format, append([]any{s}, args...)...)
	}
	global := func() error {
		if a.Region != "" {
			return bad("%s is a global service: the region field must be empty", a.Service)
		}
		return nil
	}
	regional := func() error {
		if err := ValidRegion(a.Region); err != nil {
			return bad("%v", err)
		}
		if err := ValidAccountID(a.Account); err != nil {
			return bad("%v", err)
		}
		return nil
	}
	pathName := func(rest string) error { // [/path/]name
		i := strings.LastIndexByte(rest, '/')
		path, name := "", rest
		if i >= 0 {
			path, name = "/"+rest[:i], rest[i+1:]
		}
		if !iamNameRe.MatchString(name) || (path != "/" && !iamPathRe.MatchString(path)) {
			return bad("invalid IAM path or name %q", rest)
		}
		return nil
	}
	switch a.Service {
	case "iam":
		if err := global(); err != nil {
			return err
		}
		typ, rest, _ := strings.Cut(a.Resource, "/")
		if a.Account == "aws" {
			if typ != "policy" {
				return bad(`account "aws" holds only AWS managed policies`)
			}
			return pathName(rest)
		}
		if err := ValidAccountID(a.Account); err != nil {
			return bad("%v", err)
		}
		switch typ {
		case "root":
			if rest != "" {
				return bad("root takes no name")
			}
			return nil
		case "role", "user", "group", "policy", "instance-profile", "mfa", "server-certificate":
			if rest == "" {
				return bad("%s needs a name", typ)
			}
			if typ == "role" && rest == ec2InstanceRole {
				return nil
			}
			return pathName(rest)
		case "oidc-provider", "saml-provider":
			if rest == "" {
				return bad("%s needs a name", typ)
			}
			return nil
		}
		return bad("unknown IAM resource type %q", typ)
	case "sts":
		if err := global(); err != nil {
			return err
		}
		if err := ValidAccountID(a.Account); err != nil {
			return bad("%v", err)
		}
		parts := strings.Split(a.Resource, "/")
		switch {
		case parts[0] == "assumed-role" && len(parts) == 3 && (iamNameRe.MatchString(parts[1]) || parts[1] == ec2InstanceRole) && parts[2] != "":
			return nil
		case parts[0] == "federated-user" && len(parts) == 2 && iamNameRe.MatchString(parts[1]):
			return nil
		}
		return bad("STS resource must be assumed-role/<role>/<session> or federated-user/<name>")
	case "s3":
		if a.Region != "" || a.Account != "" {
			return bad("an S3 bucket or object ARN has empty region and account fields")
		}
		bucket, _, _ := strings.Cut(a.Resource, "/")
		if !bucketRe.MatchString(bucket) || strings.Contains(bucket, "..") {
			return bad("invalid bucket name %q", bucket)
		}
		return nil
	case "lambda":
		if err := regional(); err != nil {
			return err
		}
		if !lambdaRe.MatchString(a.Resource) {
			return bad("Lambda resource must be function:<name>[:qualifier][/durable-execution/<name>/<id>], layer:<name>[:version], event-source-mapping:<uuid>, code-signing-config:csc-<17 hex> or capacity-provider:<name>")
		}
		return nil
	case "ssm":
		if a.Account == "" && strings.HasPrefix(a.Resource, "parameter/aws/") { // a public parameter of AWS's (aws/service/...), shared by every account: its ARN names none
			if err := ValidRegion(a.Region); err != nil {
				return bad("%v", err)
			}
			return nil
		}
		if err := regional(); err != nil {
			return err
		}
		if a.Resource == "*" { // every resource of the service in the account, as a list call's record names them
			return nil
		}
		typ, rest, _ := strings.Cut(a.Resource, "/")
		switch typ {
		case "parameter":
			if rest == "" || strings.HasPrefix(rest, "/") {
				return bad("SSM parameter ARN must be parameter/<name>, the leading slash of a hierarchical name dropped")
			}
		case "managed-instance":
			if !strings.HasPrefix(rest, "mi-") || !managedInstanceHexRe.MatchString(strings.TrimPrefix(rest, "mi-")) {
				return bad("SSM managed instance ARN must be managed-instance/mi-<17 hex digits>")
			}
		case "managed-instance-inventory":
			if (!strings.HasPrefix(rest, "mi-") || !managedInstanceHexRe.MatchString(strings.TrimPrefix(rest, "mi-"))) && !instanceRe.MatchString(rest) {
				return bad("SSM inventory ARN must be managed-instance-inventory/<instance id>")
			}
		case "document", "opsmetadata", "opsitem", "resource-data-sync", "servicesetting", "cloud-connector", "association", "maintenancewindow", "patchbaseline", "automation-execution", "session":
			if rest == "" {
				return bad("SSM %s ARN must be %s/<name or id>", typ, typ)
			}
		default:
			return bad("unknown SSM resource type %q", typ)
		}
		return nil
	case "ec2":
		if err := regional(); err != nil {
			return err
		}
		typ, id, _ := strings.Cut(a.Resource, "/")
		switch typ {
		case "instance":
			if !instanceRe.MatchString(id) {
				return bad("instance id %q is not i- followed by 8 or 17 hex digits", id)
			}
		case "security-group":
			if !sgIDRe.MatchString(id) {
				return bad("security group id %q is not sg- followed by 8 or 17 hex digits", id)
			}
		default:
			if id == "" {
				return bad("EC2 resource must be <type>/<id>")
			}
		}
		return nil
	case "kms":
		if err := regional(); err != nil {
			return err
		}
		if !kmsRe.MatchString(a.Resource) {
			return bad("KMS resource must be key/<key-id> or alias/<name>")
		}
		return nil
	case "secretsmanager":
		if err := regional(); err != nil {
			return err
		}
		if !secretRe.MatchString(a.Resource) {
			return bad("secret ARN must end in secret:<name>-<6 random characters>")
		}
		return nil
	case "cloudtrail":
		if err := regional(); err != nil {
			return err
		}
		// A trail, a dashboard and a channel are named (AWS's own channels under aws-service-channel/<service>); an
		// event data store, a channel of the account and an import job are ids, as the coverage capture names them.
		typ, rest, _ := strings.Cut(a.Resource, "/")
		switch typ {
		case "trail", "eventdatastore", "channel", "dashboard", "import":
			if rest == "" || strings.HasSuffix(rest, "/") {
				return bad("CloudTrail %s ARN must be %s/<name or id>", typ, typ)
			}
		default:
			return bad("CloudTrail resource must be trail/, eventdatastore/, channel/, dashboard/ or import/<name or id>")
		}
		return nil
	case "cloudformation":
		if err := regional(); err != nil {
			return err
		}
		typ, rest, _ := strings.Cut(a.Resource, "/")
		switch typ {
		// stack/<name>/<id>, changeSet/<name>/<id>, stackset/<name>:<id> (the id after a colon), type/<RESOURCE|hook|MODULE>/<name>[/*],
		// resourceScan/<id>, generatedTemplate/<id>, stackset-target; a trailing /* or :* stands for every resource of the type.
		case "stack", "changeSet", "stackset", "type", "resourceScan", "generatedTemplate", "stackset-target":
			if rest == "" {
				return bad("CloudFormation %s ARN must be %s/<name or id>", typ, typ)
			}
		default:
			return bad("unknown CloudFormation resource type %q", typ)
		}
		return nil
	}
	return nil
}

// SyntheticDomain reports whether d is a reserved example domain (RFC 2606, RFC 6761): example.com, example.net,
// example.org or a subdomain, or a name under .example, .test, .invalid or .localhost.
func SyntheticDomain(d string) bool {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	for _, r := range []string{"example.com", "example.net", "example.org"} {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	for _, t := range []string{".example", ".test", ".invalid", ".localhost"} {
		if strings.HasSuffix(d, t) || d == t[1:] {
			return true
		}
	}
	return false
}

// SyntheticEmail reports whether the domain of address s is a reserved example domain.
func SyntheticEmail(s string) bool {
	_, d, ok := strings.Cut(s, "@")
	return ok && SyntheticDomain(d)
}

// SyntheticIP reports whether a lies in an RFC 5737 (IPv4) or RFC 3849 (IPv6) documentation range.
func SyntheticIP(a netip.Addr) bool {
	a = a.Unmap()
	for _, r := range docRanges {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// SyntheticPrefix reports whether every address of p lies in one documentation range.
func SyntheticPrefix(p netip.Prefix) bool {
	for _, r := range docRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// SyntheticASN reports whether n is an autonomous system number reserved for documentation by RFC 5398:
// 64496-64511 (16-bit) and 65536-65551 (32-bit).
func SyntheticASN(n int64) bool {
	return (n >= 64496 && n <= 64511) || (n >= 65536 && n <= 65551)
}

// DocumentationAccounts are the AWS account ids the AWS documentation uses in its examples (another account a
// resource is shared with, another account a key belongs to): synthetic by convention, as the RFC 5737
// addresses are. An API run names one where its capture named the test account's other account.
var DocumentationAccounts = []string{"123456789012", "111122223333", "444455556666"}

// SyntheticAccount reports whether id is one of the AWS documentation's example accounts.
func SyntheticAccount(id string) bool {
	for _, a := range DocumentationAccounts {
		if a == id {
			return true
		}
	}
	return false
}
