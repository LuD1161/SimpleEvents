package config

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // time zones resolve the same on hosts without a zoneinfo database
)

// Synthetic value rules. Real-looking values are rejected unless Options.AllowReal is set.
var (
	// RFC 5737 documentation ranges: the only addresses synthetic data may use.
	docRanges = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24")}
	// RFC 2606 / RFC 6761 reserved names.
	reservedDomains = []string{"example.com", "example.net", "example.org"}
	reservedTLDs    = []string{".example", ".test", ".invalid", ".localhost"}

	handleRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	countryCodeRe = regexp.MustCompile(`^[A-Z]{2}$`)
	saNameRe      = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`) // IAM service account ids: 6 to 30 characters
	digits12      = regexp.MustCompile(`^[0-9]{12}$`)
	hex16         = regexp.MustCompile(`^[0-9a-f]{16}$`)
	hostRe        = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)
	nameRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
	repoRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$`)
	digitsRe      = regexp.MustCompile(`^[0-9]+$`)
	custIDRe      = regexp.MustCompile(`^C[0-9A-Za-z]{6,}$`)
	envs          = []string{"prod", "staging"}
	allowHint     = " (pass --allow-real-values to accept values that look real)"
)

// SyntheticDomain reports whether d is a reserved example domain (or a subdomain of one).
func SyntheticDomain(d string) bool {
	d = strings.ToLower(d)
	for _, r := range reservedDomains {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	for _, t := range reservedTLDs {
		if strings.HasSuffix(d, t) {
			return true
		}
	}
	return false
}

// SyntheticPrefix reports whether p lies inside an RFC 5737 documentation range.
func SyntheticPrefix(p netip.Prefix) bool {
	for _, r := range docRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// syntheticNumber is a 12-digit id made of one repeated digit (111111111111) or 123456789012: values no real
// account or project is likely to hold.
func syntheticNumber(s string) bool {
	return s == "123456789012" || strings.Count(s, s[:1]) == len(s)
}

type validator struct {
	*checker
	c    *Config
	opts Options
	// people by handle, locations by name
	people map[string]Person
	locs   map[string]bool
}

func (v *validator) synthetic(path string, ok bool, format string, a ...any) {
	if !ok && !v.opts.AllowReal {
		v.addf(path, format+allowHint, a...)
	}
}

func (v *validator) validate() {
	c := v.c
	if c.Version != 1 {
		v.addf("version", "must be 1, got %d", c.Version)
	}
	if !hostRe.MatchString(c.Company.Domain) {
		v.addf("company.domain", "%q is not a domain name", c.Company.Domain)
	} else {
		v.synthetic("company.domain", SyntheticDomain(c.Company.Domain), "%q is not a reserved example domain (example.com, example.net, example.org, or under .example, .test, .invalid)", c.Company.Domain)
	}
	v.validateLocations()
	v.validatePeople()
	v.validateNetworks()
	v.validateHours()
	v.validateDeliveryHTTP()
	for i, r := range c.CIRepos {
		p := fmt.Sprintf("ci_repos[%d]", i)
		if !repoRe.MatchString(r.Repo) {
			v.addf(p+".repo", "%q is not owner/name", r.Repo)
		}
		if !strings.HasPrefix(r.Ref, "refs/") {
			v.addf(p+".ref", "%q is not a git ref (refs/heads/...)", r.Ref)
		}
	}
	if len(c.CIRepos) == 0 {
		v.addf("ci_repos", "needs at least one repository")
	}
	v.shares("github_oidc", false, share{"immutable_subject_share", c.GitHubOIDC.ImmutableSubjectShare},
		share{"session_name_convention_share", c.GitHubOIDC.SessionNameShare})
	if c.AWS != nil {
		v.validateAWS()
	}
	if c.GCP != nil {
		v.validateGCP()
		v.validateGCPNetwork()
		v.validateGCPCloudSQL()
	}
	if c.Okta != nil {
		v.validateOkta()
	}
	if c.GitHub != nil {
		g := c.GitHub
		if !nameRe.MatchString(g.Org) {
			v.addf("github.org", "%q is not an organization name", g.Org)
		} else {
			v.synthetic("github.org", strings.HasPrefix(g.Org, "example"), "%q does not start with \"example\"", g.Org)
		}
		v.unique("github.repos", g.Repos, func(s string) string { return s })
		for i, r := range g.Repos {
			if !nameRe.MatchString(r) || strings.Contains(r, "/") {
				v.addf(fmt.Sprintf("github.repos[%d]", i), "%q is not a repository name", r)
			}
		}
	}
	if c.Workspace != nil && !custIDRe.MatchString(c.Workspace.CustomerID) {
		v.addf("workspace.customer_id", "%q is not a customer id (C followed by letters and digits)", c.Workspace.CustomerID)
	}
	v.validateTraffic()
	v.validateChangeStories()
	if c.Okta != nil && !v.hasActive(func(p Person) bool { return !contains(c.Okta.AdminTeams, p.Team) }) {
		v.addf("people", "the okta source needs at least one active person outside okta.admin_teams")
	}
}

func (v *validator) hasActive(f func(Person) bool) bool {
	for _, p := range v.c.People {
		if !p.Offboarded && f(p) {
			return true
		}
	}
	return false
}

// hasAny reports whether any configured person, offboarded or not, satisfies f.
func (v *validator) hasAny(f func(Person) bool) bool {
	return slices.ContainsFunc(v.c.People, f)
}

// unique reports duplicate keys in a list.
func unique[T any](v *validator, path string, items []T, key func(T) string) map[string]bool {
	seen := map[string]bool{}
	for i, it := range items {
		k := key(it)
		if seen[k] {
			v.addf(fmt.Sprintf("%s[%d]", path, i), "duplicate %q", k)
		}
		seen[k] = true
	}
	return seen
}

func (v *validator) unique(path string, items []string, key func(string) string) {
	unique(v, path, items, key)
}

func (v *validator) validatePeople() {
	v.people = map[string]Person{}
	for i, p := range v.c.People {
		path := fmt.Sprintf("people[%d]", i)
		if !handleRe.MatchString(p.Handle) {
			v.addf(path+".handle", "%q is not a handle (lowercase letters, digits, dot, dash, underscore)", p.Handle)
		}
		if _, dup := v.people[p.Handle]; dup {
			v.addf(path+".handle", "duplicate handle %q", p.Handle)
		}
		v.people[p.Handle] = p
		if strings.TrimSpace(p.Name) == "" {
			v.addf(path+".name", "must not be empty")
		}
		if strings.TrimSpace(p.Team) == "" {
			v.addf(path+".team", "must not be empty")
		}
		if !v.locs[p.Home] {
			v.addf(path+".home", "%q is not a name in locations", p.Home)
		}
		v.leaveTimes(path, p)
	}
	if !v.hasActive(func(Person) bool { return true }) {
		v.addf("people", "needs at least one active (not offboarded) person")
	}
}

func (v *validator) validateNetworks() {
	n := v.c.Networks
	sign := map[string]netip.Prefix{} // the networks people sign in from must not overlap: an address has one owner
	for _, f := range []struct{ key, val string }{{"people", n.People}, {"vpn", n.VPN}, {"carrier", n.Carrier}, {"hotels", n.Hotels},
		{"servers", n.Servers}, {"ci", n.CI}, {"platform", n.Platform}, {"far_away", n.FarAway}, {"unfamiliar", n.Unfamiliar}} {
		path := "networks." + f.key
		p, err := netip.ParsePrefix(f.val)
		switch {
		case err != nil:
			v.addf(path, "%q is not a CIDR range: %v", f.val, err)
		case !p.Addr().Is4():
			v.addf(path, "%q: only IPv4 ranges are supported", f.val)
		case p.Masked() != p:
			v.addf(path, "%q has host bits set; did you mean %s?", f.val, p.Masked())
		case p.Bits() > 30:
			v.addf(path, "%q is too small; use /30 or larger", f.val)
		default:
			v.synthetic(path, SyntheticPrefix(p), "%q is outside the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)", f.val)
			if contains([]string{"people", "vpn", "carrier", "hotels"}, f.key) {
				for k, q := range sign {
					if q.Overlaps(p) {
						v.addf(path, "%s overlaps networks.%s (%s): people, vpn, carrier and hotels need their own ranges so an address has one owner", f.val, k, q)
					}
				}
				sign[f.key] = p
			}
		}
	}
}

func (v *validator) validateLocations() {
	v.locs = map[string]bool{}
	for i, l := range v.c.Locations {
		path := fmt.Sprintf("locations[%d]", i)
		if strings.TrimSpace(l.Name) == "" {
			v.addf(path+".name", "must not be empty")
		}
		if v.locs[l.Name] {
			v.addf(path+".name", "duplicate location %q", l.Name)
		}
		v.locs[l.Name] = true
		if math.IsNaN(l.Lat) || l.Lat < -90 || l.Lat > 90 {
			v.addf(path+".lat", "must be within [-90, 90], got %v", l.Lat)
		}
		if math.IsNaN(l.Lon) || l.Lon < -180 || l.Lon > 180 {
			v.addf(path+".lon", "must be within [-180, 180], got %v", l.Lon)
		}
		if l.CountryCode != "" && !countryCodeRe.MatchString(l.CountryCode) {
			v.addf(path+".country_code", "%q is not an ISO 3166-1 alpha-2 code (two capital letters)", l.CountryCode)
		}
		if _, err := time.LoadLocation(l.TZ); err != nil || l.TZ == "" || l.TZ == "Local" {
			v.addf(path+".timezone", "%q is not an IANA time zone", l.TZ)
		}
	}
}

func (v *validator) locationRefs(path string, names []string) {
	if len(names) == 0 {
		v.addf(path, "needs at least one location")
	}
	for i, n := range names {
		if !v.locs[n] {
			v.addf(fmt.Sprintf("%s[%d]", path, i), "%q is not a name in locations", n)
		}
	}
}

// envSet checks that envs prod and staging each appear exactly once.
func (v *validator) envSet(path string, got []string) map[string]bool {
	set := map[string]bool{}
	for i, e := range got {
		if !contains(envs, e) {
			v.addf(fmt.Sprintf("%s[%d].env", path, i), "%q: env must be prod or staging", e)
		}
		if set[e] {
			v.addf(fmt.Sprintf("%s[%d].env", path, i), "duplicate env %q", e)
		}
		set[e] = true
	}
	for _, e := range envs {
		if !set[e] {
			v.addf(path, "needs an entry with env %s (scenarios target it)", e)
		}
	}
	return set
}

func contains(s []string, x string) bool {
	for _, y := range s {
		if y == x {
			return true
		}
	}
	return false
}

func (v *validator) validateAWS() {
	a := v.c.AWS
	var got []string
	ids := map[string]bool{}
	for i, acct := range a.Accounts {
		path := fmt.Sprintf("aws.accounts[%d].id", i)
		got = append(got, acct.Env)
		if !digits12.MatchString(acct.ID) {
			v.addf(path, "%q is not a 12-digit account id", acct.ID)
		} else {
			v.synthetic(path, syntheticNumber(acct.ID), "%q looks like a real account id; synthetic ids repeat one digit (111111111111)", acct.ID)
		}
		if ids[acct.ID] {
			v.addf(path, "duplicate account id %q", acct.ID)
		}
		ids[acct.ID] = true
	}
	accountEnvs := v.envSet("aws.accounts", got)
	if len(a.Regions) == 0 {
		v.addf("aws.regions", "needs at least one region")
	}
	v.unique("aws.regions", a.Regions, func(s string) string { return s })
	if !contains(a.Regions, a.HomeRegion) {
		v.addf("aws.home_region", "%q is not in aws.regions", a.HomeRegion)
	}
	if len(a.SSOPermissionSets) == 0 {
		v.addf("aws.sso_permission_sets", "needs at least one permission set")
	}
	unique(v, "aws.sso_permission_sets", a.SSOPermissionSets, func(p PermissionSet) string { return p.Name })
	for i, p := range a.SSOPermissionSets {
		if !hex16.MatchString(p.ID) {
			v.addf(fmt.Sprintf("aws.sso_permission_sets[%d].id", i), "%q is not 16 lowercase hex digits", p.ID)
		}
	}
	for _, need := range []string{"ReadOnlyAccess", "PowerUserAccess", "AdministratorAccess"} {
		if !contains(permSetNames(a.SSOPermissionSets), need) {
			v.addf("aws.sso_permission_sets", "needs permission set %s (baseline and scenarios sign in with it)", need)
		}
	}
	if !nameRe.MatchString(a.CIRole) {
		v.addf("aws.ci_role", "%q is not a role name", a.CIRole)
	}
	if !nameRe.MatchString(a.RemediationRole) {
		v.addf("aws.remediation_role", "%q is not a role name", a.RemediationRole)
	}
	unique(v, "aws.iam_users", a.IAMUsers, func(u IAMUser) string { return u.Name })
	var ownedActive, ownedOffboarded, untagged, displayNamed int
	for i, u := range a.IAMUsers {
		path := fmt.Sprintf("aws.iam_users[%d]", i)
		if !nameRe.MatchString(u.Name) {
			v.addf(path+".name", "%q is not an IAM user name", u.Name)
		}
		switch p, ok := v.people[u.Owner]; {
		case u.Owner == "" && u.DisplayName == "":
			untagged++
		case u.Owner == "":
			displayNamed++
		case !ok:
			v.addf(path+".owner", "%q is not a handle in people", u.Owner)
		case p.Offboarded:
			ownedOffboarded++
		default:
			ownedActive++
		}
	}
	for _, need := range []struct {
		n    int
		min  int
		what string
	}{{ownedActive, 1, "a user owned by an active person (iam_privilege_escalation, federation_token, console_session_mfa, story_okta_admin_then_aws_admin)"},
		{ownedOffboarded, 1, "a user owned by an offboarded person (offboarded_user_active, story_offboarded_still_active)"},
		{untagged, 1, "an untagged user without a display name (unattributed_change)"},
		{displayNamed, 2, "two untagged users with a display name (ambiguous_iam_user)"}} {
		if need.n < need.min {
			v.addf("aws.iam_users", "needs %s", need.what)
		}
	}
	type genKey struct{ account, typ string }
	genSeen := map[genKey]int{}
	genRoles := map[string]int{} // account env -> generated iam_role count
	for i, g := range a.GenerateResources {
		path := fmt.Sprintf("aws.generate_resources[%d]", i)
		if j, dup := genSeen[genKey{g.Account, g.Type}]; dup {
			v.addf(path, "repeats account %q and type %q of aws.generate_resources[%d]; give one entry a larger count instead", g.Account, g.Type, j)
		} else {
			genSeen[genKey{g.Account, g.Type}] = i
		}
		if g.Type == "iam_role" && g.Count > 0 && g.Count <= MaxGenerated {
			genRoles[g.Account] = g.Count
		}
		if !accountEnvs[g.Account] || !contains(envs, g.Account) {
			v.addf(path+".account", "%q is not an env in aws.accounts", g.Account)
		}
		if !contains(GeneratedTypes, g.Type) {
			v.addf(path+".type", "%q is not one of %s", g.Type, strings.Join(GeneratedTypes, ", "))
		}
		if g.Count < 1 || g.Count > MaxGenerated {
			v.addf(path+".count", "must be within [1, %d], got %d", MaxGenerated, g.Count)
		}
		if bad(g.ManagedShare) || g.ManagedShare < 0 || g.ManagedShare > 1 {
			v.addf(path+".managed_share", "must be within [0, 1], got %v", g.ManagedShare)
		}
	}
	if a.WorkloadRoles < 0 || a.WorkloadRoles > MaxWorkloadRoles {
		v.addf("aws.workload_roles", "must be within [0, %d], got %d", MaxWorkloadRoles, a.WorkloadRoles)
	}
	if s := a.ResourceSkew; bad(s) || s < 0 || s > MaxResourceSkew {
		v.addf("aws.resource_skew", "must be within [0, %d], got %v", MaxResourceSkew, s)
	}
	for i, r := range a.Resources {
		n := genRoles[r.Account]
		if n == 0 {
			continue
		}
		generated := make(map[string]bool, n)
		for k := range n {
			generated[GeneratedBase(k)+"-role"] = true
		}
		for j, x := range r.IAMRoles {
			if generated[x.Name] {
				v.addf(fmt.Sprintf("aws.resources[%d].iam_roles[%d].name", i, j), "%q is also a name aws.generate_resources gives a generated role in %s; rename it", x.Name, r.Account)
			}
		}
	}
	seenEnv := map[string]bool{}
	for i, r := range a.Resources {
		path := fmt.Sprintf("aws.resources[%d]", i)
		if !accountEnvs[r.Account] || !contains(envs, r.Account) {
			v.addf(path+".account", "%q is not an env in aws.accounts", r.Account)
		}
		if seenEnv[r.Account] {
			v.addf(path+".account", "duplicate account %q; list each account's resources once", r.Account)
		}
		seenEnv[r.Account] = true
		for _, kind := range []struct {
			key   string
			items []AWSResource
		}{{"s3_buckets", r.S3Buckets}, {"security_groups", r.SecurityGroups}, {"iam_roles", r.IAMRoles},
			{"lambda_functions", r.LambdaFunctions}, {"ssm_parameters", r.SSMParameters}, {"trails", r.Trails},
			{"instances", r.Instances}, {"ecr_repositories", r.ECRRepositories}} {
			kp := path + "." + kind.key
			unique(v, kp, kind.items, func(x AWSResource) string { return x.Name })
			for j, x := range kind.items {
				if x.Region != "" && !contains(a.Regions, x.Region) {
					v.addf(fmt.Sprintf("%s[%d].region", kp, j), "%q is not in aws.regions", x.Region)
				}
			}
		}
		// What the AWS scenarios pick from, per account.
		managed := func(items []AWSResource, want bool) bool {
			for _, x := range items {
				if (x.Terraform != "") == want {
					return true
				}
			}
			return false
		}
		for _, need := range []struct {
			ok   bool
			what string
		}{{managed(r.S3Buckets, true), "an s3 bucket managed in Terraform"}, {managed(r.S3Buckets, false), "an s3 bucket not managed in Terraform"},
			{managed(r.SecurityGroups, true), "a security group managed in Terraform"}, {managed(r.IAMRoles, true), "an IAM role managed in Terraform"},
			{len(r.LambdaFunctions) > 0, "a lambda function"}, {len(r.SSMParameters) > 0, "an SSM parameter"},
			{len(r.Trails) > 0, "a trail"}, {len(r.Instances) > 0, "an instance"}} {
			if !need.ok {
				v.addf(path, "needs %s (baseline traffic and scenarios use it)", need.what)
			}
		}
	}
	for _, e := range envs {
		if accountEnvs[e] && !seenEnv[e] {
			v.addf("aws.resources", "needs the resources of account %s", e)
		}
	}
}

func permSetNames(ps []PermissionSet) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Name
	}
	return out
}

func (v *validator) validateGCP() {
	g := v.c.GCP
	var got []string
	ids := map[string]bool{}
	for i, p := range g.Projects {
		path := fmt.Sprintf("gcp.projects[%d]", i)
		got = append(got, p.Env)
		if !regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`).MatchString(p.ID) {
			v.addf(path+".id", "%q is not a project id", p.ID)
		} else {
			v.synthetic(path+".id", strings.HasPrefix(p.ID, "example-"), "%q does not start with \"example-\"", p.ID)
		}
		if ids[p.ID] {
			v.addf(path+".id", "duplicate project id %q", p.ID)
		}
		ids[p.ID] = true
		if !digits12.MatchString(p.Number) {
			v.addf(path+".number", "%q is not a 12-digit project number", p.Number)
		} else {
			v.synthetic(path+".number", syntheticNumber(p.Number), "%q looks like a real project number; synthetic numbers repeat one digit", p.Number)
		}
	}
	projEnvs := v.envSet("gcp.projects", got)
	if len(g.Regions) == 0 {
		v.addf("gcp.regions", "needs at least one region")
	}
	if !nameRe.MatchString(g.WorkloadIdentityPool) {
		v.addf("gcp.workload_identity_pool", "%q is not a pool id", g.WorkloadIdentityPool)
	}
	if g.WorkloadIdentityProvider != "" && !nameRe.MatchString(g.WorkloadIdentityProvider) {
		v.addf("gcp.workload_identity_provider", "%q is not a provider id", g.WorkloadIdentityProvider)
	}
	seenEnv := map[string]bool{}
	for i, r := range g.Resources {
		path := fmt.Sprintf("gcp.resources[%d]", i)
		if !projEnvs[r.Project] || !contains(envs, r.Project) {
			v.addf(path+".project", "%q is not an env in gcp.projects", r.Project)
		}
		if seenEnv[r.Project] {
			v.addf(path+".project", "duplicate project %q; list each project's resources once", r.Project)
		}
		seenEnv[r.Project] = true
		unique(v, path+".buckets", r.Buckets, func(x GCPBucket) string { return x.Name })
		unique(v, path+".firewalls", r.Firewalls, func(x GCPResource) string { return x.Name })
		unique(v, path+".instances", r.Instances, func(x GCPInstance) string { return x.Name })
		unique(v, path+".service_accounts", r.ServiceAccounts, func(x GCPResource) string { return x.Name })
		unique(v, path+".log_sinks", r.LogSinks, func(x GCPResource) string { return x.Name })
		v.gkeClusters(path+".gke_clusters", r.GKEClusters)
		for j, in := range r.Instances {
			if !digitsRe.MatchString(in.ID) {
				v.addf(fmt.Sprintf("%s.instances[%d].id", path, j), "%q is not a numeric instance id", in.ID)
			}
		}
		managedB, unmanagedB, managedFW := false, false, false
		for _, b := range r.Buckets {
			managedB = managedB || b.Terraform != ""
			unmanagedB = unmanagedB || b.Terraform == ""
		}
		for _, f := range r.Firewalls {
			managedFW = managedFW || f.Terraform != ""
		}
		for _, need := range []struct {
			ok   bool
			what string
		}{{managedB, "a bucket managed in Terraform"}, {unmanagedB, "a bucket not managed in Terraform"},
			{managedFW, "a firewall managed in Terraform"}, {len(r.Instances) > 0, "an instance"},
			{len(r.ServiceAccounts) > 0, "a service account"}, {len(r.LogSinks) > 0, "a log sink"}} {
			if !need.ok {
				v.addf(path, "needs %s (baseline traffic and scenarios use it)", need.what)
			}
		}
	}
	for _, e := range envs {
		if projEnvs[e] && !seenEnv[e] {
			v.addf("gcp.resources", "needs the resources of project %s", e)
		}
	}
}

func (v *validator) validateOkta() {
	o := v.c.Okta
	if !hostRe.MatchString(o.Org) {
		v.addf("okta.org", "%q is not a host name", o.Org)
	} else {
		v.synthetic("okta.org", SyntheticDomain(o.Org) || (strings.HasPrefix(o.Org, "example") && strings.HasSuffix(o.Org, ".okta.com")),
			"%q is neither example*.okta.com nor a reserved example domain", o.Org)
	}
	v.locationRefs("okta.far_locations", o.FarLocations)
	if math.IsNaN(o.MinTravelKm) || o.MinTravelKm <= 0 {
		v.addf("okta.min_travel_km", "must be > 0, got %v", o.MinTravelKm)
		return
	}
	byName := map[string]Location{}
	for _, l := range v.c.Locations {
		byName[l.Name] = l
	}
	for i, p := range v.c.People {
		home, ok := byName[p.Home]
		if !ok || p.Offboarded {
			continue
		}
		far := false
		for _, n := range o.FarLocations {
			if l, ok := byName[n]; ok && DistanceKm(home, l) >= o.MinTravelKm {
				far = true
			}
		}
		if !far {
			v.addf(fmt.Sprintf("people[%d].home", i), "no okta.far_locations entry is at least %v km from %s (impossible travel needs one)", o.MinTravelKm, p.Home)
		}
	}
}

// Weekdays maps the weekday names working_hours.weekdays accepts to time.Weekday.
var Weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

// ClockMinutes parses HH:MM into minutes after midnight (24:00 allowed).
func ClockMinutes(s string) (int, error) {
	var h, m int
	if len(s) != 5 || s[2] != ':' {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil || h > 24 || m > 59 || (h == 24 && m != 0) {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	return h*60 + m, nil
}

func (v *validator) validateHours() {
	h := v.c.Company.WorkingHours
	start, err1 := ClockMinutes(h.Start)
	if err1 != nil {
		v.addf("company.working_hours.start", "%v", err1)
	}
	end, err2 := ClockMinutes(h.End)
	if err2 != nil {
		v.addf("company.working_hours.end", "%v", err2)
	}
	if err1 == nil && err2 == nil && end <= start {
		v.addf("company.working_hours.end", "%s is not after start %s", h.End, h.Start)
	}
	if len(h.Weekdays) == 0 {
		v.addf("company.working_hours.weekdays", "needs at least one day")
	}
	unique(v, "company.working_hours.weekdays", h.Weekdays, func(s string) string { return s })
	for i, d := range h.Weekdays {
		if _, ok := Weekdays[d]; !ok {
			v.addf(fmt.Sprintf("company.working_hours.weekdays[%d]", i), "%q is not one of mon, tue, wed, thu, fri, sat, sun", d)
		}
	}
	for _, f := range []struct {
		key string
		v   float64
	}{{"outside_hours_weight", h.OutsideWeight}, {"weekend_weight", h.WeekendWeight}} {
		if math.IsNaN(f.v) || f.v < 0 || f.v > 1 {
			v.addf("company.working_hours."+f.key, "must be within [0, 1], got %v", f.v)
		}
	}
}

// DistanceKm is the great-circle (haversine) distance between two locations.
func DistanceKm(a, b Location) float64 {
	const r = 6371.0
	rad := math.Pi / 180
	dlat, dlon := (b.Lat-a.Lat)*rad, (b.Lon-a.Lon)*rad
	h := math.Sin(dlat/2)*math.Sin(dlat/2) + math.Cos(a.Lat*rad)*math.Cos(b.Lat*rad)*math.Sin(dlon/2)*math.Sin(dlon/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(h)))
}

// leaveTimes checks people[].left_at and deactivated_at: RFC 3339 times, the deactivation needing a leave and
// never coming before it.
func (v *validator) leaveTimes(path string, p Person) {
	var left, deact time.Time
	for _, f := range []struct {
		key, val string
		t        *time.Time
	}{{"left_at", p.LeftAt, &left}, {"deactivated_at", p.DeactivatedAt, &deact}} {
		if f.val == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, f.val)
		if err != nil {
			v.addf(path+"."+f.key, "%q is not an RFC 3339 time (for example 2026-01-02T15:04:05Z)", f.val)
			continue
		}
		*f.t = t
	}
	switch {
	case p.DeactivatedAt != "" && p.LeftAt == "":
		v.addf(path+".deactivated_at", "needs left_at: a person is deactivated only after leaving")
	case !left.IsZero() && !deact.IsZero() && deact.Before(left):
		v.addf(path+".deactivated_at", "must not be before left_at (%s)", p.LeftAt)
	}
}
