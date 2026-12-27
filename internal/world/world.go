// Package world is the fictional company every generated event happens in.
//
// The world comes from the configuration in effect (internal/config: the built-in default.yaml, or the file
// passed with --config). It is not seeded, so fixtures derived from it, such as the Terraform state files, stay
// stable across runs. Only events vary by seed. Every identifier in the default is synthetic: example.com, AWS
// accounts 111111111111 and 222222222222, documentation IP ranges (RFC 5737).
package world

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// OktaID returns an Okta-style 20-character id ("00u..." users, "0oa..." apps), stable for a given seed.
func OktaID(prefix, seed string) string {
	n := new(big.Int).SetBytes(func() []byte { h := sha256.Sum256([]byte(seed)); return h[:] }())
	base, r := big.NewInt(int64(len(alnum))), new(big.Int)
	var sb strings.Builder
	sb.WriteString(prefix)
	for i := 0; i < 20-len(prefix); i++ {
		n.DivMod(n, base, r)
		sb.WriteByte(alnum[r.Int64()])
	}
	return sb.String()
}

// Person is someone who works at the fictional company.
type Person struct {
	Handle     string
	Name       string // display name
	Team       string
	Offboarded bool
	// LeftAt and DeactivatedAt are the configured people[].left_at and deactivated_at in epoch seconds, 0 when not
	// configured. The run's lifecycle plan holds the times in effect, including drawn ones.
	LeftAt, DeactivatedAt float64
	Domain                string   // the company's email domain
	Home                  Location // where the person lives and usually signs in from
}

// Email is the person's address, identical in every source.
func (p Person) Email() string { return p.Handle + "@" + p.Domain }

// OktaID is the person's Okta user id. The id exists only in Okta.
func (p Person) OktaID() string { return OktaID("00u", "user:"+p.Handle) }

// RehireOktaID is the Okta user id of the n-th new hire (n from 0) who is given p's address after p left: a new
// account with a new id under a recycled address (the change.recycled_email story).
func (p Person) RehireOktaID(n int) string {
	return OktaID("00u", fmt.Sprintf("user:%s:rehire:%d", p.Handle, n))
}

// DisplayName is the person's name as directories show it.
func (p Person) DisplayName() string { return p.Name }

// IamUser is a long-lived AWS IAM user.
type IamUser struct {
	Name        string
	Owner       string // email from the `owner` tag, "" when untagged
	DisplayName string // `display-name` tag; two untagged users can share one (ambiguous attribution)
}

// Resource is a cloud resource.
type Resource struct {
	Kind    string // aws_s3_bucket, google_compute_firewall, ...
	Name    string // human name / id
	ARN     string // ARN for AWS, full resource name for GCP
	Region  string
	Account string // AWS account id or GCP project id
	Managed bool   // present in Terraform state
	TFName  string // Terraform resource name when managed
	Extra   map[string]string
}

// CIRepo is a repository whose CI assumes the Terraform role.
type CIRepo struct{ Repo, Ref string }

// Location is a public place with approximate coordinates; nothing here is a real person's location.
type Location struct {
	Name, Region, Country, Postal string
	CountryCode                   string // ISO 3166-1 alpha-2; "" when the configuration gives none
	Lat, Lon                      float64
	TZ                            *time.Location
}

// Networks are the address ranges events come from.
type Networks struct {
	People, VPN, Carrier, Hotels, Servers, CI, Platform, FarAway, Unfamiliar netip.Prefix
}

// ByName returns the named network (config.NetworkNames) and its owner.
func (w *World) ByName(name string) (netip.Prefix, config.NetworkOwner) {
	n, o := w.Net, w.Owners
	switch name {
	case "vpn":
		return n.VPN, o.VPN
	case "carrier":
		return n.Carrier, o.Carrier
	case "hotels":
		return n.Hotels, o.Hotels
	case "far_away":
		return n.FarAway, o.FarAway
	case "unfamiliar":
		return n.Unfamiliar, o.Unfamiliar
	}
	return n.People, o.People
}

// World is the fictional company, built from the configuration in effect. It is read-only once built.
type World struct {
	Domain       string
	People       []Person
	ActivePeople []Person
	Offboarded   []Person
	Net          Networks
	Owners       config.NetworkOwners // what IP intelligence reports for each network
	Attackers    config.Attackers     // where planted attacks come from
	Locations    []Location           // every configured location, in configuration order (business-trip destinations)
	CIRepos      []CIRepo
	GitHubOIDC   config.GitHubOIDC // token subject form and role session name of the CI repositories
	Resources    []Resource

	// AWS. AWSAccountIDs keeps the configured order; AWSAccounts maps id to env.
	HasAWS             bool
	AWSAccountIDs      []string
	AWSAccounts        map[string]string
	AWSProd            string // account id of env prod
	AWSStaging         string // account id of env staging
	AWSRegions         []string
	PermissionSetNames []string
	PermissionSets     map[string]string
	CIRole             string
	RemediationRole    string
	IamUsers           []IamUser
	// AWSWorkloadRoles lists, per account id, the execution roles of the aws.workload_roles workloads, in
	// configuration order; nil when workload_roles is 0 (workloads use baseline.workloads).
	AWSWorkloadRoles map[string][]string

	// GCP. GCPProjects maps project id to project number.
	HasGCP        bool
	GCPProjectIDs []string
	GCPProjects   map[string]string
	GCPProd       string
	GCPStaging    string
	GCPRegions    []string
	GCPWifPool    string

	HasOkta bool
	OktaOrg string
	oktaFar map[string][]Location // per handle: far_locations at least min_travel_km from home

	hours hours
	act   activity

	HasGitHub   bool
	GithubOrg   string
	GithubRepos []string // full names (org/name) of repositories besides the CI ones

	HasWorkspace        bool
	WorkspaceCustomerID string

	// Traffic shape: the default mix, delivery defaults, identity stability and each source's baseline shares,
	// as configured. A source's baseline is the zero value when its section is left out.
	Mix               config.Mix
	Delivery          config.Delivery
	Identities        config.Identities
	AWSBaseline       config.AWSBaseline
	GCPBaseline       config.GCPBaseline
	OktaBaseline      config.OktaBaseline
	GitHubBaseline    config.GitHubBaseline
	WorkspaceBaseline config.WorkspaceBaseline

	// Each source's configuration section as configured (nil when left out): its schedule, planned objects,
	// write mix and lookalikes.
	AWS       *config.AWS
	GCP       *config.GCP
	Okta      *config.Okta
	GitHub    *config.GitHub
	Workspace *config.Workspace

	// ChangeStories shapes the opt-in change stories (the file's section, or the built-in default's).
	ChangeStories config.ChangeStories

	// idx indexes Resources by kind for Res and ResShared; it is rebuilt when Resources is replaced (tests do).
	idx atomic.Pointer[resIndex]
}

var (
	defaultOnce  sync.Once
	defaultWorld *World
)

// Default returns the world of the built-in default configuration. It is built once and must not be modified.
func Default() *World {
	defaultOnce.Do(func() {
		w, err := New(config.Default())
		if err != nil {
			panic(err) // the embedded configuration is tested; failing here is a build defect
		}
		defaultWorld = w
	})
	return defaultWorld
}

// New builds the world from a validated configuration.
func New(c *config.Config) (*World, error) {
	w := &World{Domain: c.Company.Domain, Mix: c.Mix, Delivery: c.Delivery, Identities: c.Identities, Owners: c.NetworkOwners,
		Attackers: c.Attackers, AWS: c.AWS, GCP: c.GCP, Okta: c.Okta, GitHub: c.GitHub, Workspace: c.Workspace,
		ChangeStories: c.Changes()}
	locs := map[string]Location{}
	for _, l := range c.Locations {
		tz, err := time.LoadLocation(l.TZ)
		if err != nil {
			return nil, fmt.Errorf("world: location %s: %w", l.Name, err)
		}
		locs[l.Name] = Location{l.Name, l.Region, l.Country, l.Postal, l.CountryCode, l.Lat, l.Lon, tz}
		w.Locations = append(w.Locations, locs[l.Name])
	}
	for _, p := range c.People {
		w.People = append(w.People, Person{Handle: p.Handle, Name: p.Name, Team: p.Team, Offboarded: p.Offboarded, Domain: c.Company.Domain,
			Home: locs[p.Home], LeftAt: epoch(p.LeftAtTime()), DeactivatedAt: epoch(p.DeactivatedAtTime())})
	}
	h, err := newHours(c.Company.WorkingHours)
	if err != nil {
		return nil, err
	}
	w.hours = h
	for _, p := range w.People {
		if p.Offboarded {
			w.Offboarded = append(w.Offboarded, p)
		} else {
			w.ActivePeople = append(w.ActivePeople, p)
		}
	}
	pfx := func(s string) netip.Prefix {
		p, perr := netip.ParsePrefix(s)
		if perr != nil && err == nil {
			err = fmt.Errorf("world: network %q: %w", s, perr)
		}
		return p
	}
	n := c.Networks
	w.Net = Networks{pfx(n.People), pfx(n.VPN), pfx(n.Carrier), pfx(n.Hotels), pfx(n.Servers), pfx(n.CI), pfx(n.Platform), pfx(n.FarAway), pfx(n.Unfamiliar)}
	if err != nil {
		return nil, err
	}
	for _, r := range c.CIRepos {
		w.CIRepos = append(w.CIRepos, CIRepo{r.Repo, r.Ref})
	}
	w.GitHubOIDC = c.GitHubOIDC
	if a := c.AWS; a != nil {
		w.HasAWS = true
		w.AWSAccounts = map[string]string{}
		envIDs := map[string]string{}
		for _, acct := range a.Accounts {
			w.AWSAccountIDs = append(w.AWSAccountIDs, acct.ID)
			w.AWSAccounts[acct.ID] = acct.Env
			envIDs[acct.Env] = acct.ID
		}
		w.AWSProd, w.AWSStaging = envIDs["prod"], envIDs["staging"]
		w.AWSRegions = a.Regions
		w.PermissionSets = map[string]string{}
		for _, p := range a.SSOPermissionSets {
			w.PermissionSetNames = append(w.PermissionSetNames, p.Name)
			w.PermissionSets[p.Name] = p.ID
		}
		w.CIRole, w.RemediationRole = a.CIRole, a.RemediationRole
		for _, u := range a.IAMUsers {
			owner := ""
			if u.Owner != "" {
				owner = u.Owner + "@" + w.Domain
			}
			w.IamUsers = append(w.IamUsers, IamUser{u.Name, owner, u.DisplayName})
		}
		w.Resources = append(w.Resources, awsResources(a, envIDs)...)
		w.Resources = append(w.Resources, generatedResources(a, envIDs)...)
		if a.WorkloadRoles > 0 {
			w.AWSWorkloadRoles = map[string][]string{}
			for _, id := range w.AWSAccountIDs {
				roles, res := workloadSet(a, id)
				w.AWSWorkloadRoles[id] = roles
				w.Resources = append(w.Resources, res...)
			}
		}
		w.AWSBaseline = a.Baseline
	}
	if g := c.GCP; g != nil {
		w.HasGCP = true
		w.GCPProjects = map[string]string{}
		envIDs := map[string]string{}
		for _, p := range g.Projects {
			w.GCPProjectIDs = append(w.GCPProjectIDs, p.ID)
			w.GCPProjects[p.ID] = p.Number
			envIDs[p.Env] = p.ID
		}
		w.GCPProd, w.GCPStaging = envIDs["prod"], envIDs["staging"]
		w.GCPRegions = g.Regions
		w.GCPWifPool = g.WorkloadIdentityPool
		w.Resources = append(w.Resources, gcpResources(g, envIDs)...)
		w.GCPBaseline = g.Baseline
	}
	if o := c.Okta; o != nil {
		w.HasOkta, w.OktaOrg, w.OktaBaseline = true, o.Org, o.Baseline
		w.oktaFar = map[string][]Location{}
		for _, p := range c.People {
			for _, n := range o.FarLocations {
				a, b := c.Locations[indexOf(c.Locations, p.Home)], c.Locations[indexOf(c.Locations, n)]
				if config.DistanceKm(a, b) >= o.MinTravelKm {
					w.oktaFar[p.Handle] = append(w.oktaFar[p.Handle], locs[n])
				}
			}
		}
	}
	if g := c.GitHub; g != nil {
		w.HasGitHub, w.GithubOrg, w.GitHubBaseline = true, g.Org, g.Baseline
		for _, r := range g.Repos {
			w.GithubRepos = append(w.GithubRepos, g.Org+"/"+r)
		}
	}
	if ws := c.Workspace; ws != nil {
		w.HasWorkspace, w.WorkspaceCustomerID, w.WorkspaceBaseline = true, ws.CustomerID, ws.Baseline
	}
	return w, nil
}

func awsResources(a *config.AWS, envIDs map[string]string) []Resource {
	var out []Resource
	for _, set := range a.Resources {
		acct := envIDs[set.Account]
		add := func(kind string, items []config.AWSResource, arn func(r config.AWSResource, region string) string) {
			for _, r := range items {
				region := r.Region
				if region == "" {
					region = a.HomeRegion
				}
				out = append(out, Resource{kind, r.Name, arn(r, region), region, acct, r.Terraform != "", r.Terraform, nil})
			}
		}
		add("aws_s3_bucket", set.S3Buckets, func(r config.AWSResource, _ string) string { return "arn:aws:s3:::" + r.Name })
		add("aws_security_group", set.SecurityGroups, func(r config.AWSResource, region string) string {
			return fmt.Sprintf("arn:aws:ec2:%s:%s:security-group/%s", region, acct, r.Name)
		})
		add("aws_iam_role", set.IAMRoles, func(r config.AWSResource, _ string) string {
			return fmt.Sprintf("arn:aws:iam::%s:role/%s", acct, r.Name)
		})
		add("aws_lambda_function", set.LambdaFunctions, func(r config.AWSResource, region string) string {
			return fmt.Sprintf("arn:aws:lambda:%s:%s:function:%s", region, acct, r.Name)
		})
		add("aws_ssm_parameter", set.SSMParameters, func(r config.AWSResource, region string) string {
			return fmt.Sprintf("arn:aws:ssm:%s:%s:parameter%s", region, acct, r.Name)
		})
		add("aws_cloudtrail", set.Trails, func(r config.AWSResource, region string) string {
			return fmt.Sprintf("arn:aws:cloudtrail:%s:%s:trail/%s", region, acct, r.Name)
		})
		add("aws_instance", set.Instances, func(r config.AWSResource, region string) string {
			return fmt.Sprintf("arn:aws:ec2:%s:%s:instance/%s", region, acct, r.Name)
		})
		add("aws_ecr_repository", set.ECRRepositories, func(r config.AWSResource, region string) string {
			return fmt.Sprintf("arn:aws:ecr:%s:%s:repository/%s", region, acct, r.Name)
		})
	}
	return out
}

func gcpResources(g *config.GCP, envIDs map[string]string) []Resource {
	var out []Resource
	for _, set := range g.Resources {
		proj := envIDs[set.Project]
		for _, b := range set.Buckets {
			out = append(out, Resource{"google_storage_bucket", b.Name, "projects/_/buckets/" + b.Name, b.Location, proj, b.Terraform != "", b.Terraform, nil})
		}
		for _, f := range set.Firewalls {
			out = append(out, Resource{"google_compute_firewall", f.Name, fmt.Sprintf("projects/%s/global/firewalls/%s", proj, f.Name), "global", proj, f.Terraform != "", f.Terraform, nil})
		}
		for _, in := range set.Instances {
			out = append(out, Resource{"google_compute_instance", in.Name, fmt.Sprintf("projects/%s/zones/%s/instances/%s", proj, in.Zone, in.Name), in.Zone, proj, in.Terraform != "", in.Terraform,
				map[string]string{"instance_id": in.ID}})
		}
		for _, sa := range set.ServiceAccounts {
			email := fmt.Sprintf("%s@%s.iam.gserviceaccount.com", sa.Name, proj)
			out = append(out, Resource{"google_service_account", email, fmt.Sprintf("projects/%s/serviceAccounts/%s", proj, email), "global", proj, sa.Terraform != "", sa.Terraform, nil})
		}
		for _, s := range set.LogSinks {
			out = append(out, Resource{"google_logging_project_sink", s.Name, fmt.Sprintf("projects/%s/sinks/%s", proj, s.Name), "global", proj, s.Terraform != "", s.Terraform, nil})
		}
		out = append(out, gcpNetworkResources(set, proj)...)
		out = append(out, gkeResources(set.GKEClusters, proj)...)
		out = append(out, gcpSQLResources(set, proj)...)
	}
	return out
}

// epoch is t in epoch seconds, 0 for the zero time.
func epoch(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixMicro()) / 1e6
}

func indexOf(ls []config.Location, name string) int {
	for i, l := range ls {
		if l.Name == name {
			return i
		}
	}
	return 0
}

// DistanceKm is the great-circle distance between two locations, as config.DistanceKm computes it.
func DistanceKm(a, b Location) float64 {
	return config.DistanceKm(config.Location{Lat: a.Lat, Lon: a.Lon}, config.Location{Lat: b.Lat, Lon: b.Lon})
}

// TeamMembers lists the active people in any of teams.
func (w *World) TeamMembers(teams []string) []Person {
	var out []Person
	for _, p := range w.ActivePeople {
		for _, t := range teams {
			if p.Team == t {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// FarFrom lists the locations an impossible-travel sign-in by p can come from: far_locations at least
// min_travel_km from p's home.
func (w *World) FarFrom(p Person) []Location { return w.oktaFar[p.Handle] }

// IamUserOwnedBy returns the first IAM user whose owner tag is email.
func (w *World) IamUserOwnedBy(email string) (IamUser, bool) {
	for _, u := range w.IamUsers {
		if u.Owner == email {
			return u, true
		}
	}
	return IamUser{}, false
}

func (w *World) offboarded(email string) bool {
	for _, p := range w.Offboarded {
		if p.Email() == email {
			return true
		}
	}
	return false
}

// OwnedIamUser is the first IAM user owned (by tag) by an active person: attribution through the owner tag, low.
func (w *World) OwnedIamUser() IamUser {
	for _, u := range w.IamUsers {
		if u.Owner != "" && !w.offboarded(u.Owner) {
			return u
		}
	}
	return IamUser{}
}

// OffboardedIamUser is the first IAM user owned by an offboarded person.
func (w *World) OffboardedIamUser() IamUser {
	for _, u := range w.IamUsers {
		if u.Owner != "" && w.offboarded(u.Owner) {
			return u
		}
	}
	return IamUser{}
}

// UntaggedIamUser is the first IAM user with neither an owner nor a display name: nobody to attribute it to.
func (w *World) UntaggedIamUser() IamUser {
	for _, u := range w.IamUsers {
		if u.Owner == "" && u.DisplayName == "" {
			return u
		}
	}
	return IamUser{}
}

// Query filters Res. Zero values match everything.
type Query struct {
	Account string
	Region  string
	Managed *bool
}

// resIndex is Resources by kind, and the ResShared lists built so far, for one Resources slice.
type resIndex struct {
	first  *Resource // &Resources[0] when it was built (nil when empty), to notice a replaced slice
	n      int
	byKind map[string][]Resource
	shared sync.Map // sharedKey -> []Resource
}

// index returns the index of the current Resources, building it on first use or after Resources changed.
func (w *World) index() *resIndex {
	var first *Resource
	if len(w.Resources) > 0 {
		first = &w.Resources[0]
	}
	if x := w.idx.Load(); x != nil && x.first == first && x.n == len(w.Resources) {
		return x
	}
	x := &resIndex{first: first, n: len(w.Resources), byKind: map[string][]Resource{}}
	for _, r := range w.Resources {
		x.byKind[r.Kind] = append(x.byKind[r.Kind], r)
	}
	w.idx.Store(x)
	return x
}

// sharedKey is one ResShared query.
type sharedKey struct {
	kind, account, region string
	managed               int8 // 0 any, 1 managed, 2 not managed
}

// ResShared is Res for hot paths that pick from the result and never change it: the slice is built once per
// query and shared, clipped so an append copies it. With thousands of generated resources, building a fresh
// list on every read would dominate generation time.
func (w *World) ResShared(kind string, q Query) []Resource {
	k := sharedKey{kind: kind, account: q.Account, region: q.Region}
	if q.Managed != nil {
		k.managed = 2
		if *q.Managed {
			k.managed = 1
		}
	}
	x := w.index()
	if v, ok := x.shared.Load(k); ok {
		return v.([]Resource)
	}
	v, _ := x.shared.LoadOrStore(k, slices.Clip(res(x, kind, q)))
	return v.([]Resource)
}

// Managed returns a pointer for Query.Managed.
func Managed(b bool) *bool { return &b }

// Res lists the resources of a kind that match q.
func (w *World) Res(kind string, q Query) []Resource { return res(w.index(), kind, q) }

func res(x *resIndex, kind string, q Query) []Resource {
	var out []Resource
	for _, r := range x.byKind[kind] {
		if r.Kind == kind && (q.Account == "" || r.Account == q.Account) && (q.Region == "" || r.Region == q.Region) &&
			(q.Managed == nil || r.Managed == *q.Managed) {
			out = append(out, r)
		}
	}
	return out
}
