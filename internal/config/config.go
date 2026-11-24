// Package config loads the fictional company every event happens in, and the shape of its traffic: the default
// source mix, delivery defaults, identity stability and each source's baseline shares (traffic.go).
//
// Exactly one configuration is in effect for a run: the built-in default (default.yaml, embedded in the
// binary) when no --config is given, or the one file passed with --config, which replaces the default
// entirely. Nothing is merged and no file is read implicitly. Decoding is strict (unknown keys and missing
// required keys are errors with a line number), and Validate checks references, uniqueness, address syntax
// and that every value is synthetic unless real-looking values are explicitly allowed.
//
// The Go structs below are the schema. Their `doc` tags feed docs/config.md and docs/config.schema.json, and a
// `req:"1"` tag marks a required key.
package config

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	yaml "go.yaml.in/yaml/v3"
)

//go:embed default.yaml
var defaultYAML []byte

// DefaultYAML returns the built-in default configuration file, byte for byte.
func DefaultYAML() []byte { return bytes.Clone(defaultYAML) }

// Config is the whole configuration file.
type Config struct {
	Version    int        `yaml:"version" req:"1" doc:"Format version of this file. Only 1 exists."`
	Company    Company    `yaml:"company" req:"1" doc:"The fictional company every event happens in."`
	People     []Person   `yaml:"people" req:"1" doc:"People who work at the company."`
	Networks   Networks   `yaml:"networks" req:"1" doc:"Address ranges events come from (IPv4 CIDR, /30 or larger)."`
	Locations  []Location `yaml:"locations" req:"1" doc:"Places people sign in from, referred to by name."`
	CIRepos    []CIRepo   `yaml:"ci_repos" req:"1" doc:"Repositories whose CI deploys with Terraform."`
	Identities Identities `yaml:"identities" req:"1" doc:"How stable the addresses of baseline traffic are; scenario events always use fresh ones."`
	Mix        Mix        `yaml:"mix" req:"1" doc:"The default source mix, used when --sources is not given. Weights are relative. Sources whose section is left out are dropped."`
	Delivery   Delivery   `yaml:"delivery" req:"1" doc:"How events are delivered; the generate flags of the same names override each key."`
	AWS        *AWS       `yaml:"aws,omitempty" doc:"AWS CloudTrail. Left out, the aws and example sources are unavailable."`
	GCP        *GCP       `yaml:"gcp,omitempty" doc:"GCP Cloud Audit Logs. Left out, the gcp source is unavailable."`
	Okta       *Okta      `yaml:"okta,omitempty" doc:"Okta System Log. Left out, the okta source is unavailable."`
	GitHub     *GitHub    `yaml:"github,omitempty" doc:"GitHub audit log. Left out, the github source is unavailable."`
	Workspace  *Workspace `yaml:"workspace,omitempty" doc:"Google Workspace audit. Left out, the workspace source is unavailable."`
}

// Company is company-wide identity.
type Company struct {
	Domain       string       `yaml:"domain" req:"1" doc:"Email domain: every email is <handle>@<domain>, identical in all sources."`
	WorkingHours WorkingHours `yaml:"working_hours" req:"1" doc:"Working hours, applied in each person's local time zone (their home location's)."`
}

// WorkingHours shapes baseline traffic: a person acts more inside their local working hours.
type WorkingHours struct {
	Start         string   `yaml:"start" req:"1" doc:"Local start time, HH:MM."`
	End           string   `yaml:"end" req:"1" doc:"Local end time, HH:MM, after start."`
	Weekdays      []string `yaml:"weekdays" req:"1" doc:"Working days: mon, tue, wed, thu, fri, sat, sun."`
	OutsideWeight float64  `yaml:"outside_hours_weight" req:"1" doc:"Activity outside working hours, relative to 1 inside them; in [0, 1]."`
	WeekendWeight float64  `yaml:"weekend_weight" req:"1" doc:"Multiplier for activity on days that are not working days; in [0, 1]."`
}

// Person is someone who works (or worked) at the company.
type Person struct {
	Handle     string `yaml:"handle" req:"1" doc:"Email local part, and the key other entries refer to."`
	Name       string `yaml:"name" req:"1" doc:"Display name in Okta and other directories."`
	Team       string `yaml:"team" req:"1" doc:"Team. The security team administers Okta and Workspace."`
	Home       string `yaml:"home" req:"1" doc:"Name of the location the person lives and works in; sets their time zone and usual sign-in place."`
	Offboarded bool   `yaml:"offboarded,omitempty" doc:"The person has left the company; scenarios use offboarded people whose credentials still work."`
}

// Networks are the address ranges events come from.
type Networks struct {
	People     string `yaml:"people" req:"1" doc:"Employees: office, home and VPN."`
	Servers    string `yaml:"servers" req:"1" doc:"Scripts and servers using long-lived IAM user keys."`
	CI         string `yaml:"ci" req:"1" doc:"CI runners (GitHub Actions)."`
	Platform   string `yaml:"platform" req:"1" doc:"The Simplified Security platform's own remediation calls."`
	FarAway    string `yaml:"far_away" req:"1" doc:"Sign-ins from another continent or an unknown network."`
	Unfamiliar string `yaml:"unfamiliar" req:"1" doc:"An unfamiliar network a person signs in from after an MFA reset."`
}

// Location is a public place with approximate city-centre coordinates.
type Location struct {
	Name    string  `yaml:"name" req:"1" doc:"City name; other entries refer to the location by it."`
	Region  string  `yaml:"region" req:"1" doc:"State or region."`
	Country string  `yaml:"country" req:"1" doc:"Country."`
	Postal  string  `yaml:"postal" req:"1" doc:"Postal code."`
	Lat     float64 `yaml:"lat" req:"1" doc:"Latitude, decimal degrees."`
	Lon     float64 `yaml:"lon" req:"1" doc:"Longitude, decimal degrees."`
	TZ      string  `yaml:"timezone" req:"1" doc:"IANA time zone, for example Europe/Berlin."`
}

// CIRepo is a repository whose CI assumes the Terraform role.
type CIRepo struct {
	Repo string `yaml:"repo" req:"1" doc:"owner/name on GitHub."`
	Ref  string `yaml:"ref" req:"1" doc:"Git ref the workflow runs on, for example refs/heads/main."`
}

// AWS is the AWS side of the company.
type AWS struct {
	Accounts          []AWSAccount    `yaml:"accounts" req:"1" doc:"Accounts. Envs prod and staging are both required."`
	Regions           []string        `yaml:"regions" req:"1" doc:"Regions baseline traffic and resources use."`
	HomeRegion        string          `yaml:"home_region" req:"1" doc:"Region of resources that list no region."`
	SSOPermissionSets []PermissionSet `yaml:"sso_permission_sets" req:"1" doc:"IAM Identity Center permission sets people sign in with."`
	CIRole            string          `yaml:"ci_role" req:"1" doc:"Role CI assumes through GitHub OIDC."`
	RemediationRole   string          `yaml:"remediation_role" req:"1" doc:"Role the platform's own remediation uses."`
	IAMUsers          []IAMUser       `yaml:"iam_users" req:"1" doc:"Long-lived IAM users."`
	Resources         []AWSAccountRes `yaml:"resources" req:"1" doc:"Resources per account."`
	Baseline          AWSBaseline     `yaml:"baseline" req:"1" doc:"Shares that shape everyday CloudTrail traffic."`
}

// AWSAccount is one AWS account.
type AWSAccount struct {
	ID  string `yaml:"id" req:"1" doc:"12-digit account id."`
	Env string `yaml:"env" req:"1" doc:"Environment: prod or staging."`
}

// PermissionSet is an IAM Identity Center permission set.
type PermissionSet struct {
	Name string `yaml:"name" req:"1" doc:"Permission set name."`
	ID   string `yaml:"id" req:"1" doc:"16 hex digits: the suffix of the AWSReservedSSO_<name>_<id> role."`
}

// IAMUser is a long-lived AWS IAM user.
type IAMUser struct {
	Name        string `yaml:"name" req:"1" doc:"IAM user name."`
	Owner       string `yaml:"owner,omitempty" doc:"Handle of the person in the user's owner tag; left out, the user is untagged."`
	DisplayName string `yaml:"display_name,omitempty" doc:"The display-name tag."`
}

// AWSAccountRes lists the resources of one account.
type AWSAccountRes struct {
	Account         string        `yaml:"account" req:"1" doc:"Env of the account these resources live in."`
	S3Buckets       []AWSResource `yaml:"s3_buckets,omitempty" doc:"aws_s3_bucket resources."`
	SecurityGroups  []AWSResource `yaml:"security_groups,omitempty" doc:"aws_security_group resources; name is the group id."`
	IAMRoles        []AWSResource `yaml:"iam_roles,omitempty" doc:"aws_iam_role resources."`
	LambdaFunctions []AWSResource `yaml:"lambda_functions,omitempty" doc:"aws_lambda_function resources."`
	SSMParameters   []AWSResource `yaml:"ssm_parameters,omitempty" doc:"aws_ssm_parameter resources; name is the parameter path."`
	Trails          []AWSResource `yaml:"trails,omitempty" doc:"aws_cloudtrail resources."`
	Instances       []AWSResource `yaml:"instances,omitempty" doc:"aws_instance resources; name is the instance id."`
}

// AWSResource is one AWS resource.
type AWSResource struct {
	Name      string `yaml:"name" req:"1" doc:"Resource name or id."`
	Region    string `yaml:"region,omitempty" doc:"Region; default home_region."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the resource is not managed in Terraform."`
}

// GCP is the GCP side of the company.
type GCP struct {
	Projects             []GCPProject    `yaml:"projects" req:"1" doc:"Projects. Envs prod and staging are both required."`
	Regions              []string        `yaml:"regions" req:"1" doc:"Regions baseline traffic uses."`
	WorkloadIdentityPool string          `yaml:"workload_identity_pool" req:"1" doc:"Workload identity pool CI federates through."`
	Resources            []GCPProjectRes `yaml:"resources" req:"1" doc:"Resources per project."`
	Baseline             GCPBaseline     `yaml:"baseline" req:"1" doc:"Shares that shape everyday Cloud Audit Logs traffic."`
}

// GCPProject is one GCP project.
type GCPProject struct {
	ID     string `yaml:"id" req:"1" doc:"Project id."`
	Number string `yaml:"number" req:"1" doc:"12-digit project number."`
	Env    string `yaml:"env" req:"1" doc:"Environment: prod or staging."`
}

// GCPProjectRes lists the resources of one project.
type GCPProjectRes struct {
	Project         string        `yaml:"project" req:"1" doc:"Env of the project these resources live in."`
	Buckets         []GCPBucket   `yaml:"buckets,omitempty" doc:"google_storage_bucket resources."`
	Firewalls       []GCPResource `yaml:"firewalls,omitempty" doc:"google_compute_firewall resources (global)."`
	Instances       []GCPInstance `yaml:"instances,omitempty" doc:"google_compute_instance resources."`
	ServiceAccounts []GCPResource `yaml:"service_accounts,omitempty" doc:"google_service_account resources; name is the part before @<project>.iam.gserviceaccount.com."`
	LogSinks        []GCPResource `yaml:"log_sinks,omitempty" doc:"google_logging_project_sink resources."`
}

// GCPResource is a global GCP resource.
type GCPResource struct {
	Name      string `yaml:"name" req:"1" doc:"Resource name."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the resource is not managed in Terraform."`
}

// GCPBucket is a Cloud Storage bucket.
type GCPBucket struct {
	Name      string `yaml:"name" req:"1" doc:"Bucket name."`
	Location  string `yaml:"location" req:"1" doc:"Bucket location, for example us."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the bucket is not managed in Terraform."`
}

// GCPInstance is a Compute Engine instance.
type GCPInstance struct {
	Name      string `yaml:"name" req:"1" doc:"Instance name."`
	Zone      string `yaml:"zone" req:"1" doc:"Compute zone."`
	ID        string `yaml:"id" req:"1" doc:"Numeric instance id."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the instance is not managed in Terraform."`
}

// Okta is the Okta org.
type Okta struct {
	Org          string       `yaml:"org" req:"1" doc:"The Okta org host name."`
	FarLocations []string     `yaml:"far_locations" req:"1" doc:"Location names an impossible-travel sign-in can come from; for each person only those at least min_travel_km from home qualify."`
	MinTravelKm  float64      `yaml:"min_travel_km" req:"1" doc:"Least great-circle distance, in km, between a person's home and an impossible-travel sign-in."`
	Baseline     OktaBaseline `yaml:"baseline" req:"1" doc:"Shares that shape everyday System Log traffic."`
}

// GitHub is the GitHub organization.
type GitHub struct {
	Org      string         `yaml:"org" req:"1" doc:"The GitHub organization."`
	Repos    []string       `yaml:"repos" req:"1" doc:"Repository names besides the ci_repos ones."`
	Baseline GitHubBaseline `yaml:"baseline" req:"1" doc:"Shares that shape everyday audit log traffic."`
}

// Workspace is the Google Workspace tenant.
type Workspace struct {
	CustomerID string            `yaml:"customer_id" req:"1" doc:"The Workspace customer id carried in every record."`
	Baseline   WorkspaceBaseline `yaml:"baseline" req:"1" doc:"Shares that shape everyday Workspace audit traffic."`
}

// Options change how strictly a file is checked.
type Options struct {
	// AllowReal accepts values that look real (non-reserved domains, non-documentation addresses, account ids
	// that are not obviously synthetic).
	AllowReal bool
}

// Origin says where the configuration in effect came from.
type Origin struct {
	Path   string // "" for the built-in default
	SHA256 string // hex digest of the file bytes
}

// Builtin reports whether the configuration is the embedded default.
func (o Origin) Builtin() bool { return o.Path == "" }

// Short is the first 12 hex digits of the digest.
func (o Origin) Short() string { return o.SHA256[:12] }

// Describe is the one stderr line a run prints about its configuration.
func (o Origin) Describe() string {
	if o.Builtin() {
		return "config: built-in default (sha256 " + o.Short() + ")"
	}
	return "config: " + o.Path + " (sha256 " + o.Short() + ")"
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Load returns the configuration in effect: the built-in default when path is "", otherwise only the file at
// path. Nothing is merged.
func Load(path string, o Options) (*Config, Origin, error) {
	if path == "" {
		c, err := Parse("default.yaml (built-in)", defaultYAML, o)
		return c, Origin{SHA256: digest(defaultYAML)}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, Origin{}, fmt.Errorf("config: %w", err)
	}
	c, err := Parse(path, b, o)
	return c, Origin{Path: path, SHA256: digest(b)}, err
}

// Default returns the parsed built-in default.
func Default() *Config {
	c, err := Parse("default.yaml (built-in)", defaultYAML, Options{})
	if err != nil {
		panic(err) // the embedded file is tested; failing here is a build defect
	}
	return c
}

// Parse decodes and validates one configuration file. name is used in error messages.
func Parse(name string, data []byte, o Options) (*Config, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, fmt.Errorf("%s: the file is empty", name)
	}
	ck := &checker{file: name, lines: map[string]int{}}
	ck.walk(doc.Content[0], typeOfConfig, "")
	if err := ck.err(); err != nil {
		return nil, err
	}
	var c Config
	if err := doc.Content[0].Decode(&c); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return nil, fmt.Errorf("%s: %s", name, joinLines(te.Errors))
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	v := &validator{checker: ck, c: &c, opts: o}
	v.validate()
	if err := ck.err(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Marshal renders c as YAML (comments are not kept).
func Marshal(c *Config) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
