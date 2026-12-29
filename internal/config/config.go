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
	"strconv"
	"sync"
	"time"

	yaml "go.yaml.in/yaml/v3"
)

//go:embed default.yaml
var defaultYAML []byte

// DefaultYAML returns the built-in default configuration file, byte for byte.
func DefaultYAML() []byte { return bytes.Clone(defaultYAML) }

// Config is the whole configuration file.
type Config struct {
	Version       int            `yaml:"version" req:"1" doc:"Format version of this file. Only 1 exists."`
	Company       Company        `yaml:"company" req:"1" doc:"The fictional company every event happens in."`
	People        []Person       `yaml:"people" req:"1" doc:"People who work at the company."`
	Networks      Networks       `yaml:"networks" req:"1" doc:"Address ranges events come from (IPv4 CIDR, /30 or larger)."`
	Locations     []Location     `yaml:"locations" req:"1" doc:"Places people sign in from, referred to by name."`
	CIRepos       []CIRepo       `yaml:"ci_repos" req:"1" doc:"Repositories whose CI deploys with Terraform."`
	GitHubOIDC    GitHubOIDC     `yaml:"github_oidc" req:"1" doc:"The GitHub Actions OIDC tokens the ci_repos workflows present to AWS (AssumeRoleWithWebIdentity): which token subject form each repository has."`
	NetworkOwners NetworkOwners  `yaml:"network_owners" req:"1" doc:"What IP intelligence (Okta securityContext) reports about each network: AS number, owner and whether it is a proxy."`
	Attackers     Attackers      `yaml:"attackers" req:"1" doc:"Where planted attacks come from. The defaults overlap with benign traffic so no single network rule is perfect."`
	Identities    Identities     `yaml:"identities" req:"1" doc:"How stable the addresses of baseline traffic are, and the benign days that look unusual (VPN, carrier, business trips); scenario events always use fresh addresses."`
	Mix           Mix            `yaml:"mix" req:"1" doc:"The default source mix, used when --sources is not given. Weights are relative. Sources whose section is left out are dropped."`
	Delivery      Delivery       `yaml:"delivery" req:"1" doc:"How events are delivered; the generate flags of the same names override each key."`
	AWS           *AWS           `yaml:"aws,omitempty" doc:"AWS CloudTrail. Left out, the aws source is unavailable."`
	GCP           *GCP           `yaml:"gcp,omitempty" doc:"GCP Cloud Audit Logs. Left out, the gcp source is unavailable."`
	Okta          *Okta          `yaml:"okta,omitempty" doc:"Okta System Log. Left out, the okta source is unavailable."`
	GitHub        *GitHub        `yaml:"github,omitempty" doc:"GitHub audit log. Left out, the github source is unavailable."`
	Workspace     *Workspace     `yaml:"workspace,omitempty" doc:"Google Workspace audit. Left out, the workspace source is unavailable."`
	ChangeStories *ChangeStories `yaml:"change_stories,omitempty" doc:"The opt-in change stories (scenarios named change.*), which plant ground truth for change-timeline tools (docs/timeline-truth.md). Left out, the built-in values apply."`
	UpdateCheck   *bool          `yaml:"update_check,omitempty" doc:"Whether release builds check for a newer simple-events on each run (one request that sends only the version and OS/arch; see Network use in docs/stability.md). Default true; false turns the check off for runs that use this file. SIMPLE_EVENTS_NO_UPDATE_CHECK=1 turns it off for every run."`
}

// UpdateCheckAllowed reports whether the configuration file at path allows the update check: true for the
// built-in default (path "") and for a file without update_check. It reads only that one key, leniently, so it
// can run before the full configuration is loaded; a file that cannot be read or decoded counts as false, so a
// broken file never sends anything.
func UpdateCheckAllowed(path string) bool {
	if path == "" {
		return true
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var v struct {
		UpdateCheck *bool `yaml:"update_check"`
	}
	if err := yaml.Unmarshal(b, &v); err != nil {
		return false
	}
	return v.UpdateCheck == nil || *v.UpdateCheck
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
	// LeftAt and DeactivatedAt feed the credential plan (identities.lifecycle), which is always on.
	LeftAt        string `yaml:"left_at,omitempty" doc:"When the person left the company, RFC 3339. Routine traffic for the person stops then. With offboarded: true and no left_at, a time before the window is drawn from the seed."`
	DeactivatedAt string `yaml:"deactivated_at,omitempty" doc:"When the IdP deactivated the person, RFC 3339, at or after left_at (which it needs). Left out: left_at plus identities.lifecycle.offboarding.deactivation_lag_hours."`
}

// LeftAtTime and DeactivatedAtTime are left_at and deactivated_at as times, zero when not set. Validation has
// checked both parse.
func (p Person) LeftAtTime() time.Time { return parseTime(p.LeftAt) }

// DeactivatedAtTime is deactivated_at as a time, zero when not set (see LeftAtTime).
func (p Person) DeactivatedAtTime() time.Time { return parseTime(p.DeactivatedAt) }

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// Networks are the address ranges events come from.
type Networks struct {
	People     string `yaml:"people" req:"1" doc:"Employees' home and office broadband."`
	VPN        string `yaml:"vpn" req:"1" doc:"The corporate VPN's egress addresses."`
	Carrier    string `yaml:"carrier" req:"1" doc:"The mobile carrier employees sometimes work from."`
	Hotels     string `yaml:"hotels" req:"1" doc:"Hotel and conference networks on business trips."`
	Servers    string `yaml:"servers" req:"1" doc:"Scripts and servers using long-lived IAM user keys."`
	CI         string `yaml:"ci" req:"1" doc:"CI runners (GitHub Actions)."`
	Platform   string `yaml:"platform" req:"1" doc:"Calls made by the remediation tool under test (your own security automation, for example an auto-remediation role): actor_is_platform in the labels."`
	FarAway    string `yaml:"far_away" req:"1" doc:"Sign-ins from another continent or an unknown network."`
	Unfamiliar string `yaml:"unfamiliar" req:"1" doc:"An unfamiliar network a person signs in from after an MFA reset."`
}

// Location is a public place with approximate city-centre coordinates.
type Location struct {
	Name    string `yaml:"name" req:"1" doc:"City name; other entries refer to the location by it."`
	Region  string `yaml:"region" req:"1" doc:"State or region."`
	Country string `yaml:"country" req:"1" doc:"Country."`
	// CountryCode feeds GitHub's actor_location.country_code; left out, GitHub entries carry no actor_location.
	CountryCode string  `yaml:"country_code,omitempty" doc:"ISO 3166-1 alpha-2 code of the country, for example DE. GitHub audit-log entries of people at this location carry it as actor_location.country_code; left out, they carry no actor_location."`
	Postal      string  `yaml:"postal" req:"1" doc:"Postal code."`
	Lat         float64 `yaml:"lat" req:"1" doc:"Latitude, decimal degrees."`
	Lon         float64 `yaml:"lon" req:"1" doc:"Longitude, decimal degrees."`
	TZ          string  `yaml:"timezone" req:"1" doc:"IANA time zone, for example Europe/Berlin."`
}

// CIRepo is a repository whose CI assumes the Terraform role.
type CIRepo struct {
	Repo string `yaml:"repo" req:"1" doc:"owner/name on GitHub."`
	Ref  string `yaml:"ref" req:"1" doc:"Git ref the workflow runs on, for example refs/heads/main."`
}

// GitHubOIDC shapes the GitHub Actions OIDC tokens of the CI repositories. The share is drawn once per
// repository (owner/name) from the run seed, so every token of one repository agrees for the whole run.
type GitHubOIDC struct {
	ImmutableSubjectShare float64 `yaml:"immutable_subject_share" req:"1" doc:"Share of CI repositories whose token subject is GitHub's immutable form repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref> instead of repo:<owner>/<repo>:ref:<ref>, in [0, 1], drawn once per repository for the run. GitHub uses the immutable form by default for repositories created, renamed or transferred after 2026-07-15, and for older ones that opt in; most repositories that deploy to production predate that, so the default is a minority (0.3). The ids are the repository's numeric GitHub ids, the same ones the github source writes as org_id and repo_id. Labels keep the repository as owner/name."`
	SessionNameShare      float64 `yaml:"session_name_convention_share,omitempty" doc:"Share of CI repositories whose workflows set the AWS role session name gha@<owner>@<repo>@<commit> (the commit shortened so the name fits the 64 characters STS allows) instead of the default GitHubActions, in [0, 1], drawn once per repository for the run. The convention lets a change-attribution tool name the repository and commit from the session alone when the AssumeRoleWithWebIdentity record is not in the data (aws.events.deploy.in_flight_at_start). It is a convention a company adopts, not a GitHub default, so 0 by default."`
}

// AWS is the AWS side of the company.
type AWS struct {
	Accounts          []AWSAccount     `yaml:"accounts" req:"1" doc:"Accounts. Envs prod and staging are both required."`
	Regions           []string         `yaml:"regions" req:"1" doc:"Regions baseline traffic and resources use."`
	HomeRegion        string           `yaml:"home_region" req:"1" doc:"Region of resources that list no region."`
	SSOPermissionSets []PermissionSet  `yaml:"sso_permission_sets" req:"1" doc:"IAM Identity Center permission sets people sign in with."`
	CIRole            string           `yaml:"ci_role" req:"1" doc:"Role CI assumes through GitHub OIDC."`
	RemediationRole   string           `yaml:"remediation_role" req:"1" doc:"Role the remediation tool under test uses for its own changes (actor_is_platform in the labels)."`
	IAMUsers          []IAMUser        `yaml:"iam_users" req:"1" doc:"Long-lived IAM users."`
	Resources         []AWSAccountRes  `yaml:"resources" req:"1" doc:"Resources per account."`
	GenerateResources []AWSGenerated   `yaml:"generate_resources,omitempty" doc:"Bulk resources added to resources, for a company with hundreds or thousands of roles, instances and security groups. Their names and ids are derived from the account, type and index, in the style of the listed ones, and stay the same across seeds (like the rest of the world). Left out: none."`
	WorkloadRoles     int              `yaml:"workload_roles,omitempty" doc:"Workloads per account, each a Lambda function with its own execution role, 0 to 1000. 0 (the default): every Lambda and ECS call uses baseline.workloads.lambda_role and ecs_task_role. Above 0, the generator adds that many roles (and their functions) to every account, and Lambda and ECS calls pick one with resource_skew; each role's ECS tasks number baseline.workloads.ecs_tasks."`
	ResourceSkew      float64          `yaml:"resource_skew,omitempty" doc:"Zipf exponent of which resource a read touches and which workload role makes a call, 0 to 4: the resource at rank k (configured ones first, then generated ones, in order) is picked with weight 1/k^s. 0 (the default): uniform. Around 1 matches the long tail of real accounts, where a few resources take most of the traffic."`
	Baseline          AWSBaseline      `yaml:"baseline" req:"1" doc:"Routine CloudTrail traffic: what fills the slots -n gives the aws source."`
	Schedule          Schedule         `yaml:"schedule" req:"1" doc:"How planned AWS objects fit into the event count."`
	Events            AWSEventsPlanned `yaml:"events" req:"1" doc:"Planned AWS objects; they follow the clock, not -n."`
	Writes            AWSWrites        `yaml:"writes" req:"1" doc:"What a write does to a resource."`
	UserAgents        AWSUserAgents    `yaml:"user_agents" req:"1" doc:"The callers' user agents. The service part of an SDK or CLI user agent is added per call."`
	Lookalikes        AWSLookalikes    `yaml:"lookalikes" req:"1" doc:"Benign, unlabelled sequences that resemble planted attacks; they follow the clock."`
	Scenarios         *AWSScenarios    `yaml:"scenarios,omitempty" doc:"Timing of the planted AWS scenarios that take it from configuration. Left out, the built-in values apply."`
}

// AWSUserAgents are the user agents of the clients that call AWS. SDK and CLI user agents name the service of each
// call, so the generator appends that part per call: api/<id>#<version> for aws-sdk-go-v2 (from sdk_go_modules)
// and for the JavaScript SDK (its client version), md/command#<command>.<operation> for the AWS CLI.
type AWSUserAgents struct {
	CLI          string      `yaml:"cli" req:"1" doc:"AWS CLI v2 user agent up to its command, which is appended per call (md/command#<command>.<operation>)."`
	SDKGo        string      `yaml:"sdk_go" req:"1" doc:"aws-sdk-go-v2 user agent up to its service part (scripts with an IAM user key, workloads, the platform). Workloads add exec-env/ and every call api/<id>#<version>."`
	SDKGoModules []SDKModule `yaml:"sdk_go_modules" req:"1" doc:"aws-sdk-go-v2 service modules: for each eventSource service, the api id and module version its user agent names. A service left out gets no api/ part."`
	Terraform    string      `yaml:"terraform" req:"1" doc:"What the Terraform AWS provider puts before the aws-sdk-go-v2 user agent (CI deploys)."`
	SDKJS        string      `yaml:"sdk_js" req:"1" doc:"AWS SDK for JavaScript v3 user agent up to its service part (the CI credentials step, AssumeRoleWithWebIdentity); aws-sdk-js/<version> also gives the api/<id>#<version> appended per call."`
	Console      string      `yaml:"console" req:"1" doc:"Browser user agent of console sessions and sign-ins."`
}

// SDKModule is one aws-sdk-go-v2 service module.
type SDKModule struct {
	Service string `yaml:"service" req:"1" doc:"The eventSource host prefix, for example ec2 or logs."`
	API     string `yaml:"api" req:"1" doc:"The service id the module names in api/<id>, for example cloudwatchlogs for logs."`
	Version string `yaml:"version" req:"1" doc:"The module version, for example 1.182.0."`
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
	// NotGranted lists read-catalog calls the set's policy does not allow. A person's read picks, among
	// aws.baseline.permission_sets.reads, a set that grants the call; when none does, the call is denied.
	NotGranted []string `yaml:"not_granted,omitempty" doc:"Calls of the read catalog (service:Name, as in aws.baseline.reads) the permission set's policy does not grant. A person's read uses a permission set of aws.baseline.permission_sets.reads that grants the call; when none does, the call is denied (with the service's denied error code in aws.baseline.errors.codes)."`
}

// IAMUser is a long-lived AWS IAM user.
type IAMUser struct {
	Name        string `yaml:"name" req:"1" doc:"IAM user name."`
	Owner       string `yaml:"owner,omitempty" doc:"Handle of the person in the user's owner tag; left out, the user is untagged."`
	DisplayName string `yaml:"display_name,omitempty" doc:"The display-name tag."`
}

// GeneratedTypes are the resource types aws.generate_resources can add.
var GeneratedTypes = []string{"iam_role", "instance", "security_group", "state_machine"}

// Words generated IAM roles and workload functions are named from: a service and what it does, as teams name
// their roles (orders-api-role, billing-worker-role). Index i takes service i mod len and job (i / len) mod len;
// past every pair a numeric suffix keeps names unique.
var (
	genServices = []string{"orders", "billing", "search", "ingest", "reports", "notify", "auth", "catalog",
		"payments", "ledger", "media", "export", "audit", "metrics", "inventory", "checkout"}
	genJobs = []string{"api", "worker", "sync", "batch", "etl", "cron", "gateway", "processor"}
)

// GeneratedBase is the service-job name of generated index i (generated roles are GeneratedBase(i)+"-role"),
// with a numeric suffix once every pair is used.
func GeneratedBase(i int) string {
	n := len(genServices) * len(genJobs)
	b := genServices[i%len(genServices)] + "-" + genJobs[(i/len(genServices))%len(genJobs)]
	if i >= n {
		b += "-" + strconv.Itoa(i/n+1)
	}
	return b
}

// Bounds of the bulk-resource keys: they keep a world small enough to build and pick from quickly.
const (
	MaxGenerated     = 10000
	MaxWorkloadRoles = 1000
	MaxResourceSkew  = 4
)

// AWSGenerated asks for count resources of one type in one account.
type AWSGenerated struct {
	Account      string  `yaml:"account" req:"1" doc:"Env of the account the resources live in."`
	Type         string  `yaml:"type" req:"1" doc:"iam_role, instance, security_group or state_machine."`
	Count        int     `yaml:"count" req:"1" doc:"How many, 1 to 10000."`
	ManagedShare float64 `yaml:"managed_share" req:"1" doc:"Share managed in Terraform, in [0, 1]; which ones is derived from the name, so it is stable across seeds."`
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
	ECRRepositories []AWSResource `yaml:"ecr_repositories,omitempty" doc:"aws_ecr_repository resources; name is the repository name. Optional: CI pushes images to the ones managed in Terraform (aws.events.machine_noise.ecr_push)."`
}

// AWSResource is one AWS resource.
type AWSResource struct {
	Name      string `yaml:"name" req:"1" doc:"Resource name or id."`
	Region    string `yaml:"region,omitempty" doc:"Region; default home_region."`
	Terraform string `yaml:"terraform,omitempty" doc:"Resource name in Terraform state; left out, the resource is not managed in Terraform."`
}

// GCP is the GCP side of the company.
type GCP struct {
	Projects                 []GCPProject     `yaml:"projects" req:"1" doc:"Projects. Envs prod and staging are both required."`
	Regions                  []string         `yaml:"regions" req:"1" doc:"Regions baseline traffic uses."`
	WorkloadIdentityPool     string           `yaml:"workload_identity_pool" req:"1" doc:"Workload identity pool CI federates through."`
	WorkloadIdentityProvider string           `yaml:"workload_identity_provider,omitempty" doc:"Provider in the workload identity pool that trusts GitHub Actions tokens (the token exchange's resourceName). Left out, the pool id is used."`
	Resources                []GCPProjectRes  `yaml:"resources" req:"1" doc:"Resources per project."`
	Baseline                 GCPBaseline      `yaml:"baseline" req:"1" doc:"Routine Cloud Audit Logs traffic."`
	Schedule                 Schedule         `yaml:"schedule" req:"1" doc:"How planned GCP objects fit into the event count."`
	Events                   GCPEventsPlanned `yaml:"events" req:"1" doc:"Planned GCP objects; they follow the clock, not -n."`
	Writes                   GCPWrites        `yaml:"writes" req:"1" doc:"What a write does to a resource."`
	Lookalikes               GCPLookalikes    `yaml:"lookalikes" req:"1" doc:"Benign, unlabelled sequences that resemble planted attacks; they follow the clock."`
	GKE                      *GCPGKE          `yaml:"gke,omitempty" doc:"Google Kubernetes Engine traffic: node pool sizes, temporary node pools and clusters, and the GKE lookalikes. The clusters themselves are gcp.resources[].gke_clusters. Left out, the gcp source emits no GKE entries; it is required when a project lists gke_clusters."`
	GCloudCommands           []GCloudCommand  `yaml:"gcloud_commands" req:"1" doc:"The gcloud command a person runs for each method they call from gcloud. It is the command/<command> part of the gcloud user agent (requestMetadata.callerSuppliedUserAgent). Every method the gcp source lets a person call from gcloud needs an entry; a method left out gets the entry of the built-in default.yaml, so a configuration written before the source learned a method keeps loading, and an entry given here always wins."`
	// SecretManager is optional: a configuration without it emits no Secret Manager entries.
	SecretManager *GCPSecretManager `yaml:"secret_manager,omitempty" doc:"Secret Manager: the secrets, who reads them and the planned secret writes. Left out, the gcp source emits no Secret Manager entries."`
	// VPC networks (gcp_network.go).
	Network *GCPNetworking `yaml:"network,omitempty" doc:"How VPC networks, subnetworks and routes change. Needed when gcp.resources lists networks or subnetworks; left out, the gcp source writes no network, subnetwork or route entries."`
	// System Event and Policy Denied streams (gcp_audit_streams.go).
	AuditStreams *GCPAuditStreams `yaml:"audit_streams,omitempty" doc:"The System Event and Policy Denied audit log streams. Left out, the section of the built-in default.yaml applies, so a configuration written before these streams keeps loading; set its rates to 0 to write neither."`
	// Cloud Run and Cloud Functions (gcp_serverless.go).
	Serverless *GCPServerless `yaml:"serverless,omitempty" doc:"Cloud Run services and Cloud Run functions: which exist and how they change. Left out, the gcp source writes no Cloud Run or Cloud Functions entries."`
	// BigQuery (gcp_bigquery.go) is optional: a configuration without it emits no BigQuery entries.
	BigQuery *GCPBigQuery `yaml:"bigquery,omitempty" doc:"BigQuery: the datasets and tables, the routine jobs, the planned dataset writes, the lookalikes and the planted scenarios' scripts. Left out, the gcp source emits no BigQuery entries."`
	// Cloud SQL (gcp_cloudsql.go).
	CloudSQL *GCPCloudSQL `yaml:"cloud_sql,omitempty" doc:"How Cloud SQL instances, their users and backups change. Needed when gcp.resources lists sql_instances; left out, the gcp source writes no Cloud SQL entries."`
	// Cloud KMS (gcp_kms.go). Optional: a configuration without it emits no Cloud KMS entries.
	KMS *GCPKMS `yaml:"kms,omitempty" doc:"Cloud KMS: the key rings and keys, who encrypts and decrypts with them, and the planned key writes. Left out, the gcp source emits no Cloud KMS entries."`
}

// GCloudCommand maps one Cloud Audit Logs method to the gcloud command that calls it.
type GCloudCommand struct {
	Method  string `yaml:"method" req:"1" doc:"protoPayload.methodName, as the gcp source writes it."`
	Command string `yaml:"command" req:"1" doc:"The gcloud command in the dotted form gcloud writes into its user agent, for example gcloud.compute.instances.list."`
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
	// VPC networks (gcp_network.go).
	Networks    []GCPNetwork    `yaml:"networks,omitempty" doc:"google_compute_network resources (global VPC networks)."`
	Subnetworks []GCPSubnetwork `yaml:"subnetworks,omitempty" doc:"google_compute_subnetwork resources (regional)."`
	GKEClusters []GKECluster    `yaml:"gke_clusters,omitempty" doc:"google_container_cluster resources, each with its google_container_node_pool resources."`
	// Cloud SQL (gcp_cloudsql.go).
	SQLInstances []GCPSQLInstance `yaml:"sql_instances,omitempty" doc:"google_sql_database_instance resources (Cloud SQL instances)."`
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
	Org          string         `yaml:"org" req:"1" doc:"The Okta org host name."`
	FarLocations []string       `yaml:"far_locations" req:"1" doc:"Location names an impossible-travel sign-in can come from; for each person only those at least min_travel_km from home qualify."`
	MinTravelKm  float64        `yaml:"min_travel_km" req:"1" doc:"Least great-circle distance, in km, between a person's home and an impossible-travel sign-in."`
	AdminTeams   []string       `yaml:"admin_teams" req:"1" doc:"Teams whose active people administer the org (deactivations, MFA resets, role grants)."`
	Baseline     OktaBaseline   `yaml:"baseline" req:"1" doc:"Routine System Log traffic."`
	Schedule     Schedule       `yaml:"schedule" req:"1" doc:"How planned Okta sequences fit into the event count."`
	Lookalikes   OktaLookalikes `yaml:"lookalikes" req:"1" doc:"Benign, unlabelled sequences that resemble planted attacks; they follow the clock. VPN, carrier and travel sign-ins come from identities."`
	Scenarios    *OktaScenarios `yaml:"scenarios,omitempty" doc:"Shape of the planted Okta scenarios that take it from configuration. Left out, the built-in values apply."`
}

// GitHub is the GitHub organization.
type GitHub struct {
	Org        string              `yaml:"org" req:"1" doc:"The GitHub organization."`
	Repos      []string            `yaml:"repos" req:"1" doc:"Repository names besides the ci_repos ones."`
	OwnerTeams []string            `yaml:"owner_teams" req:"1" doc:"Teams whose active people are organization owners (invitations, membership changes, token approvals)."`
	Business   *GitHubBusiness     `yaml:"business,omitempty" doc:"The enterprise account that owns the organization (GitHub Enterprise Cloud). Every audit-log entry then carries business and business_id; left out, the organization belongs to no enterprise and entries carry neither."`
	Baseline   GitHubBaseline      `yaml:"baseline" req:"1" doc:"Routine audit log traffic: pull request work and CI runs."`
	Schedule   Schedule            `yaml:"schedule" req:"1" doc:"How planned GitHub objects fit into the event count."`
	Events     GitHubEventsPlanned `yaml:"events" req:"1" doc:"Planned changes to the organization; they follow the clock, not -n."`
	Lookalikes GitHubLookalikes    `yaml:"lookalikes" req:"1" doc:"Benign, unlabelled entries that resemble planted attacks; they follow the clock."`
	FanOut     GitHubFanOut        `yaml:"fan_out" req:"1" doc:"Entries one call logs besides its own (a captured organization: repo.create logs repository merge settings first, repo.destroy is followed by a vulnerability-alerts entry)."`
	Stream     *GitHubStream       `yaml:"stream,omitempty" doc:"Entries only audit-log streaming delivers (api.request, git.clone, git.push), mixed into routine traffic. Left out (the default), the output has none of them."`
}

// GitHubBusiness is the enterprise account an organization belongs to.
type GitHubBusiness struct {
	Name string `yaml:"name" req:"1" doc:"The enterprise slug, as audit-log entries carry it in business."`
	ID   int64  `yaml:"id" req:"1" doc:"The enterprise's numeric id (business_id)."`
}

// Workspace is the Google Workspace tenant.
type Workspace struct {
	CustomerID string                 `yaml:"customer_id" req:"1" doc:"The Workspace customer id carried in every record."`
	AdminTeams []string               `yaml:"admin_teams" req:"1" doc:"Teams whose active people make admin console changes."`
	Baseline   WorkspaceBaseline      `yaml:"baseline" req:"1" doc:"Routine Workspace audit traffic."`
	Schedule   Schedule               `yaml:"schedule" req:"1" doc:"How planned Workspace objects fit into the event count."`
	Events     WorkspaceEventsPlanned `yaml:"events" req:"1" doc:"Planned admin console changes; they follow the clock, not -n."`
	Lookalikes WorkspaceLookalikes    `yaml:"lookalikes" req:"1" doc:"Benign, unlabelled sequences that resemble planted attacks; they follow the clock."`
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
	fillGCloudCommands(&c)
	fillGCPAuditStreams(&c)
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

// DefaultLifecycle returns the built-in identities.lifecycle block of default.yaml, parsed once. Callers must not
// modify it.
var DefaultLifecycle = sync.OnceValue(func() *Lifecycle { return Default().Identities.Lifecycle })
