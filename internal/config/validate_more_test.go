package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validateStruct runs the semantic checks on an already decoded configuration and returns the error text, or ""
// when it is valid. Starting from Default() and changing one field reaches checks a YAML edit cannot isolate.
func validateStruct(c *Config, o Options) string {
	ck := &checker{file: "s.yaml", lines: map[string]int{}}
	v := &validator{checker: ck, c: c, opts: o}
	v.validate()
	if err := ck.err(); err != nil {
		return err.Error()
	}
	return ""
}

func ptrF(x float64) *float64 { return &x }

func TestValidateStructDefaultIsValid(t *testing.T) {
	t.Parallel()
	if msg := validateStruct(Default(), Options{}); msg != "" {
		t.Fatalf("the default should validate: %s", msg)
	}
}

// Each edit breaks one rule; the error names the key path and the problem.
func TestValidateRejectsEachRule(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(c *Config)
		want []string
	}{
		// Top level, company, CI repositories.
		{"version", func(c *Config) { c.Version = 2 }, []string{"version: must be 1, got 2"}},
		{"domain", func(c *Config) { c.Company.Domain = "not a domain" }, []string{`company.domain: "not a domain" is not a domain name`}},
		{"repo", func(c *Config) { c.CIRepos[0].Repo = "noslash" }, []string{`ci_repos[0].repo: "noslash" is not owner/name`}},
		{"ref", func(c *Config) { c.CIRepos[0].Ref = "main" }, []string{`ci_repos[0].ref: "main" is not a git ref`}},
		{"no repos", func(c *Config) { c.CIRepos = nil }, []string{"ci_repos: needs at least one repository"}},
		{"session name share", func(c *Config) { c.GitHubOIDC.SessionNameShare = -0.1 },
			[]string{"github_oidc.session_name_convention_share: must be within [0, 1]"}},
		{"in flight deploys", func(c *Config) { c.AWS.Events.Deploy.InFlightAtStart = 11 },
			[]string{"aws.events.deploy.in_flight_at_start: must be within [0, 10], got 11"}},
		{"github oidc share", func(c *Config) { c.GitHubOIDC.ImmutableSubjectShare = 1.5 },
			[]string{"github_oidc.immutable_subject_share: must be within [0, 1]"}},

		// People and locations.
		{"handle", func(c *Config) { c.People[0].Handle = "Bad Handle" }, []string{`people[0].handle: "Bad Handle" is not a handle`}},
		{"name and team", func(c *Config) { c.People[0].Name, c.People[0].Team = " ", "" },
			[]string{"people[0].name: must not be empty", "people[0].team: must not be empty"}},
		{"everyone offboarded", func(c *Config) {
			for i := range c.People {
				c.People[i].Offboarded = true
			}
		}, []string{"people: needs at least one active (not offboarded) person"}},
		{"location fields", func(c *Config) {
			c.Locations[0].Lat, c.Locations[0].Lon, c.Locations[0].TZ = 100, math.NaN(), "Local"
			c.Locations[1].Name = c.Locations[2].Name
		}, []string{"locations[0].lat: must be within [-90, 90], got 100", "locations[0].lon: must be within [-180, 180]",
			`locations[0].timezone: "Local" is not an IANA time zone`, "locations[2].name: duplicate location"}},
		{"empty location name", func(c *Config) { c.Locations[len(c.Locations)-1].Name = "" }, []string{".name: must not be empty"}},

		// Networks.
		{"network forms", func(c *Config) {
			c.Networks.VPN, c.Networks.Carrier, c.Networks.Servers = "nope", "2001:db8::/32", "203.0.113.248/31"
		}, []string{`networks.vpn: "nope" is not a CIDR range`, `networks.carrier: "2001:db8::/32": only IPv4 ranges are supported`,
			`networks.servers: "203.0.113.248/31" is too small; use /30 or larger`}},

		// Working hours.
		{"clock", func(c *Config) { c.Company.WorkingHours.Start, c.Company.WorkingHours.End = "9am", "24:30" },
			[]string{`company.working_hours.start: "9am" is not HH:MM`, `company.working_hours.end: "24:30" is not HH:MM`}},
		{"weekdays", func(c *Config) { c.Company.WorkingHours.Weekdays = nil }, []string{"company.working_hours.weekdays: needs at least one day"}},
		{"duplicate weekday", func(c *Config) { c.Company.WorkingHours.Weekdays = []string{"mon", "mon"} }, []string{`company.working_hours.weekdays[1]: duplicate "mon"`}},
		{"weights", func(c *Config) {
			c.Company.WorkingHours.OutsideWeight, c.Company.WorkingHours.WeekendWeight = 2, math.NaN()
		},
			[]string{"company.working_hours.outside_hours_weight: must be within [0, 1], got 2", "company.working_hours.weekend_weight: must be within [0, 1]"}},

		// AWS.
		{"aws account ids", func(c *Config) { c.AWS.Accounts[0].ID = "12"; c.AWS.Accounts[1].ID = "12" },
			[]string{`aws.accounts[0].id: "12" is not a 12-digit account id`, `aws.accounts[1].id: duplicate account id "12"`}},
		{"aws env", func(c *Config) { c.AWS.Accounts[1].Env = "dev" }, []string{`aws.accounts[1].env: "dev": env must be prod or staging`}},
		{"aws duplicate env", func(c *Config) { c.AWS.Accounts[1].Env = "prod" }, []string{`aws.accounts[1].env: duplicate env "prod"`}},
		{"aws regions", func(c *Config) { c.AWS.Regions = nil }, []string{"aws.regions: needs at least one region", "aws.home_region:"}},
		{"permission sets", func(c *Config) { c.AWS.SSOPermissionSets = nil },
			[]string{"aws.sso_permission_sets: needs at least one permission set", "needs permission set ReadOnlyAccess"}},
		{"permission set id", func(c *Config) { c.AWS.SSOPermissionSets[0].ID = "XYZ" }, []string{`aws.sso_permission_sets[0].id: "XYZ" is not 16 lowercase hex digits`}},
		{"roles", func(c *Config) { c.AWS.CIRole, c.AWS.RemediationRole = "bad role!", "" },
			[]string{`aws.ci_role: "bad role!" is not a role name`, `aws.remediation_role: "" is not a role name`}},
		{"iam user name", func(c *Config) { c.AWS.IAMUsers[0].Name = "bad name!" }, []string{`aws.iam_users[0].name: "bad name!" is not an IAM user name`}},
		{"iam user kinds", func(c *Config) { c.AWS.IAMUsers = c.AWS.IAMUsers[:0] },
			[]string{"needs a user owned by an active person", "needs an untagged user without a display name", "needs two untagged users with a display name"}},
		{"aws resources", func(c *Config) {
			c.AWS.Resources[1].Account = "prod"
			c.AWS.Resources[0].Trails = nil
			c.AWS.Resources[0].S3Buckets[0].Region = "mars-1"
		}, []string{`aws.resources[1].account: duplicate account "prod"`, "aws.resources: needs the resources of account staging",
			"aws.resources[0]: needs a trail", `aws.resources[0].s3_buckets[0].region: "mars-1" is not in aws.regions`}},

		// GCP.
		{"gcp projects", func(c *Config) {
			c.GCP.Projects[0].ID = "BAD"
			c.GCP.Projects[0].Number = "12"
			c.GCP.Projects[1].Number = "123412341234"
		}, []string{`gcp.projects[0].id: "BAD" is not a project id`, `gcp.projects[0].number: "12" is not a 12-digit project number`,
			`gcp.projects[1].number: "123412341234" looks like a real project number`}},
		{"gcp duplicate project", func(c *Config) { c.GCP.Projects[1].ID = c.GCP.Projects[0].ID }, []string{"gcp.projects[1].id: duplicate project id"}},
		{"gcp regions and pool", func(c *Config) { c.GCP.Regions, c.GCP.WorkloadIdentityPool = nil, "bad pool!" },
			[]string{"gcp.regions: needs at least one region", `gcp.workload_identity_pool: "bad pool!" is not a pool id`}},
		{"gcp resources", func(c *Config) {
			c.GCP.Resources[1].Project = "prod"
			c.GCP.Resources[0].LogSinks = nil
			c.GCP.Resources[0].Instances[0].ID = "abc"
		}, []string{`gcp.resources[1].project: duplicate project "prod"`, "gcp.resources: needs the resources of project staging",
			"gcp.resources[0]: needs a log sink", `gcp.resources[0].instances[0].id: "abc" is not a numeric instance id`}},
		{"gcp resource env", func(c *Config) { c.GCP.Resources[0].Project = "qa" }, []string{`gcp.resources[0].project: "qa" is not an env in gcp.projects`}},

		// Okta, GitHub, Workspace.
		{"okta org", func(c *Config) { c.Okta.Org = "bad org" }, []string{`okta.org: "bad org" is not a host name`}},
		{"okta far locations", func(c *Config) { c.Okta.FarLocations = nil }, []string{"okta.far_locations: needs at least one location"}},
		{"okta travel", func(c *Config) { c.Okta.MinTravelKm = 0 }, []string{"okta.min_travel_km: must be > 0, got 0"}},
		{"okta admins are everyone", func(c *Config) {
			c.Okta.AdminTeams = nil
			for _, p := range c.People {
				c.Okta.AdminTeams = append(c.Okta.AdminTeams, p.Team)
			}
		}, []string{"people: the okta source needs at least one active person outside okta.admin_teams"}},
		{"github org", func(c *Config) { c.GitHub.Org = "bad org!" }, []string{`github.org: "bad org!" is not an organization name`}},
		{"github repos", func(c *Config) { c.GitHub.Repos = append(c.GitHub.Repos, c.GitHub.Repos[0], "a/b") },
			[]string{"duplicate", `"a/b" is not a repository name`}},
		{"github teams", func(c *Config) { c.GitHub.OwnerTeams = nil }, []string{"github.owner_teams: needs at least one team"}},

		// Traffic.
		{"mix negative", func(c *Config) { c.Mix.GCP = -1 }, []string{"mix.gcp: must be a number >= 0, got -1"}},
		{"outage", func(c *Config) { c.Delivery.OutageMinutes = 0 }, []string{"delivery.outage_minutes: must be > 0, got 0"}},
		{"stay", func(c *Config) { c.Identities.Travel.StayDays = Range{Min: 0, Max: 2} }, []string{"identities.travel.stay_days.min: must be > 0, got 0"}},
		{"range order", func(c *Config) { c.Identities.Travel.StayDays = Range{Min: 3, Max: 2} }, []string{"identities.travel.stay_days.max: must be >= min (3), got 2"}},
		{"range finite", func(c *Config) { c.Identities.Travel.StayDays = Range{Min: 1, Max: math.Inf(1)} },
			[]string{"identities.travel.stay_days: min and max must be finite numbers"}},
		{"range below floor", func(c *Config) { c.GCP.Baseline.ReceiveLagSeconds = Range{Min: -1, Max: 2} },
			[]string{"gcp.baseline.receive_lag_seconds.min: must be >= 0, got -1"}},
		{"owner", func(c *Config) { c.NetworkOwners.VPN = NetworkOwner{ASN: 0, ASNs: 0, Org: " ", Domain: "nope"} },
			[]string{"network_owners.vpn.asns: must be within [1, 16], got 0", "network_owners.vpn.asn: must be an AS number, got 0",
				"network_owners.vpn.org: must not be empty", `network_owners.vpn.domain: "nope" is not a domain name`}},
		{"owner domain", func(c *Config) { c.NetworkOwners.VPN.Domain = "acme.io" }, []string{`network_owners.vpn.domain: "acme.io" is not a reserved example domain`}},
		{"aws errors", func(c *Config) {
			c.AWS.Baseline.Errors.Share = 2
			c.AWS.Baseline.Errors.Codes = []AWSErrorCode{{Call: "kms", Code: " ", Message: "m", Weight: -1}}
			c.AWS.SSOPermissionSets[2].NotGranted = []string{"kms:Decrypt"}
		}, []string{"aws.baseline.errors.share: must be within [0, 1], got 2", "aws.baseline.errors.codes[0]: needs a code and a message",
			"aws.baseline.errors.codes[0].weight: must be a number >= 0, got -1",
			`aws.sso_permission_sets[2].not_granted[0]: "kms:Decrypt" needs a denied row`}},
		{"aws user agents", func(c *Config) {
			u := &c.AWS.UserAgents
			u.CLI, u.SDKJS = "", "js/1"
			u.SDKGoModules = append(u.SDKGoModules, SDKModule{Service: "ec2"}, SDKModule{Service: "x"})
		}, []string{"aws.user_agents.cli: must not be empty", `aws.user_agents.sdk_js: must start with aws-sdk-js/<version>, got "js/1"`,
			`.service: duplicate "ec2"`, "needs service, api and version"}},
		{"okta outside networks", func(c *Config) { c.Okta.Baseline.OutsideNetworks = NetworkWeights{} },
			[]string{"okta.baseline.outside_networks: needs at least one weight above 0"}},
		{"okta mfa", func(c *Config) {
			m := c.Okta.Baseline.MFA
			m.SecondFactors, m.WrongPassword, m.PushDenied, m.PushUnanswered = OktaFactors{}, 2, 0.6, 0.6
			m.StepSeconds, m.AnswerSeconds, m.ExpirySeconds = Range{Min: -1, Max: 1}, Range{Min: 5, Max: 1}, Range{Min: math.NaN(), Max: 1}
		}, []string{"okta.baseline.mfa.second_factors: needs at least one weight above 0",
			"okta.baseline.mfa.wrong_password: must be within [0, 1], got 2",
			"okta.baseline.mfa: push_denied plus push_unanswered must be at most 1, got 1.2",
			"okta.baseline.mfa.step_seconds.min: must be >= 0, got -1", "okta.baseline.mfa.answer_seconds.max: must be >= min (5), got 1",
			"okta.baseline.mfa.expiry_seconds: min and max must be finite numbers"}},
		{"okta mfa fatigue", func(c *Config) {
			f := &c.Okta.Scenarios.MFAFatigue
			f.Pushes, f.Denied, f.EnrolAfterSeconds = IntRange{Min: 1, Max: 101}, -0.1, Range{Min: 2, Max: 1}
			f.PushGapSeconds.Min, f.StepSeconds.Min, f.AnswerSeconds.Min, f.ExpirySeconds.Min = -1, -1, -1, -1
		}, []string{"okta.scenarios.mfa_fatigue.pushes.max: must be within [min, 100], got 101",
			"okta.scenarios.mfa_fatigue.denied: must be within [0, 1], got -0.1",
			"okta.scenarios.mfa_fatigue.push_gap_seconds.min", "okta.scenarios.mfa_fatigue.step_seconds.min",
			"okta.scenarios.mfa_fatigue.answer_seconds.min", "okta.scenarios.mfa_fatigue.expiry_seconds.min",
			"okta.scenarios.mfa_fatigue.enrol_after_seconds.max: must be >= min (2), got 1"}},
		{"attacker weight", func(c *Config) { c.Attackers.MFAEnrolNetworks.People = -1 }, []string{"attackers.mfa_enrol_networks.people: must be a number >= 0, got -1"}},
		{"aws permission set refs", func(c *Config) {
			c.AWS.Baseline.PermissionSet = AWSPermissionSet{Reads: []string{"Nope"}, Console: "Nope", Changes: "Nope"}
			c.AWS.Lookalikes.ServiceIAMUser.PermissionSet = "Nope"
		}, []string{`aws.baseline.permission_sets.reads[0]: "Nope" is not in aws.sso_permission_sets`,
			`aws.baseline.permission_sets.console: "Nope"`, `aws.baseline.permission_sets.changes: "Nope"`,
			`aws.lookalikes.service_iam_user.permission_set: "Nope"`}},
		{"aws permission set reads empty", func(c *Config) { c.AWS.Baseline.PermissionSet.Reads = nil },
			[]string{"aws.baseline.permission_sets.reads: needs at least one permission set"}},
		{"aws workloads", func(c *Config) { c.AWS.Baseline.Workloads.ECSTasks, c.AWS.Baseline.Workloads.CredentialHours = 0, 13 },
			[]string{"aws.baseline.workloads.ecs_tasks: must be within [1, 64], got 0", "aws.baseline.workloads.credential_hours: must be within [1, 12], got 13"}},
		{"aws s3 on behalf", func(c *Config) {
			m, n := 10.0, 0
			c.AWS.Baseline.S3OnBehalf = &AWSS3OnBehalf{SessionMinutes: &m, Sessions: &n, ObjectKeys: []string{"ok/{uuid}", " ", "x/{bad}"}}
		}, []string{"aws.baseline.s3_on_behalf.session_minutes: must be within [15, 2160]", "aws.baseline.s3_on_behalf.sessions: must be within [1, 10000], got 0",
			`aws.baseline.s3_on_behalf.object_keys[1]: must be a non-empty key`, `aws.baseline.s3_on_behalf.object_keys[2]: must be a non-empty key whose only placeholders are {yyyy}`}},
		{"aws eks share without the block", func(c *Config) { c.AWS.Baseline.Events = AWSEvents{Reads: 0.5, EKS: 0.5} },
			[]string{"aws.baseline.eks: is required when events.eks is above 0"}},
		{"aws eks", func(c *Config) {
			c.AWS.Baseline.EKS = &AWSEKS{Namespaces: 501, Pods: 101, SessionMinutes: 5, RunShare: 0.5, WriteShare: 0.6, StartedBeforeWindow: 2}
		}, []string{"aws.baseline.eks.workloads: must be within [1, 5000], got 0", "aws.baseline.eks.namespaces: must be within [1, 500], got 501",
			"aws.baseline.eks.pods: must be within [1, 100], got 101", "aws.baseline.eks.session_minutes: must be within [15, 720]",
			"aws.baseline.eks.started_before_window: must be within [0, 1], got 2", "run_share + write_share must be at most 1, got 1.1",
			"aws.baseline.eks.write_kinds: needs at least one kind", "aws.baseline.eks.run_share: is above 0, so account prod needs state machines"}},
		{"aws eks write kinds", func(c *Config) {
			c.AWS.Baseline.EKS = &AWSEKS{Workloads: 1, Namespaces: 1, Pods: 1, SessionMinutes: 60, WriteKinds: []string{"nope"}}
		}, []string{`aws.baseline.eks.write_kinds[0]: "nope" is not one of aws_s3_bucket`}},
		{"aws eks hour multipliers", func(c *Config) {
			c.AWS.Baseline.EKS = &AWSEKS{Workloads: 1, Namespaces: 1, Pods: 1, SessionMinutes: 60,
				HourMultipliers: []HourMultiplier{{Hour: -1, Multiplier: 0}, {Hour: 5, Multiplier: math.NaN()}, {Hour: 5, Multiplier: 0}}}
		}, []string{"aws.baseline.eks.hour_multipliers[0].hour: must be within [0, 23], got -1",
			"aws.baseline.eks.hour_multipliers[1].multiplier: must be finite and >= 0", "aws.baseline.eks.hour_multipliers[2].hour: duplicates UTC hour 5",
			"aws.baseline.eks.hour_multipliers: needs at least one positive multiplier"}},
		{"aws reads mix", func(c *Config) {
			c.AWS.Baseline.Reads = []Weighted{{Call: "s3:ListBuckets", Weight: 0}, {Call: "s3:ListBuckets", Weight: 0}}
		}, []string{`aws.baseline.reads[1].call: duplicate "s3:ListBuckets"`, "aws.baseline.reads: needs at least one weight above 0"}},
		{"schedule", func(c *Config) { c.GitHub.Schedule.MaxWaitMinutes = 0 }, []string{"github.schedule.max_wait_minutes: must be a number > 0, got 0"}},
		{"deploy", func(c *Config) {
			d := &c.AWS.Events.Deploy
			d.FirstCallSeconds, d.SessionMinutes = nil, 5
			d.Resources = IntRange{Min: 2, Max: 100}
			d.ResourceKinds = []string{"aws_s3_bucket", "aws_s3_bucket", "aws_rds_cluster"}
		}, []string{`aws.events.deploy: missing required key "first_call_seconds"`, "aws.events.deploy.session_minutes: must be within [15, 720]",
			"aws.events.deploy.resources.max: must be within [min, 50], got 100", `aws.events.deploy.resource_kinds[1]: duplicate "aws_s3_bucket"`,
			`aws.events.deploy.resource_kinds[2]: "aws_rds_cluster" is not one of aws_s3_bucket`}},
		{"hand change", func(c *Config) { c.AWS.Events.HandChange.LookSeconds = nil }, []string{`aws.events.hand_change: missing required key "look_seconds"`}},
		{"rate units", func(c *Config) { c.AWS.Events.ScaleOut.Rate = Rate{} },
			[]string{"aws.events.scale_out: needs exactly one of per_day, per_workday, per_week, per_month, got 0"}},
		{"start execution rate", func(c *Config) { c.AWS.Events.StartExecution = &Planned{Rate: Rate{PerDay: ptrF(-1)}} },
			[]string{"aws.events.start_execution.per_day: must be a number >= 0, got -1"}},
		{"hour multiplier out of range", func(c *Config) {
			c.AWS.Events.StartExecution = &Planned{Rate: Rate{PerDay: ptrF(1), HourMultipliers: []HourMultiplier{{Hour: 24, Multiplier: 2}}}}
		}, []string{"aws.events.start_execution.hour_multipliers[0].hour: must be within [0, 23], got 24"}},
		{"duplicate hour multiplier", func(c *Config) {
			c.AWS.Events.StartExecution = &Planned{Rate: Rate{PerDay: ptrF(1), HourMultipliers: []HourMultiplier{{Hour: 0, Multiplier: 2}, {Hour: 0, Multiplier: 4}}}}
		}, []string{"aws.events.start_execution.hour_multipliers[1].hour: duplicates UTC hour 0"}},
		{"states task rate", func(c *Config) {
			c.AWS.Events.MachineNoise = &AWSMachineNoise{StatesTask: &StatesTask{Rate: Rate{PerWeek: ptrF(-2)}}}
		}, []string{"aws.events.machine_noise.states_task.per_week: must be a number >= 0, got -2"}},
		{"states task weights zero", func(c *Config) {
			z := 0.0
			c.AWS.Events.MachineNoise = &AWSMachineNoise{StatesTask: &StatesTask{Rate: Rate{PerDay: ptrF(1)}, Heartbeat: &z, Success: &z, Failure: &z}}
		}, []string{"aws.events.machine_noise.states_task: needs at least one weight above 0"}},
		{"states task weight negative", func(c *Config) {
			c.AWS.Events.MachineNoise = &AWSMachineNoise{StatesTask: &StatesTask{Rate: Rate{PerDay: ptrF(1)}, Failure: ptrF(-1)}}
		}, []string{"aws.events.machine_noise.states_task.failure: must be a number >= 0, got -1"}},
		{"create log stream rate", func(c *Config) {
			c.AWS.Events.SteadyWrites = &AWSSteadyWrites{CreateLogStream: &Planned{Rate: Rate{PerDay: ptrF(-1)}}}
		}, []string{"aws.events.steady_writes.create_log_stream.per_day: must be a number >= 0, got -1"}},
		{"delete log stream age", func(c *Config) {
			c.AWS.Events.SteadyWrites = &AWSSteadyWrites{DeleteLogStream: &LogStreamDelete{Rate: Rate{PerDay: ptrF(1)}, AgeDays: Range{Min: 9, Max: 3}}}
		}, []string{"aws.events.steady_writes.delete_log_stream.age_days.max: must be >= min (9), got 3"}},
		{"ssh public key console share", func(c *Config) {
			c.AWS.Events.SteadyWrites = &AWSSteadyWrites{SSHPublicKey: &SSHPublicKey{Rate: Rate{PerWorkday: ptrF(1)}, ConsoleShare: 1.5}}
		}, []string{"aws.events.steady_writes.ssh_public_key.console_share: must be within [0, 1], got 1.5"}},
		{"service iam user", func(c *Config) {
			l := &c.AWS.Lookalikes.ServiceIAMUser
			l.Teams, l.Policies = nil, nil
		}, []string{"aws.lookalikes.service_iam_user.teams: needs at least one team", "aws.lookalikes.service_iam_user.policies: needs at least one policy"}},
		{"service iam user policy", func(c *Config) { c.AWS.Lookalikes.ServiceIAMUser.Policies = []string{"ReadOnly"} },
			[]string{`aws.lookalikes.service_iam_user.policies[0]: "ReadOnly" is not an IAM policy ARN`}},
		{"mistyped failures", func(c *Config) { c.Workspace.Lookalikes.MistypedPassword.Failures = IntRange{Min: 0, Max: 2} },
			[]string{"workspace.lookalikes.mistyped_password.failures.min: must be within [1, 20], got 0"}},
	} {
		c := Default()
		tc.edit(c)
		msg := validateStruct(c, Options{})
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: want %q in:\n%s", tc.name, w, msg)
			}
		}
	}
}

// Real-looking values are accepted with AllowReal, but malformed ones never are.
func TestAllowRealKeepsFormatChecks(t *testing.T) {
	t.Parallel()
	c := Default()
	c.NetworkOwners.VPN.ASN = 13335
	c.NetworkOwners.VPN.Domain = "acme.io"
	c.GCP.Projects[1].Number = "123412341234"
	if msg := validateStruct(c, Options{AllowReal: true}); msg != "" {
		t.Fatalf("AllowReal should accept real-looking values: %s", msg)
	}
	if msg := validateStruct(c, Options{}); !strings.Contains(msg, "--allow-real-values") || !strings.Contains(msg, "13335 to 13335 is outside the RFC 5398") {
		t.Fatalf("without AllowReal: %s", msg)
	}
	c.GCP.Projects[1].Number = "12"
	if msg := validateStruct(c, Options{AllowReal: true}); !strings.Contains(msg, "is not a 12-digit project number") {
		t.Fatalf("format checks still apply with AllowReal: %s", msg)
	}
}

// A registered call catalog rejects calls it does not list, suggesting the closest one or listing them all.
func TestMixChecksRegisteredCatalog(t *testing.T) {
	const path = "test.baseline.reads"
	RegisterCatalog(path, []string{"s3:ListBuckets", "ec2:DescribeInstances"})
	t.Cleanup(func() {
		catalogMu.Lock()
		delete(catalogs, path)
		catalogMu.Unlock()
	})
	ck := &checker{file: "s.yaml", lines: map[string]int{}}
	v := &validator{checker: ck, c: Default()}
	v.mix(path, []Weighted{{"s3:ListBuckets", 1}, {"s3:ListBucket", 1}, {"iam:Nothing", 1}, {"x", math.NaN()}})
	msg := ck.err().Error()
	for _, w := range []string{
		`test.baseline.reads[1].call: "s3:ListBucket" is not a call the source knows (did you mean "s3:ListBuckets"?)`,
		`test.baseline.reads[2].call: "iam:Nothing" is not a call the source knows; known: ec2:DescribeInstances, s3:ListBuckets`,
		"test.baseline.reads[3].weight: must be a number >= 0, got NaN",
	} {
		if !strings.Contains(msg, w) {
			t.Errorf("want %q in:\n%s", w, msg)
		}
	}
	// The catalog is a copy: changing the caller's slice later does not change it.
	calls := []string{"a:B"}
	RegisterCatalog(path, calls)
	calls[0] = "c:D"
	if got := catalog(path); len(got) != 1 || got[0] != "a:B" {
		t.Fatalf("catalog = %v", got)
	}
}

// The gcloud command table: well-formed commands, each method once, and the registered methods all covered.
func TestGCloudCommandsChecked(t *testing.T) {
	const path = "test.gcloud_commands"
	RegisterCatalog(path, []string{"m.get", "m.list"})
	t.Cleanup(func() {
		catalogMu.Lock()
		delete(catalogs, path)
		catalogMu.Unlock()
	})
	ck := &checker{file: "s.yaml", lines: map[string]int{}}
	v := &validator{checker: ck, c: Default()}
	v.gcloudCommands(path, []GCloudCommand{{"m.get", "gcloud.m.get"}, {"m.get", "gcloud.m.describe"}, {"x.y", "gcloud.x"}, {"m.get", "Compute Instances"}})
	msg := ck.err().Error()
	for _, w := range []string{
		`test.gcloud_commands[1].method: duplicate "m.get"`,
		`test.gcloud_commands[2].method: "x.y" is not a method the gcp source lets a person call from gcloud`,
		`test.gcloud_commands[3].command: "Compute Instances" is not a gcloud command`,
		`test.gcloud_commands: no command for method "m.list"`,
	} {
		if !strings.Contains(msg, w) {
			t.Errorf("want %q in:\n%s", w, msg)
		}
	}
}

func TestClockMinutes(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]int{"00:00": 0, "09:30": 570, "24:00": 1440} {
		if got, err := ClockMinutes(s); err != nil || got != want {
			t.Errorf("ClockMinutes(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"24:01", "9:00", "ab:cd", "12-00", "12:60", "25:00", ""} {
		if _, err := ClockMinutes(s); err == nil {
			t.Errorf("ClockMinutes(%q) accepted", s)
		}
	}
}

func TestChooseWeightedAndMixWeights(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		u    float64
		w    []float64
		want int
	}{
		{0, []float64{1, 1}, 0}, {0.49, []float64{1, 1}, 0}, {0.5, []float64{1, 1}, 1},
		{0.1, []float64{0, 3, 1}, 1}, {0.9, []float64{0, 3, 1}, 2}, {0.99999, []float64{1, 1, 0}, 1}, // zeros never picked
		{1, []float64{2, 2}, 1}, // u beyond the end picks the last positive weight
	} {
		if got := ChooseWeighted(c.u, c.w...); got != c.want {
			t.Errorf("ChooseWeighted(%v, %v) = %d, want %d", c.u, c.w, got, c.want)
		}
	}
	m := Mix{AWS: 1, GCP: 2, Okta: 3, GitHub: 4, Workspace: 5}
	ws := m.Weights()
	want := []NamedWeight{{"aws", 1}, {"gcp", 2}, {"github", 4}, {"okta", 3}, {"workspace", 5}}
	if len(ws) != len(want) {
		t.Fatalf("Weights = %v", ws)
	}
	for i := range want {
		if ws[i] != want[i] {
			t.Errorf("Weights()[%d] = %v, want %v", i, ws[i], want[i])
		}
	}
	if u, v := (Rate{}).Unit(); u != "" || v != 0 {
		t.Errorf("empty rate unit = %q %v", u, v)
	}
	if u, v := (Rate{PerMonth: ptrF(4)}).Unit(); u != PerMonth || v != 4 {
		t.Errorf("per_month rate unit = %q %v", u, v)
	}
}

func TestNilDeliveryBlocks(t *testing.T) {
	t.Parallel()
	var hec *SplunkHEC
	if hec.Limits() != nil {
		t.Fatal("nil splunk_hec block has no limits")
	}
	var d *DeliveryHTTP
	if d.HECSourcetypes() != nil || (&DeliveryHTTP{}).HECSourcetypes() != nil {
		t.Fatal("no splunk_hec block means no sourcetypes")
	}
	if (&DeliveryHTTP{}).For("splunk-hec") != nil {
		t.Fatal("no splunk_hec block means no limits for splunk-hec")
	}
}

// Structural errors name what was expected and what the file holds.
func TestStructuralErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ old, new, want string }{
		{"version: 1", "version: [1]", "version: expected a single value, got a list"},
		{"version: 1", "version: {a: 1}", "version: expected a single value, got a mapping"},
		{"version: 1", "version:", `version: has no value`},
	} {
		if msg := parseErr(t, edit(t, tc.old, tc.new)); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.new, msg, tc.want)
		}
	}
	alias := strings.Replace(edit(t, "version: 1", "version: &v 1"), "domain: example.com", "domain: *v", 1)
	if msg := parseErr(t, alias); !strings.Contains(msg, "company.domain: aliases are not supported") {
		t.Errorf("alias: got %q", msg)
	}
	for src, want := range map[string]string{
		"company: x\n":    `company: expected a mapping of keys, got "x"`,
		"people: x\n":     `people: expected a list, got "x"`,
		"aws:\n":          "aws: empty section; give it its keys",
		"a: [\n":          "test.yaml: yaml:",
		"version: 1\n#\n": `missing required key "people" at the top level`,
	} {
		if msg := parseErr(t, src); !strings.Contains(msg, want) {
			t.Errorf("%q: got %q, want %q", src, msg, want)
		}
	}
}

// More than maxErrors problems are cut off with a count of the rest.
func TestManyErrorsAreSummarized(t *testing.T) {
	t.Parallel()
	c := Default()
	for i := range c.People {
		c.People[i].Handle = "Bad Handle"
	}
	for i := range c.Locations {
		c.Locations[i].Lat = 200
	}
	msg := validateStruct(c, Options{})
	if n := strings.Count(msg, "\n"); n != maxErrors || !strings.Contains(msg, "\n... and ") || !strings.HasSuffix(msg, " more") {
		t.Fatalf("want %d lines and a summary, got %d:\n%s", maxErrors, n, msg)
	}
}

func TestLoadFromFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "company.yaml")
	if err := os.WriteFile(path, DefaultYAML(), 0o600); err != nil {
		t.Fatal(err)
	}
	c, o, err := Load(path, Options{})
	if err != nil || c == nil || o.Builtin() || o.Path != path {
		t.Fatalf("Load = %v, %+v, %v", c != nil, o, err)
	}
	if want := "config: " + path + " (sha256 " + o.Short() + ")"; o.Describe() != want {
		t.Fatalf("Describe = %q, want %q", o.Describe(), want)
	}
	_, def, _ := Load("", Options{})
	if o.SHA256 != def.SHA256 {
		t.Fatal("the same bytes should have the same digest")
	}
	if _, _, err := Load(filepath.Join(dir, "missing.yaml"), Options{}); err == nil || !strings.HasPrefix(err.Error(), "config: ") {
		t.Fatalf("missing file: %v", err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, o, err := Load(bad, Options{}); err == nil || o.Path != bad || !strings.Contains(err.Error(), "bad.yaml:") {
		t.Fatalf("invalid file: %+v %v", o, err)
	}
}
