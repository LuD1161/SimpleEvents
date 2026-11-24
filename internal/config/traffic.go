package config

import (
	"math"
	"strings"
)

// This file holds the keys that shape the generated traffic rather than the company: the default source mix,
// delivery defaults, how stable each identity is, and each source's baseline shares.

// Mix is the default --sources mix: relative weights, like name=weight in --sources.
type Mix struct {
	AWS       float64 `yaml:"aws,omitempty" doc:"Weight of the aws source. Left out or 0, aws is opt-in (only with --sources)."`
	GCP       float64 `yaml:"gcp,omitempty" doc:"Weight of the gcp source. Left out or 0, gcp is opt-in."`
	Okta      float64 `yaml:"okta,omitempty" doc:"Weight of the okta source. Left out or 0, okta is opt-in."`
	GitHub    float64 `yaml:"github,omitempty" doc:"Weight of the github source. Left out or 0, github is opt-in."`
	Workspace float64 `yaml:"workspace,omitempty" doc:"Weight of the workspace source. Left out or 0, workspace is opt-in."`
}

// Weights lists the mix in source-name order (the order --sources help and the default mix use).
func (m Mix) Weights() []NamedWeight {
	return []NamedWeight{{"aws", m.AWS}, {"gcp", m.GCP}, {"github", m.GitHub}, {"okta", m.Okta}, {"workspace", m.Workspace}}
}

// NamedWeight is one source and its weight in the mix.
type NamedWeight struct {
	Name   string
	Weight float64
}

// Profiles are the delivery profiles delivery.profile and --profile accept.
var Profiles = []string{"steady", "spiky", "outage"}

// Delivery is how events reach the output. Each key is the default of the generate flag of the same name.
type Delivery struct {
	Late          float64 `yaml:"late" req:"1" doc:"Share of events delivered 1 to 15 minutes late, in [0, 1]. --late overrides."`
	Duplicates    float64 `yaml:"duplicates" req:"1" doc:"Share of events delivered twice, in [0, 1]. --duplicates overrides."`
	Profile       string  `yaml:"profile" req:"1" doc:"Delivery profile: steady, spiky (3 to 5 bursts at 10 to 50 times the rate) or outage (no deliveries for outage_minutes, then the backlog floods out). --profile overrides."`
	OutageMinutes float64 `yaml:"outage_minutes" req:"1" doc:"Outage length in minutes for the outage profile, > 0. --outage-minutes overrides."`
}

// Identities says how stable the identities of baseline traffic are. Scenario events always use their own fresh
// addresses and keys, so detections of an unfamiliar address or key have something to find.
type Identities struct {
	PersonIPs  int `yaml:"ips_per_person" req:"1" doc:"Addresses in networks.people each person uses (home, office, phone), 1 to 16. A person uses one of them per UTC day, the same one in every source."`
	IAMUserIPs int `yaml:"ips_per_iam_user" req:"1" doc:"Addresses in networks.servers each long-lived IAM user calls from, 1 to 16."`
}

// AWSBaseline shapes everyday CloudTrail traffic.
type AWSBaseline struct {
	ProdShare      float64    `yaml:"prod_share" req:"1" doc:"Share of events in the prod account; the rest go to staging. In [0, 1]."`
	SessionHours   float64    `yaml:"session_hours" req:"1" doc:"How long a person's IAM Identity Center session keeps its access key, in hours (AWS allows 1 to 12)."`
	Events         AWSEvents  `yaml:"events" req:"1" doc:"What an event is. Shares that must sum to 1."`
	Readers        AWSReaders `yaml:"readers" req:"1" doc:"Who makes a read. Shares that must sum to 1."`
	AccessDenied   float64    `yaml:"access_denied" req:"1" doc:"Share of reads that fail with AccessDenied, in [0, 1]."`
	CISessionReuse float64    `yaml:"ci_session_reuse" req:"1" doc:"Chance that a CI call reuses a live CI session instead of starting one (AssumeRoleWithWebIdentity), in [0, 1]."`
}

// AWSEvents are the shares of each kind of AWS baseline event.
type AWSEvents struct {
	Reads         float64 `yaml:"reads" req:"1" doc:"Read-only API calls (real CloudTrail is read-heavy)."`
	CIChanges     float64 `yaml:"ci_changes" req:"1" doc:"Planned changes by CI (Terraform) to resources managed in Terraform."`
	CLIChanges    float64 `yaml:"cli_changes" req:"1" doc:"Changes by a person from the CLI to resources not managed in Terraform (ClickOps)."`
	ConsoleLogins float64 `yaml:"console_logins" req:"1" doc:"Console sign-ins through IAM Identity Center."`
	AutoScaling   float64 `yaml:"autoscaling" req:"1" doc:"Auto Scaling launching an instance (RunInstances by the service-linked role)."`
}

// AWSReaders are the shares of each kind of caller of an AWS read.
type AWSReaders struct {
	Services float64 `yaml:"services" req:"1" doc:"AWS services acting for the account."`
	People   float64 `yaml:"people" req:"1" doc:"People through IAM Identity Center."`
	CI       float64 `yaml:"ci" req:"1" doc:"CI sessions."`
	IAMUsers float64 `yaml:"iam_users" req:"1" doc:"The long-lived IAM user owned by an active person (a script with an access key)."`
}

// GCPBaseline shapes everyday Cloud Audit Logs traffic.
type GCPBaseline struct {
	ProdShare        float64    `yaml:"prod_share" req:"1" doc:"Share of events in the prod project; the rest go to staging. In [0, 1]."`
	Events           GCPEvents  `yaml:"events" req:"1" doc:"What an event is. Shares that must sum to 1."`
	Readers          GCPReaders `yaml:"readers" req:"1" doc:"Who makes a read. Shares that must sum to 1."`
	PermissionDenied float64    `yaml:"permission_denied" req:"1" doc:"Share of reads that are denied, in [0, 1]."`
}

// GCPEvents are the shares of each kind of GCP baseline event.
type GCPEvents struct {
	Reads       float64 `yaml:"reads" req:"1" doc:"Data access reads."`
	CIChanges   float64 `yaml:"ci_changes" req:"1" doc:"Planned changes by CI (Terraform through workload identity) to managed resources."`
	UserChanges float64 `yaml:"user_changes" req:"1" doc:"Changes by a person with gcloud to resources not managed in Terraform."`
}

// GCPReaders are the shares of each kind of caller of a GCP read.
type GCPReaders struct {
	ServiceAgents float64 `yaml:"service_agents" req:"1" doc:"Google-managed service agents of the project."`
	People        float64 `yaml:"people" req:"1" doc:"People with gcloud."`
	CI            float64 `yaml:"ci" req:"1" doc:"CI through workload identity."`
}

// OktaBaseline shapes everyday Okta System Log traffic.
type OktaBaseline struct {
	Events          OktaEvents `yaml:"events" req:"1" doc:"What an event is. Shares that must sum to 1."`
	NewGeoChallenge float64    `yaml:"new_geo_challenge" req:"1" doc:"Share of sign-on policy evaluations that see a new location and device and ask for a second factor, in [0, 1]."`
}

// OktaEvents are the shares of each kind of Okta baseline event.
type OktaEvents struct {
	SignIns           float64 `yaml:"sign_ins" req:"1" doc:"Successful sign-ins (user.session.start)."`
	FailedSignIns     float64 `yaml:"failed_sign_ins" req:"1" doc:"Sign-ins that fail with invalid credentials."`
	AppSSO            float64 `yaml:"app_sso" req:"1" doc:"Single sign-on into an application (user.authentication.sso)."`
	OAuthTokens       float64 `yaml:"oauth_tokens" req:"1" doc:"OAuth 2 token grants (app.oauth2.token.grant.*)."`
	PolicyEvaluations float64 `yaml:"policy_evaluations" req:"1" doc:"Sign-on policy evaluations (policy.evaluate_sign_on)."`
	SignOuts          float64 `yaml:"sign_outs" req:"1" doc:"Sign-outs (user.session.end)."`
}

// GitHubBaseline shapes everyday GitHub audit log traffic.
type GitHubBaseline struct {
	Actors  GitHubActors  `yaml:"actors" req:"1" doc:"Who acts. Shares that must sum to 1."`
	Actions GitHubActions `yaml:"actions" req:"1" doc:"Which everyday action. Shares that must sum to 1."`
}

// GitHubActors are the shares of each kind of GitHub actor.
type GitHubActors struct {
	People   float64 `yaml:"people" req:"1" doc:"People of the company."`
	CI       float64 `yaml:"ci" req:"1" doc:"github-actions[bot] in a repository."`
	Platform float64 `yaml:"platform" req:"1" doc:"The platform's own remediation app."`
}

// GitHubActions are the shares of each everyday GitHub audit action.
type GitHubActions struct {
	TeamAddMember   float64 `yaml:"team_add_member" req:"1" doc:"team.add_member."`
	RepoAddMember   float64 `yaml:"repo_add_member" req:"1" doc:"repo.add_member."`
	OrgInviteMember float64 `yaml:"org_invite_member" req:"1" doc:"org.invite_member."`
	RepoCreate      float64 `yaml:"repo_create" req:"1" doc:"repo.create."`
	TeamCreate      float64 `yaml:"team_create" req:"1" doc:"team.create."`
	TokenRequests   float64 `yaml:"token_requests" req:"1" doc:"personal_access_token.request_created."`
}

// WorkspaceBaseline shapes everyday Google Workspace audit traffic.
type WorkspaceBaseline struct {
	Events WorkspaceEvents `yaml:"events" req:"1" doc:"What an event is. Shares that must sum to 1."`
}

// WorkspaceEvents are the shares of each kind of Workspace baseline event.
type WorkspaceEvents struct {
	Logins       float64 `yaml:"logins" req:"1" doc:"Successful sign-ins by people."`
	AdminChanges float64 `yaml:"admin_changes" req:"1" doc:"Routine admin console changes by the security team."`
}

// shareTolerance is how far a group of shares may be from 1: room for decimal rounding (six shares of 1/6).
const shareTolerance = 0.001

type share struct {
	key string
	v   float64
}

// shares checks each share is in [0, 1] and, when group is true, that they sum to 1.
func (v *validator) shares(path string, group bool, s ...share) {
	sum := 0.0
	bad := false
	for _, x := range s {
		if math.IsNaN(x.v) || x.v < 0 || x.v > 1 {
			v.addf(path+"."+x.key, "must be within [0, 1], got %v", x.v)
			bad = true
		}
		sum += x.v
	}
	if group && !bad && math.Abs(sum-1) > shareTolerance {
		names := make([]string, len(s))
		for i, x := range s {
			names[i] = x.key
		}
		v.addf(path, "the shares %s must sum to 1, got %.4g", strings.Join(names, " + "), sum)
	}
}

func (v *validator) validateTraffic() {
	c := v.c
	sum := 0.0
	for _, w := range []share{{"aws", c.Mix.AWS}, {"gcp", c.Mix.GCP}, {"okta", c.Mix.Okta}, {"github", c.Mix.GitHub},
		{"workspace", c.Mix.Workspace}} {
		if math.IsNaN(w.v) || math.IsInf(w.v, 0) || w.v < 0 {
			v.addf("mix."+w.key, "must be a number >= 0, got %v", w.v)
		}
	}
	for _, w := range []struct {
		v  float64
		on bool
	}{{c.Mix.AWS, c.AWS != nil}, {c.Mix.GCP, c.GCP != nil}, {c.Mix.Okta, c.Okta != nil}, {c.Mix.GitHub, c.GitHub != nil},
		{c.Mix.Workspace, c.Workspace != nil}} {
		if w.on && w.v > 0 {
			sum += w.v
		}
	}
	if !(sum > 0) {
		v.addf("mix", "needs a weight above 0 for at least one source whose section is configured")
	}
	d := c.Delivery
	v.shares("delivery", false, share{"late", d.Late}, share{"duplicates", d.Duplicates})
	if !contains(Profiles, d.Profile) {
		v.addf("delivery.profile", "%q is not one of %s", d.Profile, strings.Join(Profiles, ", "))
	}
	if math.IsNaN(d.OutageMinutes) || math.IsInf(d.OutageMinutes, 0) || d.OutageMinutes <= 0 {
		v.addf("delivery.outage_minutes", "must be > 0, got %v", d.OutageMinutes)
	}
	for _, f := range []struct {
		key string
		n   int
	}{{"ips_per_person", c.Identities.PersonIPs}, {"ips_per_iam_user", c.Identities.IAMUserIPs}} {
		if f.n < 1 || f.n > 16 {
			v.addf("identities."+f.key, "must be within [1, 16], got %d", f.n)
		}
	}
	if a := c.AWS; a != nil {
		b := a.Baseline
		p := "aws.baseline"
		v.shares(p, false, share{"prod_share", b.ProdShare}, share{"access_denied", b.AccessDenied},
			share{"ci_session_reuse", b.CISessionReuse})
		if math.IsNaN(b.SessionHours) || b.SessionHours < 1 || b.SessionHours > 12 {
			v.addf(p+".session_hours", "must be within [1, 12] (the session lengths IAM Identity Center allows), got %v", b.SessionHours)
		}
		e := b.Events
		v.shares(p+".events", true, share{"reads", e.Reads}, share{"ci_changes", e.CIChanges}, share{"cli_changes", e.CLIChanges},
			share{"console_logins", e.ConsoleLogins}, share{"autoscaling", e.AutoScaling})
		r := b.Readers
		v.shares(p+".readers", true, share{"services", r.Services}, share{"people", r.People}, share{"ci", r.CI},
			share{"iam_users", r.IAMUsers})
	}
	if g := c.GCP; g != nil {
		b := g.Baseline
		p := "gcp.baseline"
		v.shares(p, false, share{"prod_share", b.ProdShare}, share{"permission_denied", b.PermissionDenied})
		v.shares(p+".events", true, share{"reads", b.Events.Reads}, share{"ci_changes", b.Events.CIChanges},
			share{"user_changes", b.Events.UserChanges})
		v.shares(p+".readers", true, share{"service_agents", b.Readers.ServiceAgents}, share{"people", b.Readers.People},
			share{"ci", b.Readers.CI})
	}
	if o := c.Okta; o != nil {
		b := o.Baseline
		e := b.Events
		v.shares("okta.baseline", false, share{"new_geo_challenge", b.NewGeoChallenge})
		v.shares("okta.baseline.events", true, share{"sign_ins", e.SignIns}, share{"failed_sign_ins", e.FailedSignIns},
			share{"app_sso", e.AppSSO}, share{"oauth_tokens", e.OAuthTokens}, share{"policy_evaluations", e.PolicyEvaluations},
			share{"sign_outs", e.SignOuts})
	}
	if g := c.GitHub; g != nil {
		a, x := g.Baseline.Actors, g.Baseline.Actions
		v.shares("github.baseline.actors", true, share{"people", a.People}, share{"ci", a.CI}, share{"platform", a.Platform})
		v.shares("github.baseline.actions", true, share{"team_add_member", x.TeamAddMember}, share{"repo_add_member", x.RepoAddMember},
			share{"org_invite_member", x.OrgInviteMember}, share{"repo_create", x.RepoCreate}, share{"team_create", x.TeamCreate},
			share{"token_requests", x.TokenRequests})
	}
	if w := c.Workspace; w != nil {
		e := w.Baseline.Events
		v.shares("workspace.baseline.events", true, share{"logins", e.Logins}, share{"admin_changes", e.AdminChanges})
	}
}

// Choose returns the index of the share u (uniform in [0, 1)) falls in: shares are laid end to end from 0. A u
// beyond their sum (rounding) picks the last one.
func Choose(u float64, shares ...float64) int {
	acc := 0.0
	for i, s := range shares {
		acc += s
		if u < acc {
			return i
		}
	}
	return len(shares) - 1
}
