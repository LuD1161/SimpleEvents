package config

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// This file holds the keys that shape the generated traffic rather than the company: the default source mix,
// delivery defaults, how stable each identity is, and every rate, weight, count, gap and behaviour rule of each
// source. The generator encodes mechanics (how a record is built, how a sequence is scheduled); everything that
// decides what or how much is generated is a key here, with today's realistic values in default.yaml.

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
	Late          float64         `yaml:"late" req:"1" doc:"Share of events delivered 1 to 15 minutes late, in [0, 1]. --late overrides."`
	Duplicates    float64         `yaml:"duplicates" req:"1" doc:"Share of events delivered twice, in [0, 1]. --duplicates overrides."`
	Profile       string          `yaml:"profile" req:"1" doc:"Delivery profile: steady, spiky (3 to 5 bursts at 10 to 50 times the rate) or outage (no deliveries for outage_minutes, then the backlog floods out). --profile overrides."`
	OutageMinutes float64         `yaml:"outage_minutes" req:"1" doc:"Outage length in minutes for the outage profile, > 0. --outage-minutes overrides."`
	Bucket        *DeliveryBucket `yaml:"bucket,omitempty" doc:"How --layout bucket delivers AWS CloudTrail files. Left out: no delivery lag and records in arrival order."`
	HTTP          *DeliveryHTTP   `yaml:"http,omitempty" doc:"Request limits when --out is an http(s):// URL, one block per --http-format. Left out, a block or key takes the built-in default for that format; docs/sending.md, Rate limits, lists the defaults and their sources."`
}

// DeliveryBucket is how CloudTrail delivers files to a bucket (--layout bucket, aws source). The CloudTrail user guide
// says it typically delivers logs within an average of about 5 minutes of an API call, that the YYYYMMDDTHHmmZ in
// a log file name is when the file was delivered, and that log files are not an ordered stack trace, so events
// don't appear in any specific order (https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html,
// cloudtrail-log-file-examples.html).
type DeliveryBucket struct {
	LagMinSeconds float64 `yaml:"lag_min_seconds" req:"1" doc:"Shortest delay in seconds between the newest record in a file and the file's delivery (name) time, >= 0."`
	LagMaxSeconds float64 `yaml:"lag_max_seconds" req:"1" doc:"Longest such delay, >= lag_min_seconds. Lags are drawn between the two, skewed towards the minimum (median about min + (max-min)/4)."`
	Disorder      float64 `yaml:"disorder" req:"1" doc:"Chance, in [0, 1], that each adjacent pair of records in a file is swapped; 0 keeps arrival order."`
}

// ---------------------------------------------------------------- shared shapes

// Range is an inclusive interval [min, max] of a number: seconds between two steps, days of a stay.
type Range struct {
	Min float64 `yaml:"min" req:"1" doc:"Least value, >= 0."`
	Max float64 `yaml:"max" req:"1" doc:"Greatest value, >= min."`
}

// IntRange is an inclusive interval [min, max] of a whole number: resources per deploy, failures per typo.
type IntRange struct {
	Min int `yaml:"min" req:"1" doc:"Least value, >= 1."`
	Max int `yaml:"max" req:"1" doc:"Greatest value, >= min."`
}

// Rate is how often a planned object happens. Exactly one of its keys is given. Planned objects follow the
// clock, not -n: a week has the same number whatever the event count (see <source>.schedule for what happens when
// -n is too small to carry them).
type Rate struct {
	PerDay          *float64         `yaml:"per_day,omitempty" doc:"Occurrences per UTC day, every day of the week, >= 0. Times within the day follow the company's activity."`
	PerWorkday      *float64         `yaml:"per_workday,omitempty" doc:"Occurrences per working day (company.working_hours.weekdays), >= 0. Planned per week as this times the working days, at times that follow the company's activity, so weekends see few."`
	PerWeek         *float64         `yaml:"per_week,omitempty" doc:"Occurrences per week, >= 0, at times that follow the company's activity."`
	PerMonth        *float64         `yaml:"per_month,omitempty" doc:"Occurrences per month (12 months to 52 weeks), >= 0, planned per week."`
	HourMultipliers []HourMultiplier `yaml:"hour_multipliers,omitempty" doc:"Optional relative occurrence weights for UTC hours 0 to 23. Omitted hours have weight 1; the daily count stays unchanged. A sharp peak needs a higher schedule.max_share: with the default 0.1 a 00:00 peak spreads over about three hours, at 0.4 it stays in one hour."`
}

// HourMultiplier changes the relative rate of one UTC hour without changing the planned total.
type HourMultiplier struct {
	Hour       int     `yaml:"hour" req:"1" doc:"UTC hour, from 0 to 23."`
	Multiplier float64 `yaml:"multiplier" req:"1" doc:"Relative occurrence weight, >= 0. Unlisted hours have weight 1."`
}

// Rate units, as Unit returns them.
const (
	PerDay     = "per_day"
	PerWorkday = "per_workday"
	PerWeek    = "per_week"
	PerMonth   = "per_month"
)

// Unit returns the one unit the rate is given in and its value; ("", 0) when none is given.
func (r Rate) Unit() (string, float64) {
	for _, u := range []struct {
		name string
		v    *float64
	}{{PerDay, r.PerDay}, {PerWorkday, r.PerWorkday}, {PerWeek, r.PerWeek}, {PerMonth, r.PerMonth}} {
		if u.v != nil {
			return u.name, *u.v
		}
	}
	return "", 0
}

// Schedule says how a source fits its planned objects into the event count. Planned objects take the slots of
// routine traffic; when -n leaves too few slots, sequences are dropped, counted in the run telemetry and reported
// in a warning (never silently).
type Schedule struct {
	MaxShare       float64 `yaml:"max_share" req:"1" doc:"Most of the source's slots planned events may take, in [0, 1]. 1 lets planned events take every slot; lower keeps routine traffic on a tiny -n."`
	MaxWaitMinutes float64 `yaml:"max_wait_minutes" req:"1" doc:"How long a planned sequence waits for a slot before it is dropped, in minutes, > 0. A sequence that has started always finishes."`
	Counts         string  `yaml:"counts" req:"1" doc:"How many occurrences a planning period gets: exact (the rate, with fractions carried from period to period, so a period gets floor or ceil of the rate) or poisson (a Poisson draw with the rate as mean, as independent events would)."`
}

// CountModels are the values schedule.counts accepts.
var CountModels = []string{"exact", "poisson"}

// ---------------------------------------------------------------- networks and attackers

// NetworkOwner is what IP intelligence (Okta's securityContext) reports for the addresses of one network.
type NetworkOwner struct {
	ASN    int    `yaml:"asn" req:"1" doc:"Autonomous system number. Synthetic values are in the RFC 5398 documentation range 64496 to 64511."`
	ASNs   int    `yaml:"asns" req:"1" doc:"How many consecutive numbers from asn the network spreads over (residential ISPs: several), >= 1."`
	Org    string `yaml:"org" req:"1" doc:"Owner name reported as asOrg and isp."`
	Domain string `yaml:"domain" req:"1" doc:"Owner domain."`
	Proxy  bool   `yaml:"proxy" req:"1" doc:"IP reputation flags the network as a proxy (isProxy)."`
}

// NetworkOwners names the owner of each network sign-ins come from.
type NetworkOwners struct {
	People     NetworkOwner `yaml:"people" req:"1" doc:"Owner of networks.people: home and office broadband."`
	VPN        NetworkOwner `yaml:"vpn" req:"1" doc:"Owner of networks.vpn: the company's own VPN egress."`
	Carrier    NetworkOwner `yaml:"carrier" req:"1" doc:"Owner of networks.carrier: a mobile carrier."`
	Hotels     NetworkOwner `yaml:"hotels" req:"1" doc:"Owner of networks.hotels: hotel and conference networks on business trips."`
	FarAway    NetworkOwner `yaml:"far_away" req:"1" doc:"Owner of networks.far_away: hosting providers and anonymizing proxies."`
	Unfamiliar NetworkOwner `yaml:"unfamiliar" req:"1" doc:"Owner of networks.unfamiliar: a residential network nobody at the company uses."`
}

// NetworkWeights are relative weights over named networks. A network left out or 0 is never picked.
type NetworkWeights struct {
	People     float64 `yaml:"people,omitempty" doc:"networks.people: the ranges employees' home and office broadband uses."`
	VPN        float64 `yaml:"vpn,omitempty" doc:"networks.vpn: the company's VPN egress."`
	Carrier    float64 `yaml:"carrier,omitempty" doc:"networks.carrier: the mobile carrier some employees use."`
	Hotels     float64 `yaml:"hotels,omitempty" doc:"networks.hotels: hotel networks travellers use."`
	FarAway    float64 `yaml:"far_away,omitempty" doc:"networks.far_away: hosting providers and anonymizing proxies."`
	Unfamiliar float64 `yaml:"unfamiliar,omitempty" doc:"networks.unfamiliar: a residential network nobody at the company uses."`
}

// Network names, in NetworkWeights order.
var NetworkNames = []string{"people", "vpn", "carrier", "hotels", "far_away", "unfamiliar"}

// List returns the weights in NetworkNames order.
func (n NetworkWeights) List() []float64 {
	return []float64{n.People, n.VPN, n.Carrier, n.Hotels, n.FarAway, n.Unfamiliar}
}

// Attackers is where planted attacks come from. The defaults overlap with benign traffic on purpose: some attacks
// arrive through the carrier employees use, some from the broadband ranges employees use, so no single network
// rule separates attacks from people.
type Attackers struct {
	SignInNetworks   NetworkWeights `yaml:"sign_in_networks" req:"1" doc:"Networks an attacker's sign-in comes from (okta_suspicious_session, okta_mfa_fatigue, workspace_suspicious_login), relative weights."`
	MFAEnrolNetworks NetworkWeights `yaml:"mfa_enrol_networks" req:"1" doc:"Networks an attacker re-enrols MFA from after a reset (okta_mfa_factor_reset), relative weights."`
}

// ---------------------------------------------------------------- identities

// Identities says how stable the identities of baseline traffic are, and how their credentials live. Scenario
// events use their own fresh addresses, so detections of an unfamiliar address have something to find; long-lived
// keys come from the credential plan (lifecycle), for baseline and scenarios alike.
type Identities struct {
	PersonIPs  int `yaml:"ips_per_person" req:"1" doc:"Addresses in networks.people each person uses (home, office, phone), 1 to 16. A person uses one of them per UTC day, the same one in every source."`
	IAMUserIPs int `yaml:"ips_per_iam_user" req:"1" doc:"Addresses in networks.servers each long-lived IAM user calls from, 1 to 16."`
	// The keys below add benign traffic that looks like an attack at first sight, so a detection's precision can be
	// measured at all. None of it is labelled (detections stay empty); docs/scoring.md "Lookalikes" names the field that
	// tells each one apart from the planted attack.
	VPNDays      float64    `yaml:"vpn_days" req:"1" doc:"Share of person-days spent on the corporate VPN, in [0, 1]. That day the person's address is one of vpn_egress_ips addresses in networks.vpn, in every source, and Okta reports network_owners.vpn."`
	VPNEgressIPs int        `yaml:"vpn_egress_ips" req:"1" doc:"Egress addresses the corporate VPN has in networks.vpn, 1 to 16. Everyone on the VPN shares them."`
	ProxyISPDays float64    `yaml:"proxy_isp_days" req:"1" doc:"Share of person-days on the mobile carrier (networks.carrier, network_owners.carrier), from the person's home city, in [0, 1]."`
	Travel       Travel     `yaml:"travel" req:"1" doc:"Business trips: a traveller works from another configured location for a few days."`
	Lifecycle    *Lifecycle `yaml:"lifecycle,omitempty" doc:"Credential lifecycles planned from the seed: access-key rotation of long-lived IAM users. Left out, the built-in values apply."`
}

// Lifecycle plans credential lifecycles from the seed alone, before any event exists. Lifecycles are always on.
type Lifecycle struct {
	// AllowUnverifiedOutcomes lets dead-credential outcomes whose evidence is Assumed be used (see the Outcome table
	// in sources/aws/outcome.go); the scenario checker reads it too.
	AllowUnverifiedOutcomes bool                 `yaml:"allow_unverified_outcomes,omitempty" doc:"Use dead-credential outcomes that rest on no capture or documentation (evidence Assumed). Off: only Observed and Documented outcomes are used, and a dead caller whose call would have an assumed outcome makes sts:GetCallerIdentity instead, whose outcome was observed. On: the call is kept and its label says the outcome is assumed, with no error code. Default false."`
	LookbackDays            float64              `yaml:"lookback_days" req:"1" doc:"Days planned before the window start, > 0. Changes before the start set the starting state and emit no events."`
	Credentials             LifecycleCredentials `yaml:"credentials" req:"1" doc:"Lifecycle of each kind of credential."`
	Offboarding             Offboarding          `yaml:"offboarding" req:"1" doc:"What follows a person leaving: the IdP deactivation, then the cleanup of every principal the person owns."`
}

// Offboarding shapes offboarding, which is two facts: left_at, when a person left the company, and the later IdP
// deactivation. The cleanup of each principal the person owns counts from the deactivation.
type Offboarding struct {
	DeactivationLagHours Range          `yaml:"deactivation_lag_hours" req:"1" doc:"Hours from a person's left_at to their IdP deactivation, unless people[].deactivated_at sets it."`
	CleanupDelayHours    ProviderRanges `yaml:"cleanup_delay_hours" req:"1" doc:"Per provider: hours from the deactivation to the cleanup of each principal the person owns (for AWS: delete each access key, then the IAM user)."`
	MissedShare          ProviderShares `yaml:"missed_share" req:"1" doc:"Per provider: share of cleanups that never happen, in [0, 1]. A missed cleanup is a planned fact, written to the timeline truth with its cause."`
}

// ProviderRanges is one range per provider whose principals the plan holds. AWS is the only one today; the
// others join when their principals are planned.
type ProviderRanges struct {
	AWS Range `yaml:"aws" req:"1" doc:"AWS IAM users."`
}

// ProviderShares is one share per provider whose principals the plan holds (see ProviderRanges).
type ProviderShares struct {
	AWS float64 `yaml:"aws" req:"1" doc:"AWS IAM users, in [0, 1]."`
}

// LifecycleSettings returns identities.lifecycle, or the built-in values when the configuration leaves it out.
func (id Identities) LifecycleSettings() *Lifecycle {
	if id.Lifecycle != nil {
		return id.Lifecycle
	}
	return DefaultLifecycle()
}

// LifecycleCredentials holds the lifecycle of each credential kind.
type LifecycleCredentials struct {
	LongLivedKey LongLivedKey `yaml:"long_lived_key" req:"1" doc:"Long-lived access keys of IAM users."`
}

// LongLivedKey shapes the rotation of a long-lived access key: create the new key, move callers, disable the old
// key, delete it.
type LongLivedKey struct {
	Rotate              Rate    `yaml:"rotate" req:"1" doc:"How often each user's key is rotated: per_day, per_week or per_month."`
	OverlapHours        Range   `yaml:"overlap_hours" req:"1" doc:"Hours from creating the new key to moving the callers to it."`
	DisableToDeleteDays Range   `yaml:"disable_to_delete_days" req:"1" doc:"Days from disabling the old key to deleting it."`
	LeftActiveShare     float64 `yaml:"left_active_share" req:"1" doc:"Share of rotations that leave the old key active (never disabled or deleted), in [0, 1]."`
	StaleCallerShare    float64 `yaml:"stale_caller_share" req:"1" doc:"Share of callers that move to the new key late and present the old key after it is disabled, in [0, 1]."`
	StaleLagHours       Range   `yaml:"stale_lag_hours" req:"1" doc:"Hours a stale caller keeps using the old key after the others moved."`
	LeftoverCleanupDays Range   `yaml:"leftover_cleanup_days" req:"1" doc:"When a rotation left its old key active, the next rotation first deletes that key: days from the rotation falling due to the deletion. The new key is created right after."`
}

// RotationsPerMonth is the rotate rate in rotations per 30-day month (per_workday is rejected by validation).
func (k LongLivedKey) RotationsPerMonth() float64 {
	unit, v := k.Rotate.Unit()
	switch unit {
	case PerDay:
		return v * 30
	case PerWeek:
		return v * 30 / 7
	}
	return v
}

// Travel shapes business trips.
type Travel struct {
	TripsPerWeek float64 `yaml:"trips_per_week" req:"1" doc:"Business trips starting per week, >= 0. A person makes at most one trip at a time, so a week has at most one trip per active person."`
	StayDays     Range   `yaml:"stay_days" req:"1" doc:"Days a traveller works from the destination, > 0. A trip lies inside one week, so min_gap and transit both ways plus the stay must fit in 7 days."`
	MaxSpeedKmh  float64 `yaml:"max_speed_kmh" req:"1" doc:"Travel speed in km/h, > 0 (an airliner cruises at about 800). A one-way trip takes min_gap_hours plus distance over this speed, during which the traveller makes no calls."`
	MinGapHours  float64 `yaml:"min_gap_hours" req:"1" doc:"Hours a one-way trip takes besides the flight (door to door), >= 0."`
}

// ---------------------------------------------------------------- AWS

// AWSBaseline shapes routine CloudTrail traffic: what fills the slots -n gives the aws source.
type AWSBaseline struct {
	ProdShare    float64      `yaml:"prod_share" req:"1" doc:"Share of events in the prod account; the rest go to staging. In [0, 1]."`
	SessionHours float64      `yaml:"session_hours" req:"1" doc:"How long a person's IAM Identity Center session keeps its access key, in hours (AWS allows 1 to 12)."`
	Events       AWSEvents    `yaml:"events" req:"1" doc:"What a routine event is. Shares that must sum to 1."`
	Readers      AWSReaders   `yaml:"readers" req:"1" doc:"Who makes a read. Shares that must sum to 1."`
	Services     AWSServices  `yaml:"services" req:"1" doc:"Which AWS service or workload makes a services read, relative weights."`
	Workloads    AWSWorkloads `yaml:"workloads" req:"1" doc:"The IAM roles workloads call with."`
	// S3OnBehalf is optional so a configuration written before it still loads; left out, every key has its default.
	S3OnBehalf *AWSS3OnBehalf `yaml:"s3_on_behalf,omitempty" doc:"The kms:Decrypt records S3 writes for a caller reading an SSE-KMS encrypted object (readers.s3_user_on_behalf and s3_role_on_behalf). Optional; each key left out takes its default."`
	// EKS is optional so a configuration written before it still loads and generates the same events.
	EKS              *AWSEKS          `yaml:"eks,omitempty" doc:"Pods of an EKS cluster per account that call AWS through IAM roles for service accounts. Required when events.eks is above 0."`
	ServiceCalls     AWSServiceCalls  `yaml:"service_calls" req:"1" doc:"Which call an AWS service principal makes in its own name (readers.service_calls), relative weights."`
	CrossAccountRole string           `yaml:"cross_account_role" req:"1" doc:"The prod role the staging account assumes (readers.cross_account). Must be an iam_roles entry of the prod account."`
	TrailBucket      string           `yaml:"trail_bucket" req:"1" doc:"Terraform name of the s3_buckets entry, in each account, that CloudTrail delivers logs to (service_calls.get_bucket_acl)."`
	PermissionSet    AWSPermissionSet `yaml:"permission_sets" req:"1" doc:"Which IAM Identity Center permission sets people use for what."`
	CIReadsInDeploy  bool             `yaml:"ci_reads_only_in_deploys" req:"1" doc:"true: CI reads happen only while a deploy's session is live (otherwise the slot is a service read). false: a CI read outside a deploy uses a session of its own."`
	Errors           AWSErrors        `yaml:"errors" req:"1" doc:"Reads that fail, and with which error codes."`
	Reads            []Weighted       `yaml:"reads" req:"1" doc:"The read API mix: each call (service:Name, from the catalog the aws source knows) and its relative weight. At least one weight above 0."`
	Captured         []AWSCaptured    `yaml:"captured,omitempty" doc:"More reads, from the calls the API coverage runs captured (simple-events calls --source aws lists them): each call, its weight in the same pool as reads, and who makes it. Empty by default."`
}

// AWSCaptured is one captured call in the read mix: its record keeps the captured request and response shape.
type AWSCaptured struct {
	Call   string  `yaml:"call" req:"1" doc:"The call: service:Name (ecr:DescribeImages), from the captured read-only calls the aws source knows."`
	Weight float64 `yaml:"weight" req:"1" doc:"Relative weight, >= 0, in the same pool as aws.baseline.reads."`
	Caller string  `yaml:"caller" req:"1" doc:"Who makes the call: person (an IAM Identity Center session with a reads permission set), ci (a CI job's session) or workload (a Lambda function's or ECS task's role, by aws.baseline.services)."`
}

// AWSCapturedCallers are the callers a captured call in the read mix may have.
var AWSCapturedCallers = []string{"person", "ci", "workload"}

// AWSErrors are the failed reads: how many fail, and the error codes and messages each service returns.
type AWSErrors struct {
	Share float64        `yaml:"share" req:"1" doc:"Share of reads that fail, in [0, 1], among reads with at least one error code below."`
	Codes []AWSErrorCode `yaml:"codes" req:"1" doc:"Error codes by call or service, relative weights: a failing read draws among the rows of its call and its service. sts:GetCallerIdentity is never denied (it needs no permission), whatever the rows say."`
}

// AWSErrorCode is one error a call or a service returns.
type AWSErrorCode struct {
	Call    string   `yaml:"call" req:"1" doc:"A service (its eventSource host prefix, ec2) or one read (service:Name, from aws.baseline.reads or the captured reads of aws.baseline.captured)."`
	Code    string   `yaml:"code" req:"1" doc:"The errorCode CloudTrail records, for example AccessDenied or, for EC2, Client.UnauthorizedOperation."`
	Message string   `yaml:"message" req:"1" doc:"The errorMessage. {caller} becomes the caller's ARN, {action} the IAM action (service:Name) and {p.<key>} the request parameter <key>."`
	Denied  bool     `yaml:"denied,omitempty" doc:"true: an authorization failure; the code a call gets when the caller's permission set does not grant it."`
	Weight  float64  `yaml:"weight" req:"1" doc:"Relative weight, >= 0."`
	Share   *float64 `yaml:"share,omitempty" doc:"Optional share of calls with this exact call that fail. All rows for that call must use the same share; when omitted, aws.baseline.errors.share applies."`
}

// Weighted is one named choice and its relative weight.
type Weighted struct {
	Call   string  `yaml:"call" req:"1" doc:"The call: service:Name for AWS (ec2:DescribeInstances), the method name for GCP."`
	Weight float64 `yaml:"weight" req:"1" doc:"Relative weight, >= 0."`
}

// AWSEvents are the shares of each kind of routine AWS event.
type AWSEvents struct {
	Reads         float64 `yaml:"reads" req:"1" doc:"Read-only API calls (real CloudTrail is read-heavy)."`
	ConsoleLogins float64 `yaml:"console_logins,omitempty" doc:"Console sign-ins through IAM Identity Center, as a share of routine events. 0 by default: aws.events.console_login plans sign-ins by the clock, per active person, so their number does not grow with -n. Kept for configurations written before that key; left out, 0. Set together with aws.events.console_login, the two add up."`
	EKS           float64 `yaml:"eks,omitempty" doc:"Calls by pods of the account's EKS cluster (see eks), as a share of routine events. The AssumeRoleWithWebIdentity record that opens a session comes on top of the share. 0 when left out."`
}

// AWSEKS shapes the pods that call AWS through IAM roles for service accounts (IRSA). Each workload is one
// Kubernetes service account with its own namespace and IAM role; the cluster's OIDC provider vouches for it.
type AWSEKS struct {
	Workloads           int      `yaml:"workloads" req:"1" doc:"Service accounts per account, each with its own IAM role, 1 to 5000. Which one calls follows aws.resource_skew, in an order drawn from the seed."`
	Namespaces          int      `yaml:"namespaces" req:"1" doc:"Namespaces the service accounts are spread over, 1 to 500."`
	Pods                int      `yaml:"pods" req:"1" doc:"Pods per service account, 1 to 100. Each pod opens role sessions of its own, with its own access keys."`
	SessionMinutes      float64  `yaml:"session_minutes" req:"1" doc:"How long a session lasts, in minutes, 15 to 720. A pod that calls after its session expired opens a new one (AssumeRoleWithWebIdentity)."`
	RunShare            float64  `yaml:"run_share" req:"1" doc:"Share of the pods' calls that start a Step Functions execution (states:StartExecution), in [0, 1]; needs state machines in every account (aws.generate_resources type state_machine)."`
	WriteShare          float64  `yaml:"write_share" req:"1" doc:"Share of the pods' calls that change a resource of write_kinds, in [0, 1]. run_share and write_share add up to at most 1; the other calls are reads from the reads mix."`
	WriteKinds          []string `yaml:"write_kinds,omitempty" doc:"Terraform kinds of the resources pods change. Required when write_share is above 0."`
	StartedBeforeWindow float64  `yaml:"started_before_window" req:"1" doc:"Share of pods, in [0, 1], whose first session began before the run's window. Its AssumeRoleWithWebIdentity record is not in the output, so nothing in the log says which service account it is: the truth has no actor link for its changes, and a tool that names one is wrong. A run without a window has none."`
	// HourMultipliers is optional so a configuration written before it still loads; left out, run_share is the
	// same every hour.
	HourMultipliers []HourMultiplier `yaml:"hour_multipliers,omitempty" doc:"Optional relative weights of run_share for UTC hours 0 to 23, as hour_multipliers of a planned rate: omitted hours have weight 1, and each day keeps about the same number of executions (the weights are averaged over the day's activity). A pod's call in hour h starts an execution with share run_share times its weight over that average, at most 1 minus write_share. Pods open their sessions inside the window, so a nightly batch peak placed here keeps a traceable caller, where one on aws.events.start_execution falls to Lambda and ECS sessions whose credentials may predate the window."`
}

// AWSReaders are the shares of each kind of caller of an AWS read.
type AWSReaders struct {
	Services float64 `yaml:"services" req:"1" doc:"AWS services and workloads acting for the account (see services)."`
	People   float64 `yaml:"people" req:"1" doc:"People through IAM Identity Center."`
	CI       float64 `yaml:"ci" req:"1" doc:"CI sessions (Terraform refreshing state); see ci_reads_only_in_deploys."`
	IAMUsers float64 `yaml:"iam_users" req:"1" doc:"The long-lived IAM user owned by an active person (a script with an access key)."`
	// The slots below are not customer reads: they are the places AWS services and other accounts appear in a
	// customer's trail (CloudTrail userIdentity reference). Each makes its own call instead of the drawn read.
	ServiceCalls   float64 `yaml:"service_calls" req:"1" doc:"An AWS service principal calling in its own name (userIdentity type AWSService); which call is service_calls."`
	OnBehalf       float64 `yaml:"on_behalf" req:"1" doc:"Lambda calling kms:Decrypt for a person or script reading a function: the caller's identity plus invokedBy, the service as address and user agent, no tlsDetails."`
	CrossAccount   float64 `yaml:"cross_account" req:"1" doc:"The staging account assuming cross_account_role in prod: userIdentity type AWSAccount."`
	ServiceEvents  float64 `yaml:"service_events,omitempty" doc:"EC2 service events (eventType AwsServiceEvent) whose userIdentity has accountId and invokedBy and no type, as a share of reads. 0 by default: aws.events.service_event plans them by the clock, per account. Kept for configurations written before that key; left out, 0. Set together with aws.events.service_event, the two add up."`
	S3UserOnBehalf float64 `yaml:"s3_user_on_behalf,omitempty" doc:"S3 calling kms:Decrypt for an IAM user reading an encrypted object: IAMUser identity with the temporary credentials of one of the user's sessions (an ASIA key and sessionContext; see s3_on_behalf) plus invokedBy fas.s3.amazonaws.com."`
	S3RoleOnBehalf float64 `yaml:"s3_role_on_behalf,omitempty" doc:"S3 calling kms:Decrypt for an assumed role reading an encrypted object: AssumedRole identity plus invokedBy fas.s3.amazonaws.com."`
}

// Defaults of aws.baseline.s3_on_behalf, used for each key a configuration leaves out.
const (
	DefaultS3OnBehalfSessionMinutes = 15
	DefaultS3OnBehalfSessions       = 64
)

// AWSS3OnBehalf shapes the kms:Decrypt records S3 writes on behalf of a caller reading an SSE-KMS object. The IAM
// user reads with temporary credentials (GetSessionToken), so its key is an ASIA key that rotates with its
// session; sessions are the user's clients that hold a session at the same time.
type AWSS3OnBehalf struct {
	SessionMinutes *float64 `yaml:"session_minutes,omitempty" doc:"How long one of the IAM user's temporary sessions (GetSessionToken) keeps its access key, in minutes, 15 to 2160 (the durations STS allows); left out, 15. Each client's sessions are offset from the others', so they do not all roll over at once."`
	Sessions       *int     `yaml:"sessions,omitempty" doc:"Clients per account that read through the IAM user at the same time, each with a temporary session and access key of its own, 1 to 10000; left out, 64. The distinct access keys in a window are about sessions times the window over session_minutes."`
	ObjectKeys     []string `yaml:"object_keys,omitempty" doc:"Key templates of the objects read, drawn equally; the object's ARN goes into the encryption context (aws:s3:arn). Placeholders: {yyyy}, {mm}, {dd} and {hh} (the read's UTC date and hour), {uuid} (a random UUID) and {part} (a five-digit part number). Left out, four built-in templates: a Spark table partitioned by hour, daily report exports, user uploads and database backups."`
}

// DefaultS3ObjectKeys are the object key templates of aws.baseline.s3_on_behalf.object_keys when it is left out:
// layouts common in S3 (a Spark table partitioned by date and hour, exports by date, uploads under an id, backups).
var DefaultS3ObjectKeys = []string{
	"warehouse/events/year={yyyy}/month={mm}/day={dd}/hour={hh}/part-{part}-{uuid}.c000.snappy.parquet",
	"exports/reports/{yyyy}/{mm}/{dd}/daily-report-{uuid}.csv.gz",
	"uploads/user-content/{uuid}/original.jpg",
	"backups/postgres/{yyyy}-{mm}-{dd}/base-{hh}0000-{uuid}.tar.zst",
}

// S3ObjectKeyPlaceholders are the placeholders an object_keys template may use.
var S3ObjectKeyPlaceholders = []string{"{yyyy}", "{mm}", "{dd}", "{hh}", "{uuid}", "{part}"}

// s3KeyRest is template k with its known placeholders removed: any brace left is an unknown placeholder.
func s3KeyRest(k string) string {
	for _, ph := range S3ObjectKeyPlaceholders {
		k = strings.ReplaceAll(k, ph, "")
	}
	return k
}

// Keys is object_keys, or DefaultS3ObjectKeys when left out.
func (s *AWSS3OnBehalf) Keys() []string {
	if s == nil || len(s.ObjectKeys) == 0 {
		return DefaultS3ObjectKeys
	}
	return s.ObjectKeys
}

// Minutes is session_minutes, or its default when left out.
func (s *AWSS3OnBehalf) Minutes() float64 {
	if s == nil || s.SessionMinutes == nil {
		return DefaultS3OnBehalfSessionMinutes
	}
	return *s.SessionMinutes
}

// Count is sessions, or its default when left out.
func (s *AWSS3OnBehalf) Count() int {
	if s == nil || s.Sessions == nil {
		return DefaultS3OnBehalfSessions
	}
	return *s.Sessions
}

// AWSServiceCalls weighs the calls an AWS service principal makes in its own name (type AWSService, invokedBy).
type AWSServiceCalls struct {
	AssumeRole      float64 `yaml:"assume_role" req:"1" doc:"lambda.amazonaws.com or ecs-tasks.amazonaws.com assuming the workload role (aws.baseline.workloads) whose credentials the function or task then uses."`
	GetBucketAcl    float64 `yaml:"get_bucket_acl" req:"1" doc:"cloudtrail.amazonaws.com checking the ACL of the bucket it delivers logs to (trail_bucket)."`
	GenerateDataKey float64 `yaml:"generate_data_key" req:"1" doc:"lambda.amazonaws.com encrypting a function's environment with the AWS managed key aws/lambda."`
}

// AWSServices weighs the callers of a services read.
type AWSServices struct {
	Lambda         float64 `yaml:"lambda" req:"1" doc:"A Lambda function's code, with its execution role (AssumedRole, session named after the function)."`
	ECSTask        float64 `yaml:"ecs_task" req:"1" doc:"An ECS task's code, with its task role (AssumedRole, session named by the task)."`
	AutoScaling    float64 `yaml:"autoscaling" req:"1" doc:"Amazon EC2 Auto Scaling through its service-linked role."`
	CloudFormation float64 `yaml:"cloudformation" req:"1" doc:"AWS CloudFormation (AWSService, invokedBy)."`
	Config         float64 `yaml:"config" req:"1" doc:"AWS Config (AWSService, invokedBy)."`
}

// AWSWorkloads names the roles workloads run with. Each must be an iam_roles entry of every account.
type AWSWorkloads struct {
	LambdaRole      string  `yaml:"lambda_role" req:"1" doc:"Execution role of the account's Lambda functions."`
	ECSTaskRole     string  `yaml:"ecs_task_role" req:"1" doc:"Task role of the account's ECS tasks."`
	ECSTasks        int     `yaml:"ecs_tasks" req:"1" doc:"Running ECS tasks per account, 1 to 64; each is its own role session (named by its task id)."`
	CredentialHours float64 `yaml:"credential_hours" req:"1" doc:"Hours a workload's role credentials last before they rotate (a new access key), 1 to 12."`
}

// AWSPermissionSet says which permission set a person signs in with for each activity. Each must be in
// aws.sso_permission_sets.
type AWSPermissionSet struct {
	Reads   []string `yaml:"reads" req:"1" doc:"Permission sets of people's reads, one picked at random per read."`
	Console string   `yaml:"console" req:"1" doc:"Permission set of console sign-ins."`
	Changes string   `yaml:"changes" req:"1" doc:"Permission set of hand-made changes (events.hand_change)."`
}

// AWSEventsPlanned are the planned AWS objects.
type AWSEventsPlanned struct {
	Deploy     Deploy     `yaml:"deploy" req:"1" doc:"terraform apply by CI, per CI repository (ci_repos): an OIDC session (AssumeRoleWithWebIdentity), then for each changed resource a refresh read and a write."`
	HandChange HandChange `yaml:"hand_change" req:"1" doc:"A person changing a resource from the CLI, per active person: a read to look, then the write."`
	ScaleOut   Planned    `yaml:"scale_out" req:"1" doc:"Auto Scaling launching one instance (RunInstances by its service-linked role)."`
	// ConsoleLogin and ServiceEvent are optional so a configuration written before them still loads; left out,
	// none is planned and the routine shares (baseline.events.console_logins, baseline.readers.service_events) apply.
	ConsoleLogin *Planned `yaml:"console_login,omitempty" doc:"A console sign-in through IAM Identity Center, per active person (ConsoleLogin, eventType AwsConsoleSignIn): each person signs in at this rate. By the clock, so the number of sign-ins follows the number of people and the window, not -n. Optional: left out, none is planned. Set together with baseline.events.console_logins, the two add up: the share draws sign-ins on top of the planned ones."`
	ServiceEvent *Planned `yaml:"service_event,omitempty" doc:"An EC2 service event, per account: a default VPC created for a newly enabled Region (AutomatedDefaultVpcCreation) or a volume created from a snapshot another account shared (SharedSnapshotVolumeCreated), each equally likely; userIdentity has accountId and invokedBy and no type. Optional: left out, none is planned. Set together with baseline.readers.service_events, the two add up: the share draws events on top of the planned ones."`
	// StartExecution is optional so a configuration written before it still loads; left out, none is planned.
	StartExecution *Planned `yaml:"start_execution,omitempty" doc:"A workload starting a Step Functions execution (aws.states.StartExecution), per account with state machines: one execution of one of the account's state machines (aws.generate_resources type state_machine), drawn per execution with aws.resource_skew, by a Lambda function or an ECS task. The execution it starts is the response's executionArn, an add of the machine's executions in the timeline truth. Optional: left out, none is planned."`
	APIRun         *Planned `yaml:"api_run,omitempty" doc:"API coverage runs: each one replays the captured coverage run of one AWS service, drawn among the services with a captured run (apidata): a CI job that calls every API the capture called, in order, so each call's CloudTrail record is in the timeline; the calls a role without permissions made follow an AssumeRole into <service>-smoke-denied. A run is a background sequence: it never delays another planned change and takes only the slots the routine changes leave, outside schedule.max_share. Optional: left out (a configuration written before the aws source had API runs), no API run is planned."`
	// APIRunOnce is optional and off by default, so every configuration written before it loads and plans the
	// same events.
	APIRunOnce bool `yaml:"api_run_once,omitempty" doc:"Replay every captured AWS API coverage run and documented synthetic posture-write run exactly once (generate --coverage-once sets it): one run per captured or documented service, in sorted order, each a CI job as in api_run, with starts spread over the window in proportion to record counts. Synthetic posture writes are available only here; they are not listed by simple-events calls --where coverage and do not enter routine api_run. Background sequences like api_run: each takes the slots the routine changes leave, so -n must leave the aws source enough slots (a warning names the runs that did not finish). Needs a backfill window. Cannot be set together with api_run, whose drawn runs would repeat calls. Optional: left out or false, none is planned."`
	// MachineNoise is optional and empty by default, so every configuration written before it loads and plans
	// the same events.
	MachineNoise *AWSMachineNoise `yaml:"machine_noise,omitempty" doc:"Routine machine writes, replayed from captured records (apidata) by the clock: agents reporting in and CI pushing images. Optional: left out, none is planned."`
	// PostureWrites is optional and off by default, so every configuration written before it loads and plans the
	// same events.
	PostureWrites *AWSPostureWrites `yaml:"posture_writes,omitempty" doc:"Routine security-posture writes by CI, replayed from the captured coverage runs (apidata) by the clock: each occurrence is a CI job (an OIDC session) making one captured successful write, drawn among calls by their weights, against one of the account's resources where the call names one this world has (an S3 bucket, a security group, the account's application KMS key; else names drawn per write), in a CI OIDC session, in the account drawn by baseline.prod_share. Each write gets its answer-key row. docs/examples/posture-noise.yaml sets a benign mix. Optional: left out, none is planned."`
	// ReusedAccessKey is optional and off by default, so every configuration written before it loads and plans
	// the same events.
	ReusedAccessKey *AWSReusedAccessKey `yaml:"reused_access_key,omitempty" doc:"The attribution edge case where two unrelated sessions reuse a temporary access key id. Each case logs the first AssumeRole and its write, then a session with the second role's ARN but a different key; the second role's real AssumeRole sign-in is missing, and its write reuses the first session's key id. A key-only join links the second write to the first actor; a session-ARN-aware join can still find the right role from the logged session. By the clock, so the number of cases follows the window, not -n. Optional: left out, none is planned."`
	// SteadyWrites is optional so a configuration written before it still loads and plans the same events.
	SteadyWrites *AWSSteadyWrites `yaml:"steady_writes,omitempty" doc:"Small everyday writes by the clock that no planned change makes: workloads opening and deleting CloudWatch Logs streams, and people pushing a one-time SSH key to an instance through EC2 Instance Connect. Each kind is one stream; the account of each write follows baseline.prod_share. Optional: left out, none is planned."`
}

// AWSPostureWrites shapes aws.events.posture_writes: how often, and which captured writes in what shares.
type AWSPostureWrites struct {
	Rate  `yaml:",inline"`
	Calls []AWSPostureWrite `yaml:"calls" req:"1" doc:"The captured writes, each with its weight (the share of the writes is its weight over the sum) and, to pick one captured form of a call, where. At least one weight above 0."`
}

// AWSPostureWrite is one captured write of aws.events.posture_writes.
type AWSPostureWrite struct {
	Call   string   `yaml:"call" req:"1" doc:"The call: service:Name (kms:EnableKeyRotation), from the successful writes the API coverage runs captured from a CI caller (simple-events calls --where coverage lists every coverage call)."`
	Weight float64  `yaml:"weight" req:"1" doc:"Relative weight, >= 0, among calls."`
	Where  []string `yaml:"where,omitempty" doc:"Which captured form of the call to replay: path=value conditions on the captured request (requestParameters), a dot between members and a list index as a member (ipPermissions.items.0.fromPort=3389); the first captured call that meets all of them is replayed. Left out, the first captured successful call. A condition no captured form meets is an error."`
}

// AWSReusedAccessKey shapes aws.events.reused_access_key. The roles are the first two distinct IAM roles of the
// world (aws.resources iam_roles) and the gap is fixed (reusedKeyGapSeconds); this key only plans how often a case
// appears.
type AWSReusedAccessKey struct {
	Rate `yaml:",inline"`
}

// AWSSteadyWrites are the writes of aws.events.steady_writes. Each is optional: left out, or at a rate of 0, none is
// planned.
type AWSSteadyWrites struct {
	CreateLogStream *Planned         `yaml:"create_log_stream,omitempty" doc:"A Lambda function or an ECS task (by baseline.services) opening a new CloudWatch Logs stream for its output (logs:CreateLogStream) as its role (an AssumedRole session): a Lambda function in /aws/lambda/<function> with a stream named <date>/[$LATEST]<id>, an ECS task in /ecs/<family> with ecs/<family>/<task id>. A log stream holds log data, not configuration: the answer key exempts it."`
	DeleteLogStream *LogStreamDelete `yaml:"delete_log_stream,omitempty" doc:"A Lambda function or an ECS task deleting one of its old CloudWatch Logs streams (logs:DeleteLogStream), named as create_log_stream names them. The answer key exempts it, as it does create_log_stream."`
	SSHPublicKey    *SSHPublicKey    `yaml:"ssh_public_key,omitempty" doc:"A person (an IAM Identity Center session with permission_sets.changes) pushing a one-time SSH public key to one of the account's instances (aws.resources instances) through EC2 Instance Connect (ec2-instance-connect:SendSSHPublicKey), from the console or the AWS CLI. The key is good for 60 seconds and changes no configuration: the answer key exempts it. An account without instances has none."`
}

// LogStreamDelete shapes aws.events.steady_writes.delete_log_stream.
type LogStreamDelete struct {
	Rate    `yaml:",inline"`
	AgeDays Range `yaml:"age_days" req:"1" doc:"Age in days of the stream deleted, drawn uniformly in [min, max]: the date in a Lambda stream's name is this many days before the call."`
}

// SSHPublicKey shapes aws.events.steady_writes.ssh_public_key.
type SSHPublicKey struct {
	Rate         `yaml:",inline"`
	ConsoleShare float64 `yaml:"console_share" req:"1" doc:"Share of pushes made from the EC2 console's EC2 Instance Connect page (a console session), in [0, 1]; the rest come from the AWS CLI."`
}

// AWSMachineNoise are the machine writes of aws.events.machine_noise. Each is optional: left out, none is planned.
type AWSMachineNoise struct {
	SSMHeartbeat *SSMHeartbeat `yaml:"ssm_heartbeat,omitempty" doc:"Per account with instances: one of its instances (aws.resources instances, and the generated ones), drawn per burst, its SSM Agent reporting in: the captured burst of heartbeats (UpdateInstanceInformation, nine records over about six minutes) in the instance profile role's session, named by the instance id, in the instance's Region. Changes no configuration: the answer key exempts it. An account without instances has none."`
	ECRPush      *Planned      `yaml:"ecr_push,omitempty" doc:"Per account with an ECR repository managed in Terraform (aws.resources ecr_repositories): a CI job pushing one image to one of them, drawn per push, in the repository's Region: the captured docker push (GetAuthorizationToken, BatchCheckLayerAvailability, then InitiateLayerUpload, UploadLayerPart and CompleteLayerUpload per layer, then PutImage) in a CI OIDC session, tagged with a short commit id drawn per push. The layer uploads change nothing on their own; PutImage points the tag at a new digest, an update of the repository with its answer-key row. An account without such a repository has none."`
	StatesTask   *StatesTask   `yaml:"states_task,omitempty" doc:"Per account with state machines (aws.generate_resources type state_machine): Step Functions task tokens reported back (SendTaskHeartbeat, SendTaskSuccess, SendTaskFailure, default weights 3:2:1, configurable with heartbeat, success and failure), drawn per slot, by a Lambda function or an ECS task. A task token changes no resource: the answer key exempts the calls. An account without state machines has none."`
	// The kinds below are optional and come after states_task in the plan, so enabling one leaves the draws of
	// every kind above unchanged.
	SSMAssociation    *SSMHeartbeat `yaml:"ssm_association,omitempty" doc:"Per account with instances: one of its instances, drawn per report, its SSM Agent reporting a State Manager association's status (UpdateInstanceAssociationStatus, the captured record: the association id, the instance and the execution result) in the instance profile role's session, named by the instance id, in the instance's Region. Changes no configuration: the answer key exempts it. An account without instances has none."`
	SSMInventory      *SSMHeartbeat `yaml:"ssm_inventory,omitempty" doc:"Per account with instances: one of its instances, drawn per report, its SSM Agent sending inventory (PutInventory: the instance and one item, its AWS inventory type drawn per report among AWS:Application, AWS:AWSComponent, AWS:InstanceInformation, AWS:Network and AWS:Service) in the instance profile role's session, in the instance's Region. The request shape is the captured PutInventory's; the agent as its caller is synthetic (the capture's was a CI job). Changes no configuration: the answer key exempts it. An account without instances has none."`
	SSMCommand        *Planned      `yaml:"ssm_command,omitempty" doc:"Per account with instances: a CI job running a shell script on one of its instances, drawn per command, through Run Command (SendCommand with AWS-RunShellScript, the captured record; the script is logged as HIDDEN_DUE_TO_SECURITY_REASONS) in a CI OIDC session, in the instance's Region. A real change: its answer-key row adds ssmCommands/<commandId> (the response's commandId) to the instance with the document name as its after value. An account without instances has none."`
	KMSCreateGrant    *Planned      `yaml:"kms_create_grant,omitempty" doc:"Per account: a CI job granting one of the account's Terraform-managed roles Decrypt on the account's application key in a Region drawn per grant (CreateGrant, the captured record) in a CI OIDC session. A real change: its answer-key row sets the grant's own path on the key, grants/<grantId> (the id from the response)."`
	KMSRetireGrant    *Planned      `yaml:"kms_retire_grant,omitempty" doc:"Per account: a CI job retiring a grant on the account's application key in a Region drawn per retirement (RetireGrant, the captured record: the key in resources and responseElements, the grant id in additionalEventData) in a CI OIDC session. A real change: its answer-key row removes the grant's own path on the key, grants/<grantId>."`
	SSMCompliance     *SSMHeartbeat `yaml:"ssm_compliance,omitempty" doc:"Per account with instances: one of its instances, drawn per report, its SSM Agent reporting a State Manager association's compliance (PutComplianceItems, the captured record: the instance, the document and COMPLIANT status) in the instance profile role's session, named by the instance id, in the instance's Region. Changes no configuration: the answer key exempts it. An account without instances has none."`
	SSMPatchSnapshot  *SSMHeartbeat `yaml:"ssm_patch_snapshot,omitempty" doc:"Per account with instances: one of its instances, drawn per report, its SSM Agent asking for an instance's patch snapshot (GetDeployablePatchSnapshotForInstance, the captured request shape) in the instance profile role's session, named by the instance id, in the instance's Region. Changes no configuration: the answer key exempts it. An account without instances has none."`
	ConfigEvaluations *Planned      `yaml:"config_evaluations,omitempty" doc:"Per account with an S3 bucket (aws.resources s3_buckets): AWS Config recording a rule evaluation of one of the account's buckets (PutEvaluations, the captured request shape) as the AWS Config service (AWSService, invokedBy config.amazonaws.com), in the account's Region. Changes no configuration: the answer key exempts it. An account with no bucket has none."`
}

// SSMHeartbeat shapes aws.events.machine_noise.ssm_heartbeat.
type SSMHeartbeat struct {
	Rate         `yaml:",inline"`
	InstanceRole string `yaml:"instance_role" req:"1" doc:"The role of the instances' instance profile, the role the agent's session is in: an iam_roles entry of every account with instances."`
}

// Planned is a planned object with nothing to tune but its rate.
type Planned struct {
	Rate `yaml:",inline"`
}

// StatesTask shapes aws.events.machine_noise.states_task. Heartbeat, Success and Failure are relative weights;
// left out, they default to 3, 2 and 1 (SendTaskHeartbeat, SendTaskSuccess, SendTaskFailure).
type StatesTask struct {
	Rate      `yaml:",inline"`
	Heartbeat *float64 `yaml:"heartbeat,omitempty" doc:"Relative weight of SendTaskHeartbeat; left out, 3. A weight of 0 is never picked."`
	Success   *float64 `yaml:"success,omitempty" doc:"Relative weight of SendTaskSuccess; left out, 2. A weight of 0 is never picked."`
	Failure   *float64 `yaml:"failure,omitempty" doc:"Relative weight of SendTaskFailure; left out, 1. A weight of 0 is never picked."`
}

// Weights returns the relative weights of SendTaskHeartbeat, SendTaskSuccess and SendTaskFailure, in
// sendTaskNames order: those set, and 3, 2 and 1 where left out.
func (s *StatesTask) Weights() [3]float64 {
	w := [3]float64{3, 2, 1}
	for i, p := range []*float64{s.Heartbeat, s.Success, s.Failure} {
		if p != nil {
			w[i] = *p
		}
	}
	return w
}

// Deploy shapes a CI deploy.
type Deploy struct {
	Rate             `yaml:",inline"`
	Resources        IntRange `yaml:"resources" req:"1" doc:"Resources one deploy changes, drawn uniformly in [min, max], 1 to 50; capped by the resources the repository owns."`
	ResourceKinds    []string `yaml:"resource_kinds,omitempty" doc:"Terraform kinds a deploy changes (aws only; trails are left out by default because changing the org trail is the cloudtrail_logging_disabled scenario). GCP deploys change every managed kind."`
	SessionMinutes   float64  `yaml:"session_minutes,omitempty" doc:"How long the deploy's session lives, in minutes, 15 to 720 (aws only): CI reads happen inside it."`
	FirstCallSeconds *Range   `yaml:"first_call_seconds,omitempty" doc:"Seconds from the OIDC session to the first call (aws only; required there). A GCP deploy's first write is its start."`
	GapSeconds       Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two calls of the deploy."`
	InFlightAtStart  int      `yaml:"in_flight_at_start,omitempty" doc:"Deploys per CI repository already running when the run's window opens, 0 to 10 (aws only): the deploy is mid-apply: its AssumeRoleWithWebIdentity call (up to first_call_seconds.max before the window) and its refresh reads lie before the window and are not in the output, while its writes follow inside the window with the session's access key, until the session expires (session_minutes). Their labels name what the records still prove: with the session name convention (github_oidc.session_name_convention_share) the repository without its ref, at medium confidence; without it the CI role (kind ci_role, the role ARN) at medium confidence, as design-v1 §5 sets it when only the CI role is known. A run without a window has none. 0 by default."`
}

// HandChange shapes a change a person makes by hand.
type HandChange struct {
	Rate             `yaml:",inline"`
	ResourceKinds    []string `yaml:"resource_kinds,omitempty" doc:"Kinds people change by hand. aws: aws_iam_role is left out by default (people do not change roles by hand; the only unmanaged role is break-glass, and touching it is the break_glass_used scenario). gcp: left out, every kind."`
	TerraformManaged float64  `yaml:"terraform_managed_share" req:"1" doc:"Share of hand changes made to a resource Terraform manages (drift), in [0, 1]; the rest touch resources not in Terraform."`
	LookSeconds      *Range   `yaml:"look_seconds,omitempty" doc:"Seconds between the read and the write (aws only; required there). A gcp hand change is a single write."`
}

// AWSWrites shapes what a write does to a resource.
type AWSWrites struct {
	RepeatIdentical bool         `yaml:"repeat_identical" req:"1" doc:"false: every write moves the resource to a new state (a policy is attached only while detached, a rule opened only while closed), so an identical write never follows itself. true: writes are drawn from the mix regardless of the resource's state."`
	S3Bucket        S3Writes     `yaml:"s3_bucket" req:"1" doc:"Writes to a bucket, relative weights among those possible in its state."`
	SecurityGroup   SGWrites     `yaml:"security_group" req:"1" doc:"Writes to a security group, relative weights."`
	IAMRole         RoleWrites   `yaml:"iam_role" req:"1" doc:"Writes to a role, relative weights."`
	Lambda          LambdaWrites `yaml:"lambda_function" req:"1" doc:"Writes to a Lambda function, relative weights."`
	Instance        EC2Writes    `yaml:"instance" req:"1" doc:"Writes to an instance, relative weights."`
}

// S3Writes weighs bucket writes.
type S3Writes struct {
	Versioning float64 `yaml:"versioning" req:"1" doc:"PutBucketVersioning (enable; only while disabled unless repeat_identical)."`
	Lifecycle  float64 `yaml:"lifecycle" req:"1" doc:"PutBucketLifecycle with a new expiration."`
	Tagging    float64 `yaml:"tagging" req:"1" doc:"PutBucketTagging with the deploy's commit."`
}

// SGWrites weighs security group writes.
type SGWrites struct {
	Authorize float64 `yaml:"authorize" req:"1" doc:"AuthorizeSecurityGroupIngress of a closed rule."`
	Revoke    float64 `yaml:"revoke" req:"1" doc:"RevokeSecurityGroupIngress of an open rule."`
}

// RoleWrites weighs role writes.
type RoleWrites struct {
	AttachPolicy float64 `yaml:"attach_policy" req:"1" doc:"AttachRolePolicy of a detached managed policy."`
	DetachPolicy float64 `yaml:"detach_policy" req:"1" doc:"DetachRolePolicy, keeping at least one attached."`
	InlinePolicy float64 `yaml:"inline_policy" req:"1" doc:"PutRolePolicy with a new document."`
}

// LambdaWrites weighs Lambda writes.
type LambdaWrites struct {
	Code    float64 `yaml:"code" req:"1" doc:"UpdateFunctionCode with a new package and version."`
	Memory  float64 `yaml:"memory" req:"1" doc:"UpdateFunctionConfiguration of the memory size."`
	Timeout float64 `yaml:"timeout" req:"1" doc:"UpdateFunctionConfiguration of the timeout."`
}

// EC2Writes weighs instance writes.
type EC2Writes struct {
	Tags         float64 `yaml:"tags" req:"1" doc:"CreateTags with the deploy's commit."`
	InstanceType float64 `yaml:"instance_type" req:"1" doc:"ModifyInstanceAttribute to another instance type."`
}

// AWSScenarios holds the timing of planted AWS scenarios that comes from configuration.
type AWSScenarios struct {
	RevokedKeyUsed RevokedKeyUsed `yaml:"revoked_key_used" req:"1" doc:"revoked_key_used: a stolen key mints a backup key, is disabled, is tried again and fails, and the backup key takes over."`
	// Optional so a configuration written before the scenario existed still loads: AWS.GitLabDeploySettings falls back.
	GitLabOIDCDeploy *GitLabOIDCDeploy `yaml:"ci_gitlab_oidc_deploy,omitempty" doc:"ci_gitlab_oidc_deploy: a GitLab CI pipeline gets AWS role credentials through GitLab's OIDC provider and changes unmanaged resources. Left out, the built-in values apply."`
	// Optional so a configuration written before the scenario existed still loads: AWS.PostureDriftSettings falls back.
	PostureDrift *PostureDrift `yaml:"posture_drift,omitempty" doc:"posture_drift: a person weakens the security settings of resources from the console, one documented setting after another, each labelled with the posture checks it breaks. Left out, the built-in values apply."`
}

// RevokedKeyUsed is the timing of the revoked_key_used scenario. The scenario is never squeezed (its minimum scale
// is 1), so a window shorter than twice the sum of the maxima leaves it out.
type RevokedKeyUsed struct {
	BackupAfterSeconds  Range    `yaml:"backup_after_seconds" req:"1" doc:"Seconds from the stolen key's first call to the CreateAccessKey that mints the backup key."`
	DisableAfterSeconds Range    `yaml:"disable_after_seconds" req:"1" doc:"Seconds from the backup key to the UpdateAccessKey that disables the stolen key."`
	DeadAfterSeconds    Range    `yaml:"dead_after_seconds" req:"1" doc:"Seconds from the disable to the first rejected try, >= 60: outside the about 9 s a disable took to reach IAM in the capture, so every try is really rejected."`
	Attempts            IntRange `yaml:"attempts" req:"1" doc:"Rejected tries with the disabled key, 1 to 20. Each leaves no record, only a NoEvent label (auth_rejected)."`
	RetrySeconds        Range    `yaml:"retry_seconds" req:"1" doc:"Seconds between two rejected tries."`
	PivotAfterSeconds   Range    `yaml:"pivot_after_seconds" req:"1" doc:"Seconds from the last rejected try to the first call with the backup key."`
	PivotGapSeconds     Range    `yaml:"pivot_gap_seconds" req:"1" doc:"Seconds between the backup key's two calls."`
}

// MaxSpan is the longest revoked_key_used incident these settings allow, in seconds.
func (r RevokedKeyUsed) MaxSpan() float64 {
	return r.BackupAfterSeconds.Max + r.DisableAfterSeconds.Max + r.DeadAfterSeconds.Max +
		float64(max(r.Attempts.Max-1, 0))*r.RetrySeconds.Max + r.PivotAfterSeconds.Max + r.PivotGapSeconds.Max
}

// ScenarioSettings returns aws.scenarios, or the built-in values when the configuration leaves it out.
func (a AWS) ScenarioSettings() AWSScenarios {
	if a.Scenarios != nil {
		return *a.Scenarios
	}
	return *defaultAWSScenarios()
}

var defaultAWSScenarios = sync.OnceValue(func() *AWSScenarios { return Default().AWS.Scenarios })

// AWSLookalikes are benign CloudTrail sequences that resemble a planted attack.
type AWSLookalikes struct {
	ServiceIAMUser     ServiceIAMUser `yaml:"service_iam_user" req:"1" doc:"A platform or security engineer creates a service IAM user: CreateUser with owner, purpose and ticket tags, AttachUserPolicy with a narrow policy, then CreateAccessKey, from an IAM Identity Center session (the planted iam_privilege_escalation uses a long-lived key and AdministratorAccess)."`
	TestTrail          Sequence       `yaml:"test_trail" req:"1" doc:"CI checks the audit pipeline in the staging account: it creates a short-lived trail (alerting-test-<hex>), starts logging, stops it and deletes it (StopLogging and DeleteTrail, like the planted cloudtrail_logging_disabled, but never on a configured trail)."`
	BucketPolicyUpdate Sequence       `yaml:"bucket_policy_update" req:"1" doc:"Terraform in CI reads, then rewrites the policy of a managed bucket: an Allow for one of the account's roles and a Deny of requests without TLS (Principal \"*\" with Effect Deny). The planted s3_bucket_made_public allows Principal \"*\"."`
	RootCheck          Sequence       `yaml:"root_account_check" req:"1" doc:"Someone holding the root credentials runs the documented break-glass check: a root ConsoleLogin with MFA from the corporate VPN egress, then DescribeTrails and GetTrailStatus to confirm the audit trail is logging. The planted root_account_used signs in from a people (home) address and creates a root access key."`
	LogDeliveryACL     Planned        `yaml:"log_delivery_acl" req:"1" doc:"Terraform in CI sets the ACL of a managed bucket so S3 server access logs can be delivered to it (PutBucketAcl granting the LogDelivery group). The planted offboarded_user_active calls PutBucketAcl with an offboarded person's key and grants AllUsers."`
}

// Sequence is a lookalike of a few calls: how often it happens and the gap between two calls.
type Sequence struct {
	Rate       `yaml:",inline"`
	GapSeconds Range `yaml:"gap_seconds" req:"1" doc:"Seconds between two calls of the sequence."`
}

// ServiceIAMUser shapes the service IAM user lookalike.
type ServiceIAMUser struct {
	Rate          `yaml:",inline"`
	Teams         []string `yaml:"teams" req:"1" doc:"Teams whose people create service users (anyone when nobody is in them)."`
	PermissionSet string   `yaml:"permission_set" req:"1" doc:"Permission set they create it with."`
	Policies      []string `yaml:"policies" req:"1" doc:"Managed policy ARNs the user gets one of; none should grant administration."`
	GapSeconds    Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between the three calls."`
}

// ---------------------------------------------------------------- GCP

// GCPBaseline shapes routine Cloud Audit Logs traffic.
type GCPBaseline struct {
	ProdShare         float64    `yaml:"prod_share" req:"1" doc:"Share of events in the prod project; the rest go to staging. In [0, 1]."`
	Readers           GCPReaders `yaml:"readers" req:"1" doc:"Who makes a read (every routine event is a data access read). Shares that must sum to 1."`
	PermissionDenied  float64    `yaml:"permission_denied" req:"1" doc:"Share of reads that are denied, in [0, 1]."`
	ReceiveLagSeconds Range      `yaml:"receive_lag_seconds" req:"1" doc:"Seconds from an entry's timestamp to its receiveTimestamp (Cloud Logging's ingestion lag), for every gcp record."`
	Reads             []Weighted `yaml:"reads" req:"1" doc:"The read method mix: each method (from the catalog the gcp source knows) and its relative weight."`
}

// GCPReaders are the shares of each kind of caller of a GCP read.
type GCPReaders struct {
	ServiceAgents float64 `yaml:"service_agents" req:"1" doc:"Google-managed service agents of the project."`
	People        float64 `yaml:"people" req:"1" doc:"People with gcloud."`
	CI            float64 `yaml:"ci" req:"1" doc:"CI through workload identity."`
}

// GCPEventsPlanned are the planned GCP objects.
type GCPEventsPlanned struct {
	Deploy     Deploy     `yaml:"deploy" req:"1" doc:"terraform apply by CI through workload identity, per CI repository: one write per changed resource."`
	HandChange HandChange `yaml:"hand_change" req:"1" doc:"A person changing a resource with gcloud, per active person."`
}

// GCPLookalikes are benign Cloud Audit Logs sequences that resemble a planted attack.
type GCPLookalikes struct {
	InternalFirewall Planned     `yaml:"internal_firewall" req:"1" doc:"Terraform in CI creates a firewall rule (v1.compute.firewalls.insert) open to internal ranges or Google's health check ranges on a service port. The planted gcp_firewall_open_to_world opens SSH and RDP to 0.0.0.0/0."`
	DebugSink        DebugSink   `yaml:"debug_sink" req:"1" doc:"An engineer creates a temporary log sink (debug-<hex>) to debug an export, and deletes it again (DeleteSink on a sink that is not a configured log_sinks entry; the planted gcp_logging_sink_deleted deletes the configured export sink)."`
	SAKeyRotation    KeyRotation `yaml:"sa_key_rotation" req:"1" doc:"A scheduled key-rotation job, running as its own service account, mints a new key for a service account an outside integration needs a key for, then deletes the old key (CreateServiceAccountKey by a service account; the planted gcp_service_account_key_created is a person)."`
	BucketGroupGrant Planned     `yaml:"bucket_group_grant" req:"1" doc:"Terraform in CI grants a team's Google group read access to a managed bucket (storage.setIamPermissions adding group:<team>@<domain>). The planted gcs_bucket_made_public adds allUsers from the console."`
}

// DebugSink shapes the temporary log sink lookalike.
type DebugSink struct {
	Rate        `yaml:",inline"`
	KeepMinutes Range `yaml:"keep_minutes" req:"1" doc:"Minutes from creating the sink to deleting it."`
}

// KeyRotation shapes the service account key rotation lookalike.
type KeyRotation struct {
	Rate           `yaml:",inline"`
	Rotator        string `yaml:"rotator" req:"1" doc:"Name of the service account the rotation job runs as (the part before @<project>.iam.gserviceaccount.com)."`
	ServiceAccount string `yaml:"service_account" req:"1" doc:"The prod service account whose key is rotated: a service_accounts entry of the prod project."`
	GapSeconds     Range  `yaml:"gap_seconds" req:"1" doc:"Seconds from creating the new key to deleting the old one."`
}

// GCPWrites shapes what a GCP write does.
type GCPWrites struct {
	RepeatIdentical bool `yaml:"repeat_identical" req:"1" doc:"false: a firewall or sink write always changes the rule or filter, so an identical request never follows itself. true: the new value may equal the current one."`
}

// ---------------------------------------------------------------- Okta

// OktaBaseline shapes routine Okta System Log traffic.
type OktaBaseline struct {
	Events          OktaEvents     `yaml:"events" req:"1" doc:"What a routine event is. Shares that must sum to 1."`
	MFAChallenge    float64        `yaml:"mfa_challenge" req:"1" doc:"Share of sign-on policy evaluations that ask for a second factor again, from the usual place and device, in [0, 1]."`
	RefreshTokens   float64        `yaml:"refresh_tokens" req:"1" doc:"Share of OAuth 2 token grants that are refresh_token grants (the rest are access_token), in [0, 1]."`
	OutsideNetworks NetworkWeights `yaml:"outside_networks" req:"1" doc:"Networks the outside failed sign-ins (events.outside_failed_sign_ins) come from, relative weights."`
	// Optional so a configuration written before sign-in factors were generated still loads: Okta.MFASettings falls back.
	MFA *OktaMFA `yaml:"mfa,omitempty" doc:"The factors of a routine successful sign-in (events.sign_ins): the password, then a second factor, each a user.authentication.auth_via_mfa record, then user.session.start. Left out, the built-in values apply."`
}

// OktaMFA shapes the factor verification of a routine sign-in. Each step after the first is emitted at the
// source's first event slot at least the configured seconds after the step before it, so the seconds are a least gap.
type OktaMFA struct {
	SecondFactors  OktaFactors `yaml:"second_factors" req:"1" doc:"Which factor follows the password, relative weights."`
	WrongPassword  float64     `yaml:"wrong_password" req:"1" doc:"Share of sign-ins whose first password attempt is mistyped (auth_via_mfa PASSWORD_AS_FACTOR, FAILURE INVALID_CREDENTIALS) and typed again, in [0, 1]."`
	PushDenied     float64     `yaml:"push_denied" req:"1" doc:"Share of Okta Verify pushes the person denies, in [0, 1]: auth_via_mfa FAILURE INVALID_CREDENTIALS, then a failed user.session.start, and the sign-in ends."`
	PushUnanswered float64     `yaml:"push_unanswered" req:"1" doc:"Share of Okta Verify pushes nobody answers, in [0, 1]: auth_via_mfa UNANSWERED, and the sign-in ends. push_denied plus push_unanswered must be at most 1."`
	StepSeconds    Range       `yaml:"step_seconds" req:"1" doc:"Seconds between two steps of a sign-in: from a password to the next factor or to typing it again, from a push being approved or denied to the session event."`
	AnswerSeconds  Range       `yaml:"answer_seconds" req:"1" doc:"Seconds from a push being sent to the person approving or denying it on their phone."`
	ExpirySeconds  Range       `yaml:"expiry_seconds" req:"1" doc:"Seconds from a push being sent to Okta reporting it unanswered."`
}

// OktaFactors are relative weights over the second factors of a sign-in, as the debugData factor names them.
type OktaFactors struct {
	OktaVerifyPush float64 `yaml:"okta_verify_push,omitempty" doc:"OKTA_VERIFY_PUSH: a push to the Okta Verify app on the person's phone (system.push.send_factor_verify_push, then the answer)."`
	FIDOWebAuthn   float64 `yaml:"fido_webauthn,omitempty" doc:"FIDO_WEBAUTHN: a passkey on the person's laptop."`
}

// OktaScenarios holds the shape of planted Okta scenarios that comes from configuration.
type OktaScenarios struct {
	MFAFatigue OktaMFAFatigue `yaml:"mfa_fatigue" req:"1" doc:"okta_mfa_fatigue: an attacker who has a person's password sends push after push until the person approves one, signs in and enrols a factor of their own."`
}

// OktaMFAFatigue is the shape of the okta_mfa_fatigue scenario.
type OktaMFAFatigue struct {
	Pushes            IntRange `yaml:"pushes" req:"1" doc:"Pushes the person denies or leaves unanswered before approving one, 1 to 100. Each is a fresh sign-in attempt: the password, a push, its answer."`
	Denied            float64  `yaml:"denied" req:"1" doc:"Share of those pushes the person denies (the rest go unanswered), in [0, 1]."`
	PushGapSeconds    Range    `yaml:"push_gap_seconds" req:"1" doc:"Seconds from the start of one sign-in attempt to the start of the next."`
	StepSeconds       Range    `yaml:"step_seconds" req:"1" doc:"Seconds from the password to the push, and from an answer to the session event."`
	AnswerSeconds     Range    `yaml:"answer_seconds" req:"1" doc:"Seconds from a push to the person denying or approving it."`
	ExpirySeconds     Range    `yaml:"expiry_seconds" req:"1" doc:"Seconds from a push to Okta reporting it unanswered."`
	EnrolAfterSeconds Range    `yaml:"enrol_after_seconds" req:"1" doc:"Seconds from the successful sign-in to the attacker enrolling a factor of their own (user.mfa.factor.activate)."`
}

// MaxSpan is the longest okta_mfa_fatigue incident these settings allow, in seconds: the denied or unanswered
// attempts, then the approved one and the enrolment (or the last unanswered push expiring, if later).
func (f OktaMFAFatigue) MaxSpan() float64 {
	return float64(f.Pushes.Max)*f.PushGapSeconds.Max + f.StepSeconds.Max +
		max(f.AnswerSeconds.Max+f.StepSeconds.Max+f.EnrolAfterSeconds.Max, f.ExpirySeconds.Max)
}

// MFASettings returns okta.baseline.mfa, or the built-in values when the configuration leaves it out.
func (o Okta) MFASettings() OktaMFA {
	if o.Baseline.MFA != nil {
		return *o.Baseline.MFA
	}
	return *defaultOkta().Baseline.MFA
}

// ScenarioSettings returns okta.scenarios, or the built-in values when the configuration leaves it out.
func (o Okta) ScenarioSettings() OktaScenarios {
	if o.Scenarios != nil {
		return *o.Scenarios
	}
	return *defaultOkta().Scenarios
}

var defaultOkta = sync.OnceValue(func() *Okta { return Default().Okta })

func (v *validator) oktaMFA(path string, m OktaMFA) {
	f := m.SecondFactors
	v.weights(path+".second_factors", share{"okta_verify_push", f.OktaVerifyPush}, share{"fido_webauthn", f.FIDOWebAuthn})
	v.shares(path, false, share{"wrong_password", m.WrongPassword}, share{"push_denied", m.PushDenied},
		share{"push_unanswered", m.PushUnanswered})
	if m.PushDenied+m.PushUnanswered > 1+shareTolerance {
		v.addf(path, "push_denied plus push_unanswered must be at most 1, got %v", m.PushDenied+m.PushUnanswered)
	}
	v.rng(path+".step_seconds", m.StepSeconds, 0)
	v.rng(path+".answer_seconds", m.AnswerSeconds, 0)
	v.rng(path+".expiry_seconds", m.ExpirySeconds, 0)
}

func (v *validator) oktaMFAFatigue(path string, f OktaMFAFatigue) {
	v.irng(path+".pushes", f.Pushes, 100)
	v.shares(path, false, share{"denied", f.Denied})
	v.rng(path+".push_gap_seconds", f.PushGapSeconds, 0)
	v.rng(path+".step_seconds", f.StepSeconds, 0)
	v.rng(path+".answer_seconds", f.AnswerSeconds, 0)
	v.rng(path+".expiry_seconds", f.ExpirySeconds, 0)
	v.rng(path+".enrol_after_seconds", f.EnrolAfterSeconds, 0)
}

// OktaEvents are the shares of each kind of Okta routine event.
type OktaEvents struct {
	SignIns           float64 `yaml:"sign_ins" req:"1" doc:"Successful sign-ins: the factors of baseline.mfa (user.authentication.auth_via_mfa, system.push.send_factor_verify_push), then user.session.start. Each step takes one event; a denied or unanswered push ends the sign-in early."`
	FailedSignIns     float64 `yaml:"failed_sign_ins" req:"1" doc:"Sign-ins by employees that fail with invalid credentials (a mistyped password), from where they work."`
	OutsideFailed     float64 `yaml:"outside_failed_sign_ins" req:"1" doc:"Failed sign-ins for employees' addresses from outside the company's networks (outside_networks): the credential stuffing and password spraying noise an internet-facing org receives. Unlabelled background, attributed to nobody."`
	AppSSO            float64 `yaml:"app_sso" req:"1" doc:"Single sign-on into an application (user.authentication.sso)."`
	OAuthTokens       float64 `yaml:"oauth_tokens" req:"1" doc:"OAuth 2 token grants (app.oauth2.token.grant.*)."`
	PolicyEvaluations float64 `yaml:"policy_evaluations" req:"1" doc:"Sign-on policy evaluations (policy.evaluate_sign_on)."`
	SignOuts          float64 `yaml:"sign_outs" req:"1" doc:"Sign-outs (user.session.end)."`
}

// OktaLookalikes are benign System Log sequences that resemble a planted attack.
type OktaLookalikes struct {
	HelpdeskMFAReset HelpdeskMFAReset    `yaml:"helpdesk_mfa_reset" req:"1" doc:"An admin resets a person's factors for a ticket, and the person re-enrols minutes later from their usual address and managed device, then signs in (the planted okta_mfa_factor_reset re-enrols from an unfamiliar network on an unmanaged device)."`
	MistypedPassword MistypedPassword    `yaml:"mistyped_password" req:"1" doc:"Failed sign-ins, then a success, all from the person's usual address and session."`
	TemporaryAdmin   TemporaryAdminGrant `yaml:"temporary_admin_grant" req:"1" doc:"An admin grants a person the Read-only Administrator role for an audit or a support task and revokes it hours later (user.account.privilege.grant, then user.account.privilege.revoke; the planted okta_admin_role_granted grants Super Administrator)."`
	TestAccounts     TestAccountCleanup  `yaml:"test_account_cleanup" req:"1" doc:"The end-to-end test suite's API service app deactivates a temporary test account it created for a sign-in test (user.lifecycle.deactivate of an account that is no configured person; the planted okta_user_deactivated deactivates an offboarded person)."`
}

// TemporaryAdminGrant shapes the time-bound admin role lookalike.
type TemporaryAdminGrant struct {
	Rate             `yaml:",inline"`
	RevokeAfterHours Range `yaml:"revoke_after_hours" req:"1" doc:"Hours from the grant to the revocation."`
}

// TestAccountCleanup shapes the test account cleanup lookalike.
type TestAccountCleanup struct {
	Rate        `yaml:",inline"`
	LoginPrefix string `yaml:"login_prefix" req:"1" doc:"Start of the test accounts' logins; the account is <prefix><hex>@e2e.<company domain>. It must not be the start of a configured person's handle."`
	App         string `yaml:"app" req:"1" doc:"Display name of the API service app the end-to-end test suite cleans up with (the actor, type PublicClientApp)."`
}

// HelpdeskMFAReset shapes the helpdesk MFA reset lookalike.
type HelpdeskMFAReset struct {
	Rate               `yaml:",inline"`
	EnrolAfterSeconds  Range `yaml:"enrol_after_seconds" req:"1" doc:"Seconds from the reset to the re-enrolment."`
	SignInAfterSeconds Range `yaml:"sign_in_after_seconds" req:"1" doc:"Seconds from the re-enrolment to the sign-in."`
}

// MistypedPassword shapes the mistyped-password lookalike.
type MistypedPassword struct {
	Rate       `yaml:",inline"`
	Failures   IntRange `yaml:"failures" req:"1" doc:"Failed attempts before the success, drawn uniformly in [min, max], 1 to 20."`
	GapSeconds Range    `yaml:"gap_seconds" req:"1" doc:"Seconds between two attempts."`
}

// ---------------------------------------------------------------- GitHub

// GitHubBaseline shapes routine GitHub audit log traffic.
type GitHubBaseline struct {
	Actors           GitHubActors      `yaml:"actors" req:"1" doc:"Who acts in routine traffic. Shares that must sum to 1."`
	Actions          GitHubActions     `yaml:"actions" req:"1" doc:"Which routine action a person takes. Shares that must sum to 1."`
	WorkflowFailures float64           `yaml:"workflow_failures" req:"1" doc:"Share of workflow runs that conclude in failure, in [0, 1]."`
	WorkflowPRs      float64           `yaml:"workflow_pull_requests" req:"1" doc:"Share of workflow runs triggered by a pull request (the rest by a push to main), in [0, 1]."`
	Credentials      GitHubCredentials `yaml:"credentials" req:"1" doc:"How a person's action reaches GitHub, which decides the request and token fields of the entry. Shares that must sum to 1. Applies to the everyday actions and the planned organization changes; registering an OAuth app and requesting or approving a fine-grained token are web-only."`
}

// GitHubCredentials are the shares of each way a person's action reaches GitHub.
type GitHubCredentials struct {
	WebUI          float64 `yaml:"web_ui" req:"1" doc:"The browser: a browser user_agent and no token fields."`
	ClassicPAT     float64 `yaml:"classic_pat" req:"1" doc:"The REST API with a classic personal access token: hashed_token, token_id, token_scopes and programmatic_access_type."`
	FineGrainedPAT float64 `yaml:"fine_grained_pat" req:"1" doc:"The REST API with a fine-grained personal access token: hashed_token, token_id, user_programmatic_access_name and programmatic_access_type; no token_scopes."`
}

// GitHubFanOut is the entries one call logs besides its own. Real GitHub logs them within seconds of the call.
type GitHubFanOut struct {
	RepoCreateMergeSettings        int   `yaml:"repo_create_merge_settings" req:"1" doc:"repo.change_merge_setting entries logged just before each repo.create (the new repository's merge settings), 0 to 10."`
	RepoDestroyVulnerabilityAlerts bool  `yaml:"repo_destroy_vulnerability_alerts" req:"1" doc:"Log a repository_vulnerability_alerts.disable (no actor, reason repo_deleted) just after each repo.destroy."`
	GapSeconds                     Range `yaml:"gap_seconds" req:"1" doc:"Seconds between the entries of one call."`
}

// BranchProtectionUpdate shapes a re-application of branch protection: one call, one entry per changed setting.
type BranchProtectionUpdate struct {
	Rate     `yaml:",inline"`
	Settings IntRange         `yaml:"settings" req:"1" doc:"Settings one call changes, drawn uniformly in [min, max], 1 to 11. Each logs its own entry."`
	Weights  BranchSettingMix `yaml:"weights" req:"1" doc:"Which settings change, relative weights; a call draws its settings without repeats."`
}

// BranchSettingMix are the relative weights of each branch protection setting change, one per audit-log action.
type BranchSettingMix struct {
	RequiredApprovingReviewCount             float64 `yaml:"required_approving_review_count" req:"1" doc:"protected_branch.update_required_approving_review_count."`
	AdminEnforced                            float64 `yaml:"admin_enforced" req:"1" doc:"protected_branch.update_admin_enforced."`
	PullRequestReviewsEnforcementLevel       float64 `yaml:"pull_request_reviews_enforcement_level" req:"1" doc:"protected_branch.update_pull_request_reviews_enforcement_level."`
	RequireCodeOwnerReview                   float64 `yaml:"require_code_owner_review" req:"1" doc:"protected_branch.update_require_code_owner_review."`
	AllowForcePushesEnforcementLevel         float64 `yaml:"allow_force_pushes_enforcement_level" req:"1" doc:"protected_branch.update_allow_force_pushes_enforcement_level."`
	SignatureRequirementEnforcementLevel     float64 `yaml:"signature_requirement_enforcement_level" req:"1" doc:"protected_branch.update_signature_requirement_enforcement_level."`
	StrictRequiredStatusChecksPolicy         float64 `yaml:"strict_required_status_checks_policy" req:"1" doc:"protected_branch.update_strict_required_status_checks_policy."`
	RequiredStatusChecksEnforcementLevel     float64 `yaml:"required_status_checks_enforcement_level" req:"1" doc:"protected_branch.update_required_status_checks_enforcement_level."`
	LinearHistoryRequirementEnforcementLevel float64 `yaml:"linear_history_requirement_enforcement_level" req:"1" doc:"protected_branch.update_linear_history_requirement_enforcement_level."`
	DismissStaleReviews                      float64 `yaml:"dismiss_stale_reviews" req:"1" doc:"protected_branch.dismiss_stale_reviews."`
	RequiredStatusCheckCreate                float64 `yaml:"required_status_check_create" req:"1" doc:"required_status_check.create (a status check added to the rule)."`
}

// BranchSettingNames are the yaml keys of BranchSettingMix, in List order.
var BranchSettingNames = []string{"required_approving_review_count", "admin_enforced", "pull_request_reviews_enforcement_level",
	"require_code_owner_review", "allow_force_pushes_enforcement_level", "signature_requirement_enforcement_level",
	"strict_required_status_checks_policy", "required_status_checks_enforcement_level",
	"linear_history_requirement_enforcement_level", "dismiss_stale_reviews", "required_status_check_create"}

// List returns the weights in BranchSettingNames order.
func (m BranchSettingMix) List() []float64 {
	return []float64{m.RequiredApprovingReviewCount, m.AdminEnforced, m.PullRequestReviewsEnforcementLevel, m.RequireCodeOwnerReview,
		m.AllowForcePushesEnforcementLevel, m.SignatureRequirementEnforcementLevel, m.StrictRequiredStatusChecksPolicy,
		m.RequiredStatusChecksEnforcementLevel, m.LinearHistoryRequirementEnforcementLevel, m.DismissStaleReviews, m.RequiredStatusCheckCreate}
}

// GitHubActors are the shares of each kind of GitHub actor.
type GitHubActors struct {
	People float64 `yaml:"people" req:"1" doc:"People of the company, taking one of the actions below."`
	CI     float64 `yaml:"ci" req:"1" doc:"github-actions[bot] finishing a workflow run (workflows.completed_workflow_run)."`
}

// GitHubActions are the shares of each routine action a person takes.
type GitHubActions struct {
	PullRequestCreate float64 `yaml:"pull_request_create" req:"1" doc:"pull_request.create."`
	PullRequestMerge  float64 `yaml:"pull_request_merge" req:"1" doc:"pull_request.merge."`
	PullRequestClose  float64 `yaml:"pull_request_close" req:"1" doc:"pull_request.close (closed without merging)."`
	Reviews           float64 `yaml:"reviews" req:"1" doc:"pull_request_review.submit."`
}

// GitHubEventsPlanned are the planned GitHub objects: changes to the organization itself, rare in a small one.
type GitHubEventsPlanned struct {
	OrgInviteMember        OrgInvite              `yaml:"org_invite_member" req:"1" doc:"org.invite_member by an owner, then team.add_member once the invitee accepts."`
	TeamAddMember          Planned                `yaml:"team_add_member" req:"1" doc:"team.add_member by an owner."`
	TeamRemoveMember       Planned                `yaml:"team_remove_member" req:"1" doc:"team.remove_member by an owner."`
	RepoAddMember          Planned                `yaml:"repo_add_member" req:"1" doc:"repo.add_member by an owner."`
	RepoCreate             Planned                `yaml:"repo_create" req:"1" doc:"repo.create (private) by a person."`
	RepoAddTopic           Planned                `yaml:"repo_add_topic" req:"1" doc:"repo.add_topic by a person."`
	RepoRemoveTopic        Planned                `yaml:"repo_remove_topic" req:"1" doc:"repo.remove_topic by a person."`
	TokenRequest           TokenRequest           `yaml:"token_request" req:"1" doc:"personal_access_token.request_created by a person, then access_granted by an owner."`
	BranchProtectionUpdate BranchProtectionUpdate `yaml:"branch_protection_update" req:"1" doc:"The remediation tool's GitHub app re-applying branch protection: one call logs one protected_branch.update_<setting> entry per changed setting (GitHub logs no protected_branch.update)."`
}

// OrgInvite shapes an organization invitation.
type OrgInvite struct {
	Rate        `yaml:",inline"`
	AcceptHours Range `yaml:"accept_hours" req:"1" doc:"Hours from the invitation to the team.add_member after the invitee accepts."`
}

// TokenRequest shapes a fine-grained token request.
type TokenRequest struct {
	Rate           `yaml:",inline"`
	ApproveMinutes Range `yaml:"approve_minutes" req:"1" doc:"Minutes from the request to the owner's approval."`
}

// GitHubLookalikes are benign audit log entries that resemble a planted attack.
type GitHubLookalikes struct {
	InternalOAuthApp       Planned `yaml:"internal_oauth_app" req:"1" doc:"An owner (github.owner_teams) registers an OAuth app for an internal tool's sign-in, from their usual address. The record has the planted github_oauth_app_created's shape (a registration names no scopes); the planted one is an owner session from an unfamiliar network (networks.unfamiliar)."`
	ReleaseBranchUnprotect Planned `yaml:"release_branch_unprotect" req:"1" doc:"An owner removes branch protection from a retired release/<version> branch (protected_branch.destroy on a branch that is not main, which the planted github_protected_branch_destroyed hits)."`
	ArchivedRepoDelete     Planned `yaml:"archived_repo_delete" req:"1" doc:"An owner deletes an archived repository (repo.destroy by an active person; the planted github_offboarded_repo_destroyed is an offboarded person's account)."`
}

// GitHubStream shapes the entries that only enterprise audit-log streaming delivers: api.request (when API request
// events are enabled), git.clone and git.push. The REST audit-log API returns none of them.
type GitHubStream struct {
	APIRequests     float64 `yaml:"api_requests" req:"1" doc:"Share of routine entries that are api.request (one security-relevant REST call), in [0, 1]."`
	GitClone        float64 `yaml:"git_clone" req:"1" doc:"Share of routine entries that are git.clone with a token, in [0, 1]."`
	GitPush         float64 `yaml:"git_push" req:"1" doc:"Share of routine entries that are git.push with a token, in [0, 1]."`
	FineGrained     float64 `yaml:"fine_grained_tokens" req:"1" doc:"Share of API calls made with a fine-grained personal access token (the rest use a classic token, which carries token_scopes), in [0, 1]."`
	DeadCredentials float64 `yaml:"dead_credentials" req:"1" doc:"Share of api.request entries made with an offboarded person's token after their removal, refused as captured: 403 creating a repository in the organization, 404 reading or deleting a repository. In [0, 1]."`
}

// ExampleGitHubStream is a github.stream setting for a small organization that streams its audit log with API
// request events on (our choice). Nothing uses it unless github.stream is set; the documentation generator uses it
// to show the stream-only actions.
func ExampleGitHubStream() *GitHubStream {
	return &GitHubStream{APIRequests: 0.3, GitClone: 0.1, GitPush: 0.1, FineGrained: 0.3, DeadCredentials: 0.02}
}

// ---------------------------------------------------------------- Workspace

// WorkspaceBaseline shapes routine Google Workspace audit traffic: every routine event is a login_success.
type WorkspaceBaseline struct {
	LoginTypes    LoginTypes `yaml:"login_types" req:"1" doc:"login_type of a routine sign-in. Shares that must sum to 1."`
	FlaggedReauth float64    `yaml:"flagged_reauth" req:"1" doc:"Share of routine reauth sign-ins Google flags is_suspicious, in [0, 1]. Real tenants see some; it keeps is_suspicious alone from separating the planted workspace_suspicious_login."`
	TwoStep       TwoStep    `yaml:"two_step" req:"1" doc:"2-Step Verification on password sign-ins (login_type google_password): who is enrolled, and the second step they use."`
}

// TwoStep shapes 2-Step Verification on Workspace password sign-ins.
type TwoStep struct {
	Enrolled float64        `yaml:"enrolled" req:"1" doc:"Share of people enrolled in 2-Step Verification, in [0, 1]. Each person is enrolled or not for the whole run; an enrolled person's password sign-in lists password and their second step in login_challenge_method."`
	Methods  TwoStepMethods `yaml:"methods" req:"1" doc:"The second step an enrolled person uses (one per person), as login_challenge_method values of the Reports API login activity. Relative weights."`
}

// TwoStepMethods are the relative weights of each second step.
type TwoStepMethods struct {
	GooglePrompt          float64 `yaml:"google_prompt" req:"1" doc:"A Google prompt on the person's phone."`
	GoogleAuthenticator   float64 `yaml:"google_authenticator" req:"1" doc:"A code from an authenticator app."`
	SecurityKey           float64 `yaml:"security_key" req:"1" doc:"A security key."`
	IDVPreregisteredPhone float64 `yaml:"idv_preregistered_phone" req:"1" doc:"A code sent to the preregistered phone."`
}

// List returns the weights in TwoStepMethodNames order.
func (m TwoStepMethods) List() []float64 {
	return []float64{m.GooglePrompt, m.GoogleAuthenticator, m.SecurityKey, m.IDVPreregisteredPhone}
}

// TwoStepMethodNames are the login_challenge_method values of TwoStepMethods, in List order.
var TwoStepMethodNames = []string{"google_prompt", "google_authenticator", "security_key", "idv_preregistered_phone"}

// LoginTypes are the shares of each login_type.
type LoginTypes struct {
	GooglePassword float64 `yaml:"google_password" req:"1" doc:"A password sign-in."`
	Reauth         float64 `yaml:"reauth" req:"1" doc:"A re-authentication of an existing session."`
}

// WorkspaceEventsPlanned are the planned Workspace objects.
type WorkspaceEventsPlanned struct {
	Admin WorkspaceAdmin `yaml:"admin" req:"1" doc:"Routine admin console changes by an admin (admin_teams)."`
}

// WorkspaceAdmin are the planned admin console changes.
type WorkspaceAdmin struct {
	ChangeApplicationSetting Planned `yaml:"change_application_setting" req:"1" doc:"CHANGE_APPLICATION_SETTING."`
	RenameUser               Planned `yaml:"rename_user" req:"1" doc:"RENAME_USER."`
	CreateGroup              Planned `yaml:"create_group" req:"1" doc:"CREATE_GROUP."`
}

// WorkspaceLookalikes are benign Workspace sequences that resemble a planted attack.
type WorkspaceLookalikes struct {
	MistypedPassword MistypedPassword `yaml:"mistyped_password" req:"1" doc:"login_failure, then login_success from the same usual address (the planted workspace_suspicious_login succeeds from a new address)."`
}

// ---------------------------------------------------------------- catalogs

// Call catalogs: the calls each source knows how to build. A source registers its catalog at init, and
// validation checks configured mixes against it when one is registered.
var (
	catalogMu sync.Mutex
	catalogs  = map[string][]string{}
)

// RegisterCatalog records the calls a configuration path (for example aws.baseline.reads) may name.
func RegisterCatalog(path string, calls []string) {
	catalogMu.Lock()
	defer catalogMu.Unlock()
	catalogs[path] = append([]string(nil), calls...)
}

func catalog(path string) []string {
	catalogMu.Lock()
	defer catalogMu.Unlock()
	return catalogs[path]
}

// ---------------------------------------------------------------- validation

// shareTolerance is how far a group of shares may be from 1: room for decimal rounding (six shares of 1/6).
const shareTolerance = 0.001

type share struct {
	key string
	v   float64
}

func bad(x float64) bool { return math.IsNaN(x) || math.IsInf(x, 0) }

// shares checks each share is in [0, 1] and, when group is true, that they sum to 1.
func (v *validator) shares(path string, group bool, s ...share) {
	sum := 0.0
	wrong := false
	for _, x := range s {
		if math.IsNaN(x.v) || x.v < 0 || x.v > 1 {
			v.addf(path+"."+x.key, "must be within [0, 1], got %v", x.v)
			wrong = true
		}
		sum += x.v
	}
	if group && !wrong && math.Abs(sum-1) > shareTolerance {
		names := make([]string, len(s))
		for i, x := range s {
			names[i] = x.key
		}
		v.addf(path, "the shares %s must sum to 1, got %.4g", strings.Join(names, " + "), sum)
	}
}

// rates checks each value is a finite number >= 0.
func (v *validator) rates(path string, s ...share) {
	for _, x := range s {
		if bad(x.v) || x.v < 0 {
			v.addf(path+"."+x.key, "must be a number >= 0, got %v", x.v)
		}
	}
}

// weights checks relative weights: each finite and >= 0, and at least one above 0.
func (v *validator) weights(path string, s ...share) {
	sum := 0.0
	for _, x := range s {
		if bad(x.v) || x.v < 0 {
			v.addf(path+"."+x.key, "must be a number >= 0, got %v", x.v)
			return
		}
		sum += x.v
	}
	if !(sum > 0) {
		v.addf(path, "needs at least one weight above 0")
	}
}

// rate checks a Rate: exactly one unit, finite and >= 0.
func (v *validator) rate(path string, r Rate) {
	n := 0
	for _, u := range []*float64{r.PerDay, r.PerWorkday, r.PerWeek, r.PerMonth} {
		if u != nil {
			n++
		}
	}
	if n != 1 {
		v.addf(path, "needs exactly one of per_day, per_workday, per_week, per_month, got %d", n)
		return
	}
	unit, x := r.Unit()
	v.rates(path, share{unit, x})
	v.hourMultipliers(path, r.HourMultipliers)
}

// hourMultipliers checks the hour_multipliers list under path: hours within [0, 23] and each once, multipliers
// finite and >= 0, at least one positive. An empty list is valid (every hour has weight 1).
func (v *validator) hourMultipliers(path string, hm []HourMultiplier) {
	if len(hm) == 0 {
		return
	}
	seen := map[int]bool{}
	positive := false
	for i, h := range hm {
		p := fmt.Sprintf("%s.hour_multipliers[%d]", path, i)
		if h.Hour < 0 || h.Hour > 23 {
			v.addf(p+".hour", "must be within [0, 23], got %d", h.Hour)
		}
		if seen[h.Hour] {
			v.addf(p+".hour", "duplicates UTC hour %d", h.Hour)
		}
		seen[h.Hour] = true
		if bad(h.Multiplier) || h.Multiplier < 0 {
			v.addf(p+".multiplier", "must be finite and >= 0, got %v", h.Multiplier)
		} else if h.Multiplier > 0 {
			positive = true
		}
	}
	if !positive {
		v.addf(path+".hour_multipliers", "needs at least one positive multiplier")
	}
}

// rng checks a Range: finite, lo <= min <= max.
func (v *validator) rng(path string, r Range, lo float64) { //nolint:unparam // lo is the lower bound the caller checks against; today every caller uses 0
	switch {
	case bad(r.Min) || bad(r.Max):
		v.addf(path, "min and max must be finite numbers, got %v and %v", r.Min, r.Max)
	case r.Min < lo:
		v.addf(path+".min", "must be >= %v, got %v", lo, r.Min)
	case r.Max < r.Min:
		v.addf(path+".max", "must be >= min (%v), got %v", r.Min, r.Max)
	}
}

// irng checks an IntRange within [1, hi]: every counted range needs at least one.
func (v *validator) irng(path string, r IntRange, hi int) {
	switch {
	case r.Min < 1 || r.Min > hi:
		v.addf(path+".min", "must be within [1, %d], got %d", hi, r.Min)
	case r.Max < r.Min || r.Max > hi:
		v.addf(path+".max", "must be within [min, %d], got %d", hi, r.Max)
	}
}

func (v *validator) schedule(path string, s Schedule) {
	v.shares(path, false, share{"max_share", s.MaxShare})
	if bad(s.MaxWaitMinutes) || s.MaxWaitMinutes <= 0 {
		v.addf(path+".max_wait_minutes", "must be a number > 0, got %v", s.MaxWaitMinutes)
	}
	if !contains(CountModels, s.Counts) {
		v.addf(path+".counts", "%q is not one of %s", s.Counts, strings.Join(CountModels, ", "))
	}
}

// teams checks a list of team names: not empty, each a team some active person is in.
func (v *validator) teams(path string, teams []string) {
	if len(teams) == 0 {
		v.addf(path, "needs at least one team")
		return
	}
	for i, t := range teams {
		if !v.hasActive(func(p Person) bool { return p.Team == t }) {
			v.addf(fmt.Sprintf("%s[%d]", path, i), "no active person is in team %q", t)
		}
	}
}

// mix checks a weighted call list against the catalog registered for path.
// gcloudCommandRe is a gcloud command as gcloud writes it into its user agent: gcloud, then the command groups
// and the command, dot-separated.
var ghBusinessRe = regexp.MustCompile(`^[A-Za-z0-9](-?[A-Za-z0-9])*$`)

var gcloudCommandRe = regexp.MustCompile(`^gcloud(\.[a-z][a-z0-9-]*)+$`)

// gcloudCommands checks the method-to-command table: well-formed commands, each method once, and, when the gcp
// source has registered the methods a person may call from gcloud, every one of them present and nothing else.
func (v *validator) gcloudCommands(path string, cs []GCloudCommand) {
	known := catalog(path)
	seen := map[string]bool{}
	for i, x := range cs {
		p := fmt.Sprintf("%s[%d]", path, i)
		if !gcloudCommandRe.MatchString(x.Command) {
			v.addf(p+".command", "%q is not a gcloud command (gcloud.<group>...<command>, lowercase, dot-separated)", x.Command)
		}
		if seen[x.Method] {
			v.addf(p+".method", "duplicate %q", x.Method)
		}
		seen[x.Method] = true
		if len(known) > 0 && !contains(known, x.Method) {
			v.addf(p+".method", "%q is not a method the gcp source lets a person call from gcloud", x.Method)
		}
	}
	for _, m := range known {
		if !seen[m] {
			v.addf(path, "no command for method %q, which people call from gcloud", m)
		}
	}
}

func (v *validator) mix(path string, ws []Weighted) {
	known := catalog(path)
	sum := 0.0
	seen := map[string]bool{}
	for i, w := range ws {
		p := fmt.Sprintf("%s[%d]", path, i)
		if bad(w.Weight) || w.Weight < 0 {
			v.addf(p+".weight", "must be a number >= 0, got %v", w.Weight)
			continue
		}
		sum += w.Weight
		if seen[w.Call] {
			v.addf(p+".call", "duplicate %q", w.Call)
		}
		seen[w.Call] = true
		if len(known) > 0 && !contains(known, w.Call) {
			msg := fmt.Sprintf("%q is not a call the source knows", w.Call)
			if s := Suggest(w.Call, known); s != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", s)
			} else {
				sorted := append([]string(nil), known...)
				sort.Strings(sorted)
				msg += "; known: " + strings.Join(sorted, ", ")
			}
			v.addf(p+".call", "%s", msg)
		}
	}
	if !(sum > 0) {
		v.addf(path, "needs at least one weight above 0")
	}
}

// captured checks the captured calls of the read mix: known calls, each once and not also in reads (one call, one
// weight), a weight >= 0 and a known caller.
func (v *validator) captured(path string, cs []AWSCaptured, reads []Weighted) {
	known := catalog(path)
	seen := map[string]bool{}
	inReads := map[string]bool{}
	for _, r := range reads {
		inReads[r.Call] = true
	}
	for i, x := range cs {
		p := fmt.Sprintf("%s[%d]", path, i)
		if bad(x.Weight) || x.Weight < 0 {
			v.addf(p+".weight", "must be a number >= 0, got %v", x.Weight)
		}
		if seen[x.Call] {
			v.addf(p+".call", "duplicate %q", x.Call)
		}
		seen[x.Call] = true
		if inReads[x.Call] {
			v.addf(p+".call", "%q is also in aws.baseline.reads; give it one weight, in one of the two", x.Call)
		}
		if len(known) > 0 && !contains(known, x.Call) {
			msg := fmt.Sprintf("%q is not a captured read-only call (simple-events calls --source aws lists them)", x.Call)
			if s := Suggest(x.Call, known); s != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", s)
			}
			v.addf(p+".call", "%s", msg)
		}
		if !contains(AWSCapturedCallers, x.Caller) {
			v.addf(p+".caller", "must be one of %s, got %q", strings.Join(AWSCapturedCallers, ", "), x.Caller)
		}
	}
}

// PostureStepsCatalog is the catalog path under which the aws source registers every captured form of the calls
// aws.events.posture_writes may name: one entry per form, the call and then its request's path=value literals,
// separated by NUL bytes.
const PostureStepsCatalog = "aws.events.posture_writes.steps"

// postureWrites checks the posture writes: known calls, a weight >= 0 with one above 0, well-formed where
// conditions that some captured form of the call meets, and no call and where given twice.
func (v *validator) postureWrites(path string, ws []AWSPostureWrite) {
	known, forms := catalog("aws.events.posture_writes"), catalog(PostureStepsCatalog)
	if len(ws) == 0 {
		v.addf(path, "needs at least one call")
		return
	}
	seen := map[string]bool{}
	positive := false
	for i, x := range ws {
		p := fmt.Sprintf("%s[%d]", path, i)
		if bad(x.Weight) || x.Weight < 0 {
			v.addf(p+".weight", "must be a number >= 0, got %v", x.Weight)
		} else if x.Weight > 0 {
			positive = true
		}
		key := x.Call + "\x00" + strings.Join(x.Where, "\x00")
		if seen[key] {
			v.addf(p, "duplicate %q with the same where", x.Call)
		}
		seen[key] = true
		if len(known) > 0 && !contains(known, x.Call) {
			msg := fmt.Sprintf("%q is not a captured successful write of a CI caller", x.Call)
			if s := Suggest(x.Call, known); s != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", s)
			}
			v.addf(p+".call", "%s", msg)
			continue
		}
		for j, w := range x.Where {
			if k, _, ok := strings.Cut(w, "="); !ok || k == "" {
				v.addf(fmt.Sprintf("%s.where[%d]", p, j), "must be path=value, got %q", w)
			}
		}
		if len(forms) > 0 && len(x.Where) > 0 && !postureFormMet(forms, x.Call, x.Where) {
			v.addf(p+".where", "no captured %s meets %s", x.Call, strings.Join(x.Where, ", "))
		}
	}
	if !positive {
		v.addf(path, "needs at least one weight above 0")
	}
}

// postureFormMet says whether one of the captured forms of call (PostureStepsCatalog entries) meets every where.
func postureFormMet(forms []string, call string, where []string) bool {
	for _, f := range forms {
		parts := strings.Split(f, "\x00")
		if parts[0] != call {
			continue
		}
		met := true
		for _, w := range where {
			if !contains(parts[1:], w) {
				met = false
				break
			}
		}
		if met {
			return true
		}
	}
	return false
}

func (v *validator) deploy(path string, d Deploy, kinds []string) {
	v.rate(path, d.Rate)
	v.irng(path+".resources", d.Resources, 50)
	if d.FirstCallSeconds != nil {
		v.rng(path+".first_call_seconds", *d.FirstCallSeconds, 0)
	}
	v.rng(path+".gap_seconds", d.GapSeconds, 0)
	v.kinds(path+".resource_kinds", d.ResourceKinds, kinds)
}

func (v *validator) handChange(path string, h HandChange, kinds []string) {
	v.rate(path, h.Rate)
	v.shares(path, false, share{"terraform_managed_share", h.TerraformManaged})
	if h.LookSeconds != nil {
		v.rng(path+".look_seconds", *h.LookSeconds, 0)
	}
	v.kinds(path+".resource_kinds", h.ResourceKinds, kinds)
}

func (v *validator) kinds(path string, got, known []string) {
	v.unique(path, got, func(s string) string { return s })
	for i, k := range got {
		if !contains(known, k) {
			v.addf(fmt.Sprintf("%s[%d]", path, i), "%q is not one of %s", k, strings.Join(known, ", "))
		}
	}
}

func (v *validator) mistyped(path string, m MistypedPassword) {
	v.rate(path, m.Rate)
	v.irng(path+".failures", m.Failures, 20)
	v.rng(path+".gap_seconds", m.GapSeconds, 0)
}

// AWSChangeKinds are the Terraform kinds an AWS deploy or hand change can write.
var AWSChangeKinds = []string{"aws_s3_bucket", "aws_security_group", "aws_iam_role", "aws_lambda_function", "aws_ssm_parameter", "aws_instance"}

// GCPChangeKinds are the Terraform kinds a GCP deploy or hand change can write.
var GCPChangeKinds = []string{"google_storage_bucket", "google_compute_firewall", "google_compute_instance", "google_service_account", "google_logging_project_sink",
	"google_compute_network", "google_compute_subnetwork",
	"google_container_cluster", "google_container_node_pool", "google_sql_database_instance"}

func (v *validator) owner(path string, o NetworkOwner) {
	if o.ASNs < 1 || o.ASNs > 16 {
		v.addf(path+".asns", "must be within [1, 16], got %d", o.ASNs)
	}
	if o.ASN < 1 || o.ASN > 4294967295-o.ASNs {
		v.addf(path+".asn", "must be an AS number, got %d", o.ASN)
	} else {
		v.synthetic(path+".asn", o.ASN >= 64496 && o.ASN+o.ASNs-1 <= 64511,
			"%d to %d is outside the RFC 5398 documentation range 64496 to 64511", o.ASN, o.ASN+o.ASNs-1)
	}
	if strings.TrimSpace(o.Org) == "" {
		v.addf(path+".org", "must not be empty")
	}
	if !hostRe.MatchString(o.Domain) {
		v.addf(path+".domain", "%q is not a domain name", o.Domain)
	} else {
		v.synthetic(path+".domain", SyntheticDomain(o.Domain), "%q is not a reserved example domain", o.Domain)
	}
}

func (v *validator) validateTraffic() {
	c := v.c
	sum := 0.0
	for _, w := range []share{{"aws", c.Mix.AWS}, {"gcp", c.Mix.GCP}, {"okta", c.Mix.Okta}, {"github", c.Mix.GitHub},
		{"workspace", c.Mix.Workspace}} {
		if bad(w.v) || w.v < 0 {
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
	if bad(d.OutageMinutes) || d.OutageMinutes <= 0 {
		v.addf("delivery.outage_minutes", "must be > 0, got %v", d.OutageMinutes)
	}
	if b := d.Bucket; b != nil {
		if bad(b.LagMinSeconds) || b.LagMinSeconds < 0 || bad(b.LagMaxSeconds) || b.LagMaxSeconds < b.LagMinSeconds {
			v.addf("delivery.bucket", "needs lag_min_seconds >= 0 and lag_max_seconds >= lag_min_seconds, got %v and %v", b.LagMinSeconds, b.LagMaxSeconds)
		}
		v.shares("delivery.bucket", false, share{"disorder", b.Disorder})
	}
	for _, f := range []struct {
		key string
		n   int
	}{{"ips_per_person", c.Identities.PersonIPs}, {"ips_per_iam_user", c.Identities.IAMUserIPs}, {"vpn_egress_ips", c.Identities.VPNEgressIPs}} {
		if f.n < 1 || f.n > 16 {
			v.addf("identities."+f.key, "must be within [1, 16], got %d", f.n)
		}
	}
	id := c.Identities
	v.shares("identities", false, share{"vpn_days", id.VPNDays}, share{"proxy_isp_days", id.ProxyISPDays})
	if id.VPNDays >= 0 && id.ProxyISPDays >= 0 && id.VPNDays+id.ProxyISPDays > 1 {
		v.addf("identities", "vpn_days + proxy_isp_days must be at most 1, got %.4g", id.VPNDays+id.ProxyISPDays)
	}
	if lc := id.Lifecycle; lc != nil {
		v.lifecycle(lc)
	}
	tr := id.Travel
	v.rates("identities.travel", share{"trips_per_week", tr.TripsPerWeek}, share{"min_gap_hours", tr.MinGapHours})
	v.rng("identities.travel.stay_days", tr.StayDays, 0)
	if tr.StayDays.Min <= 0 && !bad(tr.StayDays.Min) {
		v.addf("identities.travel.stay_days.min", "must be > 0, got %v", tr.StayDays.Min)
	}
	if tr.StayDays.Max >= 7 {
		v.addf("identities.travel.stay_days.max", "must be below 7: a trip lies inside one week, got %v", tr.StayDays.Max)
	}
	if bad(tr.MaxSpeedKmh) || tr.MaxSpeedKmh <= 0 {
		v.addf("identities.travel.max_speed_kmh", "must be a number > 0, got %v", tr.MaxSpeedKmh)
	}
	o := c.NetworkOwners
	for _, x := range []struct {
		key string
		o   NetworkOwner
	}{{"people", o.People}, {"vpn", o.VPN}, {"carrier", o.Carrier}, {"hotels", o.Hotels}, {"far_away", o.FarAway}, {"unfamiliar", o.Unfamiliar}} {
		v.owner("network_owners."+x.key, x.o)
	}
	at := c.Attackers
	for _, x := range []struct {
		key string
		w   NetworkWeights
	}{{"sign_in_networks", at.SignInNetworks}, {"mfa_enrol_networks", at.MFAEnrolNetworks}} {
		var s []share
		for i, w := range x.w.List() {
			s = append(s, share{NetworkNames[i], w})
		}
		v.weights("attackers."+x.key, s...)
	}
	if a := c.AWS; a != nil {
		v.validateAWSTraffic(a)
	}
	if g := c.GCP; g != nil {
		b := g.Baseline
		p := "gcp.baseline"
		v.shares(p, false, share{"prod_share", b.ProdShare}, share{"permission_denied", b.PermissionDenied})
		v.shares(p+".readers", true, share{"service_agents", b.Readers.ServiceAgents}, share{"people", b.Readers.People},
			share{"ci", b.Readers.CI})
		v.mix(p+".reads", b.Reads)
		v.rng(p+".receive_lag_seconds", b.ReceiveLagSeconds, 0)
		v.schedule("gcp.schedule", g.Schedule)
		v.deploy("gcp.events.deploy", g.Events.Deploy, GCPChangeKinds)
		v.handChange("gcp.events.hand_change", g.Events.HandChange, GCPChangeKinds)
		l := g.Lookalikes
		lp := "gcp.lookalikes."
		v.rate(lp+"internal_firewall", l.InternalFirewall.Rate)
		v.rate(lp+"debug_sink", l.DebugSink.Rate)
		v.rng(lp+"debug_sink.keep_minutes", l.DebugSink.KeepMinutes, 0)
		v.rate(lp+"sa_key_rotation", l.SAKeyRotation.Rate)
		v.rng(lp+"sa_key_rotation.gap_seconds", l.SAKeyRotation.GapSeconds, 0)
		if !saNameRe.MatchString(l.SAKeyRotation.Rotator) {
			v.addf(lp+"sa_key_rotation.rotator", "%q is not a service account name (6 to 30 lowercase letters, digits and dashes)", l.SAKeyRotation.Rotator)
		}
		found := false
		for _, r := range g.Resources {
			for _, sa := range r.ServiceAccounts {
				found = found || (r.Project == "prod" && sa.Name == l.SAKeyRotation.ServiceAccount)
			}
		}
		if !found {
			v.addf(lp+"sa_key_rotation.service_account", "%q is not a service_accounts entry of the prod project", l.SAKeyRotation.ServiceAccount)
		}
		if l.SAKeyRotation.Rotator == l.SAKeyRotation.ServiceAccount {
			v.addf(lp+"sa_key_rotation.rotator", "must differ from service_account: the job rotates another account's key")
		}
		v.rate(lp+"bucket_group_grant", l.BucketGroupGrant.Rate)
		v.gcloudCommands("gcp.gcloud_commands", g.GCloudCommands)
		v.gcpSecretManager(g)
		v.validateGKE(g)
		v.validateGCPAuditStreams(g)
		v.gcpServerless(g) // Cloud Run and Cloud Functions (gcp_serverless.go)
		v.gcpBigQuery(g)   // BigQuery (gcp_bigquery.go)
		v.gcpKMS(g)
	}
	if ok := c.Okta; ok != nil {
		b := ok.Baseline
		e := b.Events
		v.shares("okta.baseline", false, share{"mfa_challenge", b.MFAChallenge}, share{"refresh_tokens", b.RefreshTokens})
		v.shares("okta.baseline.events", true, share{"sign_ins", e.SignIns}, share{"failed_sign_ins", e.FailedSignIns},
			share{"outside_failed_sign_ins", e.OutsideFailed}, share{"app_sso", e.AppSSO}, share{"oauth_tokens", e.OAuthTokens}, share{"policy_evaluations", e.PolicyEvaluations},
			share{"sign_outs", e.SignOuts})
		var nw []share
		for i, w := range b.OutsideNetworks.List() {
			nw = append(nw, share{NetworkNames[i], w})
		}
		v.weights("okta.baseline.outside_networks", nw...)
		if b.MFA != nil {
			v.oktaMFA("okta.baseline.mfa", *b.MFA)
		}
		if sc := ok.Scenarios; sc != nil {
			v.oktaMFAFatigue("okta.scenarios.mfa_fatigue", sc.MFAFatigue)
		}
		v.schedule("okta.schedule", ok.Schedule)
		v.teams("okta.admin_teams", ok.AdminTeams)
		l := ok.Lookalikes
		v.rate("okta.lookalikes.helpdesk_mfa_reset", l.HelpdeskMFAReset.Rate)
		v.rng("okta.lookalikes.helpdesk_mfa_reset.enrol_after_seconds", l.HelpdeskMFAReset.EnrolAfterSeconds, 0)
		v.rng("okta.lookalikes.helpdesk_mfa_reset.sign_in_after_seconds", l.HelpdeskMFAReset.SignInAfterSeconds, 0)
		v.mistyped("okta.lookalikes.mistyped_password", l.MistypedPassword)
		v.rate("okta.lookalikes.temporary_admin_grant", l.TemporaryAdmin.Rate)
		v.rng("okta.lookalikes.temporary_admin_grant.revoke_after_hours", l.TemporaryAdmin.RevokeAfterHours, 0)
		ta := l.TestAccounts
		v.rate("okta.lookalikes.test_account_cleanup", ta.Rate)
		if !handleRe.MatchString(ta.LoginPrefix) {
			v.addf("okta.lookalikes.test_account_cleanup.login_prefix", "%q is not the start of a handle", ta.LoginPrefix)
		} else if v.hasAny(func(p Person) bool { return strings.HasPrefix(p.Handle, ta.LoginPrefix) }) {
			v.addf("okta.lookalikes.test_account_cleanup.login_prefix", "%q starts a configured person's handle: test accounts must not look like people", ta.LoginPrefix)
		}
		if strings.TrimSpace(ta.App) == "" {
			v.addf("okta.lookalikes.test_account_cleanup.app", "must not be empty")
		}
	}
	if g := c.GitHub; g != nil {
		b := g.Baseline
		a, x := b.Actors, b.Actions
		v.shares("github.baseline", false, share{"workflow_failures", b.WorkflowFailures}, share{"workflow_pull_requests", b.WorkflowPRs})
		cr := b.Credentials
		v.shares("github.baseline.credentials", true, share{"web_ui", cr.WebUI}, share{"classic_pat", cr.ClassicPAT},
			share{"fine_grained_pat", cr.FineGrainedPAT})
		v.shares("github.baseline.actors", true, share{"people", a.People}, share{"ci", a.CI})
		v.shares("github.baseline.actions", true, share{"pull_request_create", x.PullRequestCreate},
			share{"pull_request_merge", x.PullRequestMerge}, share{"pull_request_close", x.PullRequestClose},
			share{"reviews", x.Reviews})
		v.schedule("github.schedule", g.Schedule)
		v.teams("github.owner_teams", g.OwnerTeams)
		if b := g.Business; b != nil {
			if !ghBusinessRe.MatchString(b.Name) {
				v.addf("github.business.name", "%q is not an enterprise slug (letters, digits and dashes)", b.Name)
			}
			if b.ID <= 0 {
				v.addf("github.business.id", "must be > 0, got %d", b.ID)
			}
		}
		e := g.Events
		p := "github.events."
		v.rate(p+"org_invite_member", e.OrgInviteMember.Rate)
		v.rng(p+"org_invite_member.accept_hours", e.OrgInviteMember.AcceptHours, 0)
		v.rate(p+"team_add_member", e.TeamAddMember.Rate)
		v.rate(p+"team_remove_member", e.TeamRemoveMember.Rate)
		v.rate(p+"repo_add_member", e.RepoAddMember.Rate)
		v.rate(p+"repo_create", e.RepoCreate.Rate)
		v.rate(p+"repo_add_topic", e.RepoAddTopic.Rate)
		v.rate(p+"repo_remove_topic", e.RepoRemoveTopic.Rate)
		v.rate(p+"token_request", e.TokenRequest.Rate)
		v.rng(p+"token_request.approve_minutes", e.TokenRequest.ApproveMinutes, 0)
		bp := e.BranchProtectionUpdate
		v.rate(p+"branch_protection_update", bp.Rate)
		if bp.Settings.Min < 1 || bp.Settings.Max < bp.Settings.Min || bp.Settings.Max > len(BranchSettingNames) {
			v.addf(p+"branch_protection_update.settings", "must satisfy 1 <= min <= max <= %d, got [%d, %d]", len(BranchSettingNames), bp.Settings.Min, bp.Settings.Max)
		}
		var bw []share
		for i, x := range bp.Weights.List() {
			bw = append(bw, share{BranchSettingNames[i], x})
		}
		v.weights(p+"branch_protection_update.weights", bw...)
		f := g.FanOut
		if f.RepoCreateMergeSettings < 0 || f.RepoCreateMergeSettings > 10 {
			v.addf("github.fan_out.repo_create_merge_settings", "must be in [0, 10], got %d", f.RepoCreateMergeSettings)
		}
		v.rng("github.fan_out.gap_seconds", f.GapSeconds, 0)
		l := g.Lookalikes
		v.rate("github.lookalikes.internal_oauth_app", l.InternalOAuthApp.Rate)
		v.rate("github.lookalikes.release_branch_unprotect", l.ReleaseBranchUnprotect.Rate)
		v.rate("github.lookalikes.archived_repo_delete", l.ArchivedRepoDelete.Rate)
	}
	if w := c.Workspace; w != nil {
		lt := w.Baseline.LoginTypes
		v.shares("workspace.baseline.login_types", true, share{"google_password", lt.GooglePassword}, share{"reauth", lt.Reauth})
		v.shares("workspace.baseline", false, share{"flagged_reauth", w.Baseline.FlaggedReauth})
		ts := w.Baseline.TwoStep
		v.shares("workspace.baseline.two_step", false, share{"enrolled", ts.Enrolled})
		var ms []share
		for i, x := range ts.Methods.List() {
			ms = append(ms, share{TwoStepMethodNames[i], x})
		}
		v.weights("workspace.baseline.two_step.methods", ms...)
		v.schedule("workspace.schedule", w.Schedule)
		v.teams("workspace.admin_teams", w.AdminTeams)
		ad := w.Events.Admin
		v.rate("workspace.events.admin.change_application_setting", ad.ChangeApplicationSetting.Rate)
		v.rate("workspace.events.admin.rename_user", ad.RenameUser.Rate)
		v.rate("workspace.events.admin.create_group", ad.CreateGroup.Rate)
		v.mistyped("workspace.lookalikes.mistyped_password", w.Lookalikes.MistypedPassword)
	}
}

func (v *validator) validateAWSTraffic(a *AWS) {
	b := a.Baseline
	p := "aws.baseline"
	v.shares(p, false, share{"prod_share", b.ProdShare}, share{"errors.share", b.Errors.Share})
	v.awsErrors(a)
	v.userAgents(a.UserAgents)
	if math.IsNaN(b.SessionHours) || b.SessionHours < 1 || b.SessionHours > 12 {
		v.addf(p+".session_hours", "must be within [1, 12] (the session lengths IAM Identity Center allows), got %v", b.SessionHours)
	}
	e := b.Events
	v.shares(p+".events", true, share{"reads", e.Reads}, share{"console_logins", e.ConsoleLogins}, share{"eks", e.EKS})
	v.awsEKS(a)
	r := b.Readers
	v.shares(p+".readers", true, share{"services", r.Services}, share{"people", r.People}, share{"ci", r.CI},
		share{"iam_users", r.IAMUsers}, share{"service_calls", r.ServiceCalls}, share{"on_behalf", r.OnBehalf},
		share{"cross_account", r.CrossAccount}, share{"service_events", r.ServiceEvents},
		share{"s3_user_on_behalf", r.S3UserOnBehalf}, share{"s3_role_on_behalf", r.S3RoleOnBehalf})
	sc := b.ServiceCalls
	v.weights(p+".service_calls", share{"assume_role", sc.AssumeRole}, share{"get_bucket_acl", sc.GetBucketAcl},
		share{"generate_data_key", sc.GenerateDataKey})
	s := b.Services
	v.weights(p+".services", share{"lambda", s.Lambda}, share{"ecs_task", s.ECSTask}, share{"autoscaling", s.AutoScaling},
		share{"cloudformation", s.CloudFormation}, share{"config", s.Config})
	sets := permSetNames(a.SSOPermissionSets)
	ps := b.PermissionSet
	if len(ps.Reads) == 0 {
		v.addf(p+".permission_sets.reads", "needs at least one permission set")
	}
	for i, n := range ps.Reads {
		if !contains(sets, n) {
			v.addf(fmt.Sprintf("%s.permission_sets.reads[%d]", p, i), "%q is not in aws.sso_permission_sets", n)
		}
	}
	for _, x := range []struct{ key, n string }{{"console", ps.Console}, {"changes", ps.Changes}} {
		if !contains(sets, x.n) {
			v.addf(p+".permission_sets."+x.key, "%q is not in aws.sso_permission_sets", x.n)
		}
	}
	for _, x := range []struct{ key, role string }{{"lambda_role", b.Workloads.LambdaRole}, {"ecs_task_role", b.Workloads.ECSTaskRole}} {
		for _, set := range a.Resources {
			found := false
			for _, rr := range set.IAMRoles {
				found = found || rr.Name == x.role
			}
			if !found {
				v.addf(p+".workloads."+x.key, "%q is not an iam_roles entry of the %s account", x.role, set.Account)
			}
		}
	}
	for _, set := range a.Resources {
		found := false
		for _, rr := range set.S3Buckets {
			found = found || rr.Terraform == b.TrailBucket
		}
		if !found {
			v.addf(p+".trail_bucket", "%q is not the terraform name of an s3_buckets entry of the %s account", b.TrailBucket, set.Account)
		}
		if set.Account != "prod" {
			continue
		}
		found = false
		for _, rr := range set.IAMRoles {
			found = found || rr.Name == b.CrossAccountRole
		}
		if !found {
			v.addf(p+".cross_account_role", "%q is not an iam_roles entry of the prod account", b.CrossAccountRole)
		}
	}
	if b.Workloads.ECSTasks < 1 || b.Workloads.ECSTasks > 64 {
		v.addf(p+".workloads.ecs_tasks", "must be within [1, 64], got %d", b.Workloads.ECSTasks)
	}
	if h := b.Workloads.CredentialHours; bad(h) || h < 1 || h > 12 {
		v.addf(p+".workloads.credential_hours", "must be within [1, 12], got %v", h)
	}
	if m := b.S3OnBehalf.Minutes(); bad(m) || m < 15 || m > 2160 {
		v.addf(p+".s3_on_behalf.session_minutes", "must be within [15, 2160] (the session lengths STS allows for GetSessionToken), got %v", m)
	}
	if n := b.S3OnBehalf.Count(); n < 1 || n > 10000 {
		v.addf(p+".s3_on_behalf.sessions", "must be within [1, 10000], got %d", n)
	}
	for i, k := range b.S3OnBehalf.Keys() {
		if rest := s3KeyRest(k); strings.TrimSpace(k) == "" || strings.ContainsAny(rest, "{}") {
			v.addf(fmt.Sprintf("%s.s3_on_behalf.object_keys[%d]", p, i), "must be a non-empty key whose only placeholders are %s, got %q",
				strings.Join(S3ObjectKeyPlaceholders, ", "), k)
		}
	}
	v.mix(p+".reads", b.Reads)
	v.captured(p+".captured", b.Captured, b.Reads)
	v.schedule("aws.schedule", a.Schedule)
	ev := a.Events
	v.deploy("aws.events.deploy", ev.Deploy, AWSChangeKinds)
	if ev.Deploy.FirstCallSeconds == nil {
		v.addf("aws.events.deploy", "missing required key \"first_call_seconds\"")
	}
	if m := ev.Deploy.SessionMinutes; bad(m) || m < 15 || m > 720 {
		v.addf("aws.events.deploy.session_minutes", "must be within [15, 720] (the session lengths STS allows for a role), got %v", m)
	}
	if n := ev.Deploy.InFlightAtStart; n < 0 || n > 10 {
		v.addf("aws.events.deploy.in_flight_at_start", "must be within [0, 10], got %d", n)
	}
	v.handChange("aws.events.hand_change", ev.HandChange, AWSChangeKinds)
	if ev.HandChange.LookSeconds == nil {
		v.addf("aws.events.hand_change", "missing required key \"look_seconds\"")
	}
	v.rate("aws.events.scale_out", ev.ScaleOut.Rate)
	if ev.APIRun != nil {
		v.rate("aws.events.api_run", ev.APIRun.Rate)
		if ev.APIRunOnce {
			v.addf("aws.events.api_run_once", "replays every captured and documented synthetic run once; leave aws.events.api_run out, its drawn runs would repeat calls")
		}
	}
	if ev.ConsoleLogin != nil {
		v.rate("aws.events.console_login", ev.ConsoleLogin.Rate)
	}
	if ev.ServiceEvent != nil {
		v.rate("aws.events.service_event", ev.ServiceEvent.Rate)
	}
	if ev.StartExecution != nil {
		v.rate("aws.events.start_execution", ev.StartExecution.Rate)
	}
	if ev.ReusedAccessKey != nil {
		v.rate("aws.events.reused_access_key", ev.ReusedAccessKey.Rate)
	}
	if sw := ev.SteadyWrites; sw != nil {
		if sw.CreateLogStream != nil {
			v.rate("aws.events.steady_writes.create_log_stream", sw.CreateLogStream.Rate)
		}
		if d := sw.DeleteLogStream; d != nil {
			v.rate("aws.events.steady_writes.delete_log_stream", d.Rate)
			v.rng("aws.events.steady_writes.delete_log_stream.age_days", d.AgeDays, 0)
		}
		if k := sw.SSHPublicKey; k != nil {
			v.rate("aws.events.steady_writes.ssh_public_key", k.Rate)
			v.shares("aws.events.steady_writes.ssh_public_key", false, share{"console_share", k.ConsoleShare})
		}
	}
	if pw := ev.PostureWrites; pw != nil {
		v.rate("aws.events.posture_writes", pw.Rate)
		v.postureWrites("aws.events.posture_writes.calls", pw.Calls)
	}
	if n := ev.MachineNoise; n != nil {
		if h := n.SSMHeartbeat; h != nil {
			v.rate("aws.events.machine_noise.ssm_heartbeat", h.Rate)
			v.instanceRole("aws.events.machine_noise.ssm_heartbeat.instance_role", h.InstanceRole, a)
		}
		if n.ECRPush != nil {
			v.rate("aws.events.machine_noise.ecr_push", n.ECRPush.Rate)
		}
		if n.StatesTask != nil {
			v.rate("aws.events.machine_noise.states_task", n.StatesTask.Rate)
			w := n.StatesTask.Weights()
			v.weights("aws.events.machine_noise.states_task", share{"heartbeat", w[0]}, share{"success", w[1]}, share{"failure", w[2]})
		}
		for _, x := range []struct {
			key string
			h   *SSMHeartbeat
		}{{"ssm_association", n.SSMAssociation}, {"ssm_inventory", n.SSMInventory}, {"ssm_compliance", n.SSMCompliance}, {"ssm_patch_snapshot", n.SSMPatchSnapshot}} {
			if x.h != nil {
				v.rate("aws.events.machine_noise."+x.key, x.h.Rate)
				v.instanceRole("aws.events.machine_noise."+x.key+".instance_role", x.h.InstanceRole, a)
			}
		}
		for _, x := range []struct {
			key string
			p   *Planned
		}{{"ssm_command", n.SSMCommand}, {"kms_create_grant", n.KMSCreateGrant}, {"kms_retire_grant", n.KMSRetireGrant}, {"config_evaluations", n.ConfigEvaluations}} {
			if x.p != nil {
				v.rate("aws.events.machine_noise."+x.key, x.p.Rate)
			}
		}
	}
	w := a.Writes
	v.weights("aws.writes.s3_bucket", share{"versioning", w.S3Bucket.Versioning}, share{"lifecycle", w.S3Bucket.Lifecycle}, share{"tagging", w.S3Bucket.Tagging})
	v.weights("aws.writes.security_group", share{"authorize", w.SecurityGroup.Authorize}, share{"revoke", w.SecurityGroup.Revoke})
	v.weights("aws.writes.iam_role", share{"attach_policy", w.IAMRole.AttachPolicy}, share{"detach_policy", w.IAMRole.DetachPolicy}, share{"inline_policy", w.IAMRole.InlinePolicy})
	v.weights("aws.writes.lambda_function", share{"code", w.Lambda.Code}, share{"memory", w.Lambda.Memory}, share{"timeout", w.Lambda.Timeout})
	v.weights("aws.writes.instance", share{"tags", w.Instance.Tags}, share{"instance_type", w.Instance.InstanceType})
	for _, x := range []struct {
		key string
		s   Sequence
	}{{"test_trail", a.Lookalikes.TestTrail}, {"bucket_policy_update", a.Lookalikes.BucketPolicyUpdate}, {"root_account_check", a.Lookalikes.RootCheck}} {
		v.rate("aws.lookalikes."+x.key, x.s.Rate)
		v.rng("aws.lookalikes."+x.key+".gap_seconds", x.s.GapSeconds, 0)
	}
	v.rate("aws.lookalikes.log_delivery_acl", a.Lookalikes.LogDeliveryACL.Rate)
	if sc := a.Scenarios; sc != nil {
		r, rp := sc.RevokedKeyUsed, "aws.scenarios.revoked_key_used"
		v.rng(rp+".backup_after_seconds", r.BackupAfterSeconds, 0)
		v.rng(rp+".disable_after_seconds", r.DisableAfterSeconds, 0)
		v.rng(rp+".dead_after_seconds", r.DeadAfterSeconds, 60)
		v.irng(rp+".attempts", r.Attempts, 20)
		v.rng(rp+".retry_seconds", r.RetrySeconds, 0)
		v.rng(rp+".pivot_after_seconds", r.PivotAfterSeconds, 0)
		v.rng(rp+".pivot_gap_seconds", r.PivotGapSeconds, 0)
		if g := sc.GitLabOIDCDeploy; g != nil {
			v.gitlabOIDCDeploy("aws.scenarios.ci_gitlab_oidc_deploy", *g)
		}
		if p := sc.PostureDrift; p != nil {
			v.postureDrift("aws.scenarios.posture_drift", *p)
		}
	}
	l := a.Lookalikes.ServiceIAMUser
	lp := "aws.lookalikes.service_iam_user"
	v.rate(lp, l.Rate)
	v.rng(lp+".gap_seconds", l.GapSeconds, 0)
	if len(l.Teams) == 0 {
		v.addf(lp+".teams", "needs at least one team")
	}
	if !contains(sets, l.PermissionSet) {
		v.addf(lp+".permission_set", "%q is not in aws.sso_permission_sets", l.PermissionSet)
	}
	if len(l.Policies) == 0 {
		v.addf(lp+".policies", "needs at least one policy")
	}
	for i, pol := range l.Policies {
		if !strings.HasPrefix(pol, "arn:aws:iam::") {
			v.addf(fmt.Sprintf("%s.policies[%d]", lp, i), "%q is not an IAM policy ARN", pol)
		}
	}
}

// Bounds of aws.baseline.eks: they keep a world small enough to pick from quickly.
const (
	maxEKSWorkloads  = 5000
	maxEKSNamespaces = 500
	maxEKSPods       = 100
)

// awsEKS checks aws.baseline.eks, and that a share of pod calls has it.
func (v *validator) awsEKS(a *AWS) {
	const p = "aws.baseline.eks"
	e := a.Baseline.EKS
	if e == nil {
		if a.Baseline.Events.EKS > 0 {
			v.addf(p, "is required when events.eks is above 0")
		}
		return
	}
	for _, n := range []struct {
		key       string
		got, most int
	}{{"workloads", e.Workloads, maxEKSWorkloads}, {"namespaces", e.Namespaces, maxEKSNamespaces}, {"pods", e.Pods, maxEKSPods}} {
		if n.got < 1 || n.got > n.most {
			v.addf(p+"."+n.key, "must be within [1, %d], got %d", n.most, n.got)
		}
	}
	v.shares(p, false, share{"run_share", e.RunShare}, share{"write_share", e.WriteShare}, share{"started_before_window", e.StartedBeforeWindow})
	if s := e.RunShare + e.WriteShare; s > 1+shareTolerance {
		v.addf(p, "run_share + write_share must be at most 1, got %.4g", s)
	}
	if m := e.SessionMinutes; bad(m) || m < 15 || m > 720 {
		v.addf(p+".session_minutes", "must be within [15, 720] (the session lengths STS allows for a role), got %v", m)
	}
	if e.WriteShare > 0 && len(e.WriteKinds) == 0 {
		v.addf(p+".write_kinds", "needs at least one kind when write_share is above 0")
	}
	v.hourMultipliers(p, e.HourMultipliers)
	for i, k := range e.WriteKinds {
		if !contains(AWSChangeKinds, k) {
			v.addf(fmt.Sprintf("%s.write_kinds[%d]", p, i), "%q is not one of %s", k, strings.Join(AWSChangeKinds, ", "))
		}
	}
	for _, acct := range a.Accounts {
		if e.RunShare > 0 && !slices.ContainsFunc(a.GenerateResources, func(g AWSGenerated) bool { return g.Account == acct.Env && g.Type == "state_machine" }) {
			v.addf(p+".run_share", "is above 0, so account %s needs state machines (aws.generate_resources type state_machine)", acct.Env)
		}
	}
}

// awsErrors checks aws.baseline.errors.codes and the permission sets' not_granted lists against the read catalog.
func (v *validator) awsErrors(a *AWS) {
	known := catalog("aws.baseline.reads")
	for _, w := range a.Baseline.Reads {
		if !contains(known, w.Call) {
			known = nil // the read mix disagrees with the catalog (reported there): do not repeat it per row here
			break
		}
	}
	if len(known) > 0 { // the captured reads (aws.baseline.captured) fail and are denied as catalog reads are
		known = append(append([]string(nil), known...), catalog("aws.baseline.captured")...)
	}
	services := map[string]bool{}
	for _, k := range known {
		svc, _, _ := strings.Cut(k, ":")
		services[svc] = true
	}
	denied := map[string]bool{} // calls and services with a denied row
	callShares := map[string]float64{}
	p := "aws.baseline.errors.codes"
	for i, e := range a.Baseline.Errors.Codes {
		ep := fmt.Sprintf("%s[%d]", p, i)
		if len(known) > 0 && !services[e.Call] && !contains(known, e.Call) {
			v.addf(ep+".call", "%q is neither a service nor a call of the read catalog or the captured reads", e.Call)
		}
		if strings.TrimSpace(e.Code) == "" || strings.TrimSpace(e.Message) == "" {
			v.addf(ep, "needs a code and a message")
		}
		if bad(e.Weight) || e.Weight < 0 {
			v.addf(ep+".weight", "must be a number >= 0, got %v", e.Weight)
		}
		if e.Share != nil {
			if bad(*e.Share) || *e.Share < 0 || *e.Share > 1 {
				v.addf(ep+".share", "must be within [0, 1], got %v", *e.Share)
			} else if prior, ok := callShares[e.Call]; ok && prior != *e.Share {
				v.addf(ep+".share", "must match other error rows for %q", e.Call)
			} else {
				callShares[e.Call] = *e.Share
			}
		}
		if e.Denied && e.Weight > 0 {
			denied[e.Call] = true
		}
	}
	for i, ps := range a.SSOPermissionSets {
		for j, call := range ps.NotGranted {
			np := fmt.Sprintf("aws.sso_permission_sets[%d].not_granted[%d]", i, j)
			if len(known) > 0 && !contains(known, call) {
				v.addf(np, "%q is not a call of the read catalog (aws.baseline.reads) or the captured reads (aws.baseline.captured)", call)
				continue
			}
			svc, _, _ := strings.Cut(call, ":")
			if !denied[call] && !denied[svc] {
				v.addf(np, "%q needs a denied row for it or its service in %s, the error it fails with", call, p)
			}
		}
	}
}

// userAgents checks aws.user_agents: every string set, one module per service.
func (v *validator) userAgents(u AWSUserAgents) {
	p := "aws.user_agents"
	for _, x := range []struct{ key, s string }{{"cli", u.CLI}, {"sdk_go", u.SDKGo}, {"terraform", u.Terraform}, {"sdk_js", u.SDKJS}, {"console", u.Console}} {
		if strings.TrimSpace(x.s) == "" {
			v.addf(p+"."+x.key, "must not be empty")
		}
	}
	if !strings.HasPrefix(u.SDKJS, "aws-sdk-js/") {
		v.addf(p+".sdk_js", "must start with aws-sdk-js/<version>, got %q", u.SDKJS)
	}
	seen := map[string]bool{}
	for i, m := range u.SDKGoModules {
		mp := fmt.Sprintf("%s.sdk_go_modules[%d]", p, i)
		if seen[m.Service] {
			v.addf(mp+".service", "duplicate %q", m.Service)
		}
		seen[m.Service] = true
		if m.Service == "" || m.API == "" || m.Version == "" {
			v.addf(mp, "needs service, api and version")
		}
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

// ChooseWeighted is Choose over relative weights: u is scaled by their sum. Weights of 0 are never picked.
func ChooseWeighted(u float64, weights ...float64) int {
	total := 0.0
	for _, w := range weights {
		total += w
	}
	u *= total
	acc := 0.0
	last := 0
	for i, w := range weights {
		if w <= 0 {
			continue
		}
		last = i
		acc += w
		if u < acc {
			return i
		}
	}
	return last
}

// ---------------------------------------------------------------- change stories

// ChangeStories shapes the opt-in change stories (change.* scenarios). The values are timing choices, not
// measurements: they only need to put each story's steps in a believable order inside the window.
type ChangeStories struct {
	StepSeconds    Range                `yaml:"step_seconds" req:"1" doc:"Seconds between two steps of one story."`
	GroupRule      ChangeGroupRule      `yaml:"group_rule" req:"1" doc:"change.okta_group_rule: one Okta group rule run adds many people to a group."`
	BucketRecreate ChangeBucketRecreate `yaml:"bucket_recreate" req:"1" doc:"change.s3_bucket_recreated: an S3 bucket is deleted and created again under the same name. change.iam_role_path_recreated reuses its delay for an IAM role."`
	RecycledEmail  ChangeRecycledEmail  `yaml:"recycled_email" req:"1" doc:"change.recycled_email: a leaver's address is given to a new hire."`
	ConnectedLater ChangeConnectedLater `yaml:"connected_later" req:"1" doc:"change.person_connected_later: one person across Workspace, Okta, GitHub and AWS, AWS history starting later."`
}

// ChangeGroupRule shapes change.okta_group_rule.
type ChangeGroupRule struct {
	MaxMembers int   `yaml:"max_members" req:"1" doc:"People one rule run adds, at least 1. When fewer people are active, all of them."`
	SpacingMs  Range `yaml:"spacing_ms" req:"1" doc:"Milliseconds between the per-person membership events of one rule run."`
}

// ChangeBucketRecreate shapes change.s3_bucket_recreated, and the recreate delay of change.iam_role_path_recreated.
type ChangeBucketRecreate struct {
	RecreateAfterMinutes Range `yaml:"recreate_after_minutes" req:"1" doc:"Minutes from DeleteBucket to the second CreateBucket of the same name (and from DeleteRole to the second CreateRole in change.iam_role_path_recreated)."`
}

// ChangeRecycledEmail shapes change.recycled_email.
type ChangeRecycledEmail struct {
	RehireAfterDays Range `yaml:"rehire_after_days" req:"1" doc:"Days from the first owner's deletion to the second owner's creation. Incidents longer than half the window are squeezed to fit it."`
}

// ChangeConnectedLater shapes change.person_connected_later.
type ChangeConnectedLater struct {
	AWSAfterDays Range `yaml:"aws_after_days" req:"1" doc:"Days from the person's Workspace, Okta and GitHub rows to their first AWS row. Incidents longer than half the window are squeezed to fit it."`
}

// Changes returns the change-story settings: the file's, or the built-in default's when the file leaves them out.
func (c *Config) Changes() ChangeStories {
	if c.ChangeStories != nil {
		return *c.ChangeStories
	}
	if d := Default().ChangeStories; d != nil {
		return *d
	}
	return ChangeStories{}
}

func (v *validator) validateChangeStories() {
	s := v.c.ChangeStories
	if s == nil {
		return
	}
	p := "change_stories."
	v.rng(p+"step_seconds", s.StepSeconds, 0)
	if s.GroupRule.MaxMembers < 1 {
		v.addf(p+"group_rule.max_members", "must be >= 1, got %d", s.GroupRule.MaxMembers)
	}
	v.rng(p+"group_rule.spacing_ms", s.GroupRule.SpacingMs, 0)
	v.rng(p+"bucket_recreate.recreate_after_minutes", s.BucketRecreate.RecreateAfterMinutes, 0)
	v.rng(p+"recycled_email.rehire_after_days", s.RecycledEmail.RehireAfterDays, 0)
	v.rng(p+"connected_later.aws_after_days", s.ConnectedLater.AWSAfterDays, 0)
}

// lifecycle checks identities.lifecycle.
func (v *validator) lifecycle(lc *Lifecycle) {
	const p = "identities.lifecycle"
	if bad(lc.LookbackDays) || lc.LookbackDays <= 0 {
		v.addf(p+".lookback_days", "must be a number > 0, got %v", lc.LookbackDays)
	}
	k := lc.Credentials.LongLivedKey
	kp := p + ".credentials.long_lived_key"
	v.rate(kp+".rotate", k.Rotate)
	if u, _ := k.Rotate.Unit(); u == PerWorkday {
		v.addf(kp+".rotate", "per_workday is not supported here: use per_day, per_week or per_month")
	}
	v.rng(kp+".overlap_hours", k.OverlapHours, 0)
	v.rng(kp+".disable_to_delete_days", k.DisableToDeleteDays, 0)
	v.rng(kp+".stale_lag_hours", k.StaleLagHours, 0)
	v.rng(kp+".leftover_cleanup_days", k.LeftoverCleanupDays, 0)
	v.shares(kp, false, share{"left_active_share", k.LeftActiveShare}, share{"stale_caller_share", k.StaleCallerShare})
	op := p + ".offboarding"
	v.rng(op+".deactivation_lag_hours", lc.Offboarding.DeactivationLagHours, 0)
	v.rng(op+".cleanup_delay_hours.aws", lc.Offboarding.CleanupDelayHours.AWS, 0)
	v.shares(op+".missed_share", false, share{"aws", lc.Offboarding.MissedShare.AWS})
}

// ---------------------------------------------------------------- attrplant: CI through a non-GitHub OIDC provider

// GitLabOIDCDeploy shapes the ci_gitlab_oidc_deploy scenario: a GitLab CI pipeline that exchanges its ID token for
// AWS role credentials (AssumeRoleWithWebIdentity against an IAM OIDC provider for the GitLab instance), as in
// GitLab's "Configure OpenID Connect in AWS" guide, then changes resources with the AWS CLI. It is the one CI path
// whose token subject is not GitHub's, so a change-attribution tool sees a web identity it has no GitHub rule for.
type GitLabOIDCDeploy struct {
	Instance      string   `yaml:"instance" req:"1" doc:"Host name of the GitLab instance, such as gitlab.com: the IAM OIDC provider is arn:aws:iam::<account>:oidc-provider/<instance> and the token audience https://<instance>, as in GitLab's AWS guide."`
	ProjectPath   string   `yaml:"project_path" req:"1" doc:"GitLab project path <group>[/<subgroup>...]/<project>, the project_path claim. The token subject is project_path:<project_path>:ref_type:branch:ref:<ref> (GitLab's default sub claim); the label names the pipeline as repo <project_path>@refs/heads/<ref>, high, as for a GitHub token."`
	Ref           string   `yaml:"ref" req:"1" doc:"Branch the pipeline runs on (the ref claim, ref_type branch)."`
	Role          string   `yaml:"role" req:"1" doc:"IAM role in the prod account the pipeline assumes. Its session name is GitLabRunner-<project id>-<pipeline id>, the form GitLab's guide passes to --role-session-name."`
	ResourceKinds []string `yaml:"resource_kinds" req:"1" doc:"Kinds of the prod resources the pipeline changes, from aws.events.deploy's kinds. Only resources outside Terraform state are picked: the pipeline is not the Terraform that manages them, so its writes are not planned in code. An incident whose world has none of them plants only the AssumeRoleWithWebIdentity."`
	Writes        IntRange `yaml:"writes" req:"1" doc:"Writes per pipeline run, 1 to 20."`
	GapSeconds    Range    `yaml:"gap_seconds" req:"1" doc:"Seconds before each write. writes.max times gap_seconds.max must fit in the one-hour session the guide's --duration-seconds 3600 asks for."`
}

// GitLabSessionSeconds is the session length GitLab's AWS guide requests (--duration-seconds 3600).
const GitLabSessionSeconds = 3600

// SessionSeconds is the length of the pipeline's session (GitLabSessionSeconds).
func (GitLabOIDCDeploy) SessionSeconds() float64 { return GitLabSessionSeconds }

// MaxSpan is the longest ci_gitlab_oidc_deploy incident these settings allow, in seconds.
func (g GitLabOIDCDeploy) MaxSpan() float64 { return float64(g.Writes.Max) * g.GapSeconds.Max }

// GitLabDeploySettings returns aws.scenarios.ci_gitlab_oidc_deploy, or the built-in values when the configuration
// leaves it (or aws.scenarios) out.
func (a AWS) GitLabDeploySettings() GitLabOIDCDeploy {
	if a.Scenarios != nil && a.Scenarios.GitLabOIDCDeploy != nil {
		return *a.Scenarios.GitLabOIDCDeploy
	}
	return *defaultAWSScenarios().GitLabOIDCDeploy
}

func (v *validator) gitlabOIDCDeploy(path string, g GitLabOIDCDeploy) {
	if g.Instance == "" || strings.ContainsAny(g.Instance, "/: ") {
		v.addf(path+".instance", "must be a host name such as gitlab.com, got %q", g.Instance)
	}
	if parts := strings.Split(g.ProjectPath, "/"); len(parts) < 2 || slicesContainsEmpty(parts) || strings.ContainsAny(g.ProjectPath, ": ") {
		v.addf(path+".project_path", "must be <group>/<project> without ':' or spaces, got %q", g.ProjectPath)
	}
	if g.Ref == "" || strings.ContainsAny(g.Ref, ": ") {
		v.addf(path+".ref", "must be a branch name without ':' or spaces, got %q", g.Ref)
	}
	if g.Role == "" || strings.ContainsAny(g.Role, "/: ") {
		v.addf(path+".role", "must be an IAM role name, got %q", g.Role)
	}
	if len(g.ResourceKinds) == 0 {
		v.addf(path+".resource_kinds", "needs at least one kind")
	}
	for _, k := range g.ResourceKinds {
		if !contains(AWSChangeKinds, k) {
			v.addf(path+".resource_kinds", "%q is not one of %s", k, strings.Join(AWSChangeKinds, ", "))
		}
	}
	v.irng(path+".writes", g.Writes, 20)
	v.rng(path+".gap_seconds", g.GapSeconds, 0)
	if g.MaxSpan() > GitLabSessionSeconds {
		v.addf(path, "writes.max times gap_seconds.max is %v s, longer than the %d s session", g.MaxSpan(), GitLabSessionSeconds)
	}
}

func slicesContainsEmpty(parts []string) bool {
	for _, p := range parts {
		if p == "" {
			return true
		}
	}
	return false
}

// instanceRole checks that role, an SSM Agent's instance profile role at path, is an iam_roles entry of every
// account with listed instances (generated ones are checked at run time: an account whose roles lack it plans none).
func (v *validator) instanceRole(path, role string, a *AWS) {
	for _, set := range a.Resources {
		found := len(set.Instances) == 0
		for _, rr := range set.IAMRoles {
			found = found || rr.Name == role
		}
		if !found {
			v.addf(path, "%q is not an iam_roles entry of the %s account", role, set.Account)
		}
	}
}
