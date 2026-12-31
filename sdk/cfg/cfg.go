// Package cfg exposes the configuration value types that sources read: the shared shapes (Range, IntRange,
// Rate, Schedule, Planned, Deploy, HandChange, Weighted), the core keys the world is built from, and, for now,
// each source's own section and baseline types. The yaml, req and doc tags on these types feed docs/config.md
// and config.schema.json, so they are part of the contract.
//
// The types are aliases of the configuration loader's types. Loading, validation and the assembled Config stay
// internal. Moving each source's section types into its own folder is the next step (docs/decisions.md).
//
// Experimental: may change before v1.0.
package cfg

import (
	"slices"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// Configuration value types.
type (
	AWS                 = config.AWS
	ChangeStories       = config.ChangeStories
	AWSAccount          = config.AWSAccount
	AWSAccountRes       = config.AWSAccountRes
	AWSBaseline         = config.AWSBaseline
	AWSEKS              = config.AWSEKS
	AWSErrorCode        = config.AWSErrorCode
	AWSErrors           = config.AWSErrors
	AWSEvents           = config.AWSEvents
	AWSEventsPlanned    = config.AWSEventsPlanned
	AWSMachineNoise     = config.AWSMachineNoise
	AWSReusedAccessKey  = config.AWSReusedAccessKey
	PostureDrift        = config.PostureDrift
	AWSScenarios        = config.AWSScenarios
	SSMHeartbeat        = config.SSMHeartbeat
	StatesTask          = config.StatesTask
	AWSGenerated        = config.AWSGenerated
	AWSLookalikes       = config.AWSLookalikes
	AWSPermissionSet    = config.AWSPermissionSet
	AWSReaders          = config.AWSReaders
	AWSS3OnBehalf       = config.AWSS3OnBehalf
	AWSResource         = config.AWSResource
	AWSServices         = config.AWSServices
	AWSUserAgents       = config.AWSUserAgents
	AWSWorkloads        = config.AWSWorkloads
	AWSWrites           = config.AWSWrites
	Attackers           = config.Attackers
	CIRepo              = config.CIRepo
	Company             = config.Company
	Deploy              = config.Deploy
	EC2Writes           = config.EC2Writes
	GCP                 = config.GCP
	GCPBaseline         = config.GCPBaseline
	GCPBucket           = config.GCPBucket
	GCPEventsPlanned    = config.GCPEventsPlanned
	GCloudCommand       = config.GCloudCommand
	GCPLookalikes       = config.GCPLookalikes
	DebugSink           = config.DebugSink
	KeyRotation         = config.KeyRotation
	GCPInstance         = config.GCPInstance
	GCPProject          = config.GCPProject
	HourMultiplier      = config.HourMultiplier
	GCPProjectRes       = config.GCPProjectRes
	GCPReaders          = config.GCPReaders
	GCPResource         = config.GCPResource
	GCPWrites           = config.GCPWrites
	GCPGKE              = config.GCPGKE
	GKECluster          = config.GKECluster
	GKENodePool         = config.GKENodePool
	GKETemporary        = config.GKETemporary
	GKELookalikes       = config.GKELookalikes
	GitHub              = config.GitHub
	GitHubActions       = config.GitHubActions
	GitHubActors        = config.GitHubActors
	GitHubBaseline      = config.GitHubBaseline
	GitHubEventsPlanned = config.GitHubEventsPlanned
	GitHubLookalikes    = config.GitHubLookalikes
	GitHubCredentials   = config.GitHubCredentials
	GitHubFanOut        = config.GitHubFanOut
	BranchProtection    = config.BranchProtectionUpdate
	BranchSettingMix    = config.BranchSettingMix
	GitHubStream        = config.GitHubStream
	HandChange          = config.HandChange
	HelpdeskMFAReset    = config.HelpdeskMFAReset
	IAMUser             = config.IAMUser
	Identities          = config.Identities
	IntRange            = config.IntRange
	LambdaWrites        = config.LambdaWrites
	Location            = config.Location
	LoginTypes          = config.LoginTypes
	TwoStep             = config.TwoStep
	TwoStepMethods      = config.TwoStepMethods
	MistypedPassword    = config.MistypedPassword
	NetworkOwner        = config.NetworkOwner
	NetworkOwners       = config.NetworkOwners
	NetworkWeights      = config.NetworkWeights
	Networks            = config.Networks
	Okta                = config.Okta
	// Config is the whole configuration; tests build private worlds from an edited copy (see sdktest.NewWorld).
	Config                 = config.Config
	OktaBaseline           = config.OktaBaseline
	OktaEvents             = config.OktaEvents
	OktaFactors            = config.OktaFactors
	OktaMFA                = config.OktaMFA
	OktaMFAFatigue         = config.OktaMFAFatigue
	OktaScenarios          = config.OktaScenarios
	OktaLookalikes         = config.OktaLookalikes
	OrgInvite              = config.OrgInvite
	PermissionSet          = config.PermissionSet
	Person                 = config.Person
	Planned                = config.Planned
	Range                  = config.Range
	Rate                   = config.Rate
	RoleWrites             = config.RoleWrites
	S3Writes               = config.S3Writes
	SDKModule              = config.SDKModule
	SGWrites               = config.SGWrites
	Schedule               = config.Schedule
	Sequence               = config.Sequence
	ServiceIAMUser         = config.ServiceIAMUser
	TemporaryAdminGrant    = config.TemporaryAdminGrant
	TestAccountCleanup     = config.TestAccountCleanup
	TokenRequest           = config.TokenRequest
	Travel                 = config.Travel
	Weighted               = config.Weighted
	AWSCaptured            = config.AWSCaptured
	AWSSteadyWrites        = config.AWSSteadyWrites
	LogStreamDelete        = config.LogStreamDelete
	SSHPublicKey           = config.SSHPublicKey
	AWSPostureWrite        = config.AWSPostureWrite
	AWSPostureWrites       = config.AWSPostureWrites
	WorkingHours           = config.WorkingHours
	Workspace              = config.Workspace
	WorkspaceAdmin         = config.WorkspaceAdmin
	WorkspaceBaseline      = config.WorkspaceBaseline
	WorkspaceEventsPlanned = config.WorkspaceEventsPlanned
	WorkspaceLookalikes    = config.WorkspaceLookalikes
)

// PostureStepsCatalog is the catalog path of the captured forms aws.events.posture_writes may name.
const PostureStepsCatalog = config.PostureStepsCatalog

// Units of a Rate.
const (
	PerDay     = config.PerDay
	PerWorkday = config.PerWorkday
	PerWeek    = config.PerWeek
	PerMonth   = config.PerMonth
)

// Shared vocabularies. Treat them as read-only.
var (
	AWSChangeKinds     = config.AWSChangeKinds
	AWSCapturedCallers = config.AWSCapturedCallers
	GCPChangeKinds     = config.GCPChangeKinds
	CountModels        = config.CountModels
	NetworkNames       = config.NetworkNames
	// TwoStepMethodNames are the login_challenge_method values of TwoStepMethods.List, in order.
	TwoStepMethodNames = config.TwoStepMethodNames
	Weekdays           = config.Weekdays
	// BranchSettingNames are the branch protection settings of BranchSettingMix.List, in order.
	BranchSettingNames = config.BranchSettingNames
)

// Choose returns the index of the share that u, a uniform number in [0,1), falls into.
func Choose(u float64, shares ...float64) int { return config.Choose(u, shares...) }

// ChooseWeighted is Choose over weights that need not sum to 1.
func ChooseWeighted(u float64, weights ...float64) int { return config.ChooseWeighted(u, weights...) }

// ClockMinutes parses an "HH:MM" clock time into minutes after midnight.
func ClockMinutes(s string) (int, error) { return config.ClockMinutes(s) }

// DistanceKm is the great-circle distance between two configured locations.
func DistanceKm(a, b Location) float64 { return config.DistanceKm(a, b) }

// SyntheticDomain reports whether d is a reserved, documentation-only domain.
func SyntheticDomain(d string) bool { return config.SyntheticDomain(d) }

// RegisterCatalog records the calls a configuration path (for example aws.baseline.reads) may name. A source
// calls it at init; validation then rejects configured call mixes that name a call outside the catalog.
func RegisterCatalog(path string, calls []string) { config.RegisterCatalog(path, calls) }

// PostureDriftChanges returns the changes aws.scenarios.posture_drift can name, in the built-in order.
func PostureDriftChanges() []string { return slices.Clone(config.PostureDriftChanges) }
