// Package sdk is the public surface a source is written against: the event and label types, the generation
// context, the world a source draws people and resources from, and the registration hooks that link a source
// into the generator. A source folder under sources/ imports this package (and its subpackages), the standard
// library and its vendor SDKs, and nothing under internal/.
//
// The types are aliases of the engine's own types, so a value built here is the value the engine sees and the
// output is unchanged. Section types for each source still live on the shared World and in sdk/cfg; moving them
// into each source folder is the next step (docs/decisions.md).
//
// Experimental: may change before v1.0.
package sdk

import (
	"math/rand/v2"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/config"
	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/lifecycle"
	"github.com/LuD1161/SimpleEvents/internal/world"
)

// Events, labels and the source contract.
type (
	Ev          = core.Ev
	Scenario    = core.Scenario
	Source      = core.Source
	Renderer    = core.Renderer
	Label       = core.Label
	LabelOpts   = core.LabelOpts
	Attribution = core.Attribution
	Technique   = core.Technique
	NoEvent     = core.NoEvent
	Ctx         = core.Ctx
	Where       = core.Where
	Change      = core.Change
	ChangePath  = core.ChangePath
	Slot        = core.Slot
	Handles     = core.Handles
	Planner     = core.Planner
)

// ErrNoSubject is what a scenario's Plan returns when no subject is free: the engine leaves the incident out.
var ErrNoSubject = core.ErrNoSubject

// Span returns a Scenario.MaxSpan of a fixed number of seconds.
func Span(seconds float64) func(*World) float64 { return core.Span(seconds) }

// GenerateIncident builds one incident of sc at ts outside a run (documentation and tests): planned on a plan of
// its own when the scenario has a Plan, at full scale.
func GenerateIncident(c *Ctx, sc Scenario, ts float64, incident string) []Ev {
	return core.GenerateIncident(c, sc, ts, incident)
}

// Credential lifecycles (experimental): the run's frozen plan and what a source reads from it.
type (
	LifecyclePlan       = core.Lifecycle
	LifecycleSource     = core.LifecycleSource
	PrincipalSpec       = core.PrincipalSpec
	TimelineRow         = core.TimelineRow
	TimelineChanged     = core.TimelineChanged
	TimelineActor       = core.TimelineActor
	LifecycleTransition = lifecycle.Transition
	CredID              = lifecycle.CredID
	KeyRef              = lifecycle.KeyRef
	PrincipalID         = lifecycle.PrincipalID
	PersonID            = lifecycle.PersonID
	CredState           = lifecycle.State
)

// Credential states and transition steps of the lifecycle plan.
const (
	CredAbsent   = lifecycle.Absent
	CredActive   = lifecycle.Active
	CredDisabled = lifecycle.Disabled
	CredDeleted  = lifecycle.Deleted
	NoCred       = lifecycle.NoCred
	// LifecycleNever is the time of something the plan says does not happen.
	LifecycleNever = lifecycle.Never
	OpCreate       = lifecycle.OpCreate
	OpDisable      = lifecycle.OpDisable
	OpDelete       = lifecycle.OpDelete
	// Offboarding: a person's own facts, and the cleanup fanned out to the principals they own.
	OpLeave           = lifecycle.OpLeave
	OpDeactivate      = lifecycle.OpDeactivate
	OpDeletePrincipal = lifecycle.OpDeletePrincipal
	OpMissedCleanup   = lifecycle.OpMissedCleanup
	NoPrincipal       = lifecycle.NoPrincipal
	CauseRotation     = lifecycle.CauseRotation
	CauseCleanup      = lifecycle.CauseCleanup
	CauseOffboarding  = lifecycle.CauseOffboarding
	CauseScenario     = lifecycle.CauseScenario
)

// Planned facts no record shows (TimelineRow.Fact).
const (
	FactLeft          = core.FactLeft
	FactDeactivated   = core.FactDeactivated
	FactCleanupMissed = core.FactCleanupMissed
)

// TruthFormat is the truth_format of every timeline truth row SimpleEvents writes.
const TruthFormat = core.TruthFormat

// Row kinds (TimelineRow.Kind, Change.Kind): what made a change.
const (
	KindStory          = core.KindStory
	KindScenario       = core.KindScenario
	KindLookalike      = core.KindLookalike
	KindCredentialPlan = core.KindCredentialPlan
	KindDeploy         = core.KindDeploy
	KindHandChange     = core.KindHandChange
	KindScaleOut       = core.KindScaleOut
	KindServiceEvent   = core.KindServiceEvent
	KindWorkload       = core.KindWorkload
	KindRoutine        = core.KindRoutine
)

// The world a source generates against.
type (
	World    = world.World
	Person   = world.Person
	Location = world.Location
	Networks = world.Networks
	Resource = world.Resource
	CIRepo   = world.CIRepo
	Query    = world.Query
	IamUser  = world.IamUser
)

// Where a person is working from (Where.Kind).
const (
	KindHome     = core.KindHome
	KindVPN      = core.KindVPN
	KindProxyISP = core.KindProxyISP
	KindTravel   = core.KindTravel
	KindTransit  = core.KindTransit
)

// Why a change leaves no record (NoEvent.Reason).
const (
	ReasonNotLoggedByDefault = core.ReasonNotLoggedByDefault
	ReasonNotCloudAudited    = core.ReasonNotCloudAudited
	ReasonInGuest            = core.ReasonInGuest
	ReasonDeliveryGap        = core.ReasonDeliveryGap
	ReasonAuthRejected       = core.ReasonAuthRejected
	NoEventScenario          = core.NoEventScenario
)

// Scenario classes (Scenario.Class): what a planted incident is for.
const (
	ClassAttack           = core.ClassAttack
	ClassMisconfiguration = core.ClassMisconfiguration
	ClassNotableChange    = core.ClassNotableChange
	ClassAttributionCase  = core.ClassAttributionCase
	ClassBenignControl    = core.ClassBenignControl
)

// Row flags a change story can assert (Change.Flags).
const FlagRecycledIdentity = core.FlagRecycledIdentity

// LifetimePreWindow is the Change.Lifetime of an entity that existed before the window.
const LifetimePreWindow = core.LifetimePreWindow

// LifetimeByID starts a Change.Lifetime named by an id unique in the whole run (an access key id).
const LifetimeByID = core.LifetimeByID

// PersonKey is the canonical timeline key (person:<uuid>) of the person identified by seed.
func PersonKey(seed string) string { return core.PersonKey(seed) }

// Register links a source into the generator. Call it from the source package's init.
func Register(s Source) { core.Default.Register(s) }

// RegisterStories adds cross-source scenarios. Each Scenario.Source lists the kinds it spans joined with "+".
func RegisterStories(sc ...Scenario) { core.Default.RegisterStories(sc...) }

// Sources lists the registered sources, sorted by name.
func Sources() []Source { return core.Default.Sources() }

// SourceByName finds a registered source by its --sources key.
func SourceByName(name string) (Source, bool) { return core.Default.ByName(name) }

// SourceByKind finds a registered source by its event kind.
func SourceByKind(kind string) (Source, bool) { return core.Default.ByKind(kind) }

// Scenarios lists every registered scenario, stories included.
func Scenarios() []Scenario { return core.Default.Scenarios() }

// ScenarioByName finds a registered scenario or story by name.
func ScenarioByName(name string) (Scenario, bool) { return core.Default.Scenario(name) }

// NewCtx returns a generation context over w whose RNG is a PCG seeded from seed.
func NewCtx(seed int64, w *World) *Ctx { return core.NewCtxWorld(seed, w) }

// NewLabel builds the ground-truth label of one record.
func NewLabel(eventID, source string, o LabelOpts) Label { return core.NewLabel(eventID, source, o) }

// NewNoEventLabel builds the label of a change that leaves no record.
func NewNoEventLabel(source string, ts float64, ne NoEvent, o LabelOpts) Label {
	return core.NewNoEventLabel(source, ts, ne, o)
}

// Pick returns a uniformly chosen element of s.
func Pick[T any](c *Ctx, s []T) T { return core.Pick(c, s) }

// Choose returns the index of the share a uniform draw falls into.
func Choose(c *Ctx, shares ...float64) int { return core.Choose(c, shares...) }

// ChooseWeighted returns the index of the weight a uniform number u in [0,1) falls into.
func ChooseWeighted(u float64, weights ...float64) int { return config.ChooseWeighted(u, weights...) }

// ISO formats epoch seconds as RFC 3339 UTC, with microseconds when frac is set.
func ISO(ts float64, frac bool) string { return core.ISO(ts, frac) }

// ISOMillis formats epoch seconds as RFC 3339 UTC with milliseconds.
func ISOMillis(ts float64) string { return core.ISOMillis(ts) }

// FromEpoch converts epoch seconds to a UTC time.
func FromEpoch(ts float64) time.Time { return core.FromEpoch(ts) }

// ParseISO parses an RFC 3339 time into epoch seconds.
func ParseISO(s string) (float64, error) { return core.ParseISO(s) }

// PickPresent picks one of people who has not left the company at ts, as Pick does when nobody leaves.
func PickPresent(c *Ctx, people []Person, ts float64) Person { return core.PickPresent(c, people, ts) }

// PersonAt picks a person who is working at ts.
func PersonAt(c *Ctx, ts float64) Person { return core.PersonAt(c, ts) }

// PersonFor picks a person who is working and free from ts for horizon seconds.
func PersonFor(c *Ctx, ts, horizon float64) Person { return core.PersonFor(c, ts, horizon) }

// PickFree picks one of people who is free from ts for horizon seconds.
func PickFree(c *Ctx, people []Person, ts, horizon float64) Person {
	return core.PickFree(c, people, ts, horizon)
}

// Free reports whether p has no activity booked from ts for horizon seconds.
func Free(c *Ctx, p Person, ts, horizon float64) bool { return core.Free(c, p, ts, horizon) }

// HomeIP is the address p works from at ts.
func HomeIP(c *Ctx, p Person, ts float64) string { return core.HomeIP(c, p, ts) }

// GitHubOrgID is the synthetic numeric id of the configured GitHub organization.
const GitHubOrgID = core.GitHubOrgID

// GitHubID is a synthetic numeric GitHub id for name, the same in every run and source.
func GitHubID(name string) int64 { return core.GitHubID(name) }

// GitHubRepoID is the numeric id of repository owner/name.
func GitHubRepoID(repo string) int64 { return core.GitHubRepoID(repo) }

// GitHubSubject is the sub claim of a GitHub Actions OIDC token for a workflow of r: plain or immutable
// (github_oidc.immutable_subject_share).
func GitHubSubject(c *Ctx, r CIRepo) string { return core.GitHubSubject(c, r) }

// Whereabouts says where p is working from at ts and from which address.
func Whereabouts(c *Ctx, p Person, ts float64) Where { return core.Whereabouts(c, p, ts) }

// AwayAddresses lists the addresses p used away from home between start and end.
func AwayAddresses(c *Ctx, p Person, start, end float64) map[string]bool {
	return core.AwayAddresses(c, p, start, end)
}

// InTransit reports whether p is travelling at ts.
func InTransit(c *Ctx, p Person, ts float64) bool { return core.InTransit(c, p, ts) }

// Network names the network kind a Where.Kind maps to.
func Network(kind string) string { return core.Network(kind) }

// Poisson draws from a Poisson distribution with mean lambda.
func Poisson(r *rand.Rand, lambda float64) int { return core.Poisson(r, lambda) }

// Managed returns a pointer to b, for Query.Managed.
func Managed(b bool) *bool { return world.Managed(b) }

// OktaID derives a stable Okta-style id from a prefix and a seed string.
func OktaID(prefix, seed string) string { return world.OktaID(prefix, seed) }

// DistanceKm is the great-circle distance between two locations.
func DistanceKm(a, b Location) float64 { return world.DistanceKm(a, b) }
