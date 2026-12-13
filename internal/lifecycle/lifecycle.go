// Package lifecycle plans credential lifecycles (creation, rotation, disable and delete) from the seed alone,
// before any event exists, and freezes the plan into a read-only View that event generators query.
//
// The plan never draws from the run's main random stream: each principal's history comes from its own stream,
// seeded from (seed, "lifecycle", principal key). Adding a principal never changes another principal's history.
//
// Times are epoch microseconds throughout.
package lifecycle

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
)

// State is the state of a credential or principal at a point in time.
type State uint8

// Credential and principal states.
const (
	Absent   State = iota // not created yet
	Active                // usable
	Disabled              // exists but rejected (AWS: Inactive)
	Deleted               // gone
)

func (s State) String() string {
	switch s {
	case Absent:
		return "absent"
	case Active:
		return "active"
	case Disabled:
		return "disabled"
	case Deleted:
		return "deleted"
	}
	return "unknown"
}

// PersonID, PrincipalID and CredID are dense indexes into the plan's tables.
type (
	PersonID    uint32
	PrincipalID uint32
	CredID      uint32
)

// NoPerson marks a principal no person owns (a service identity). NoCred is returned when a principal has no
// credential at the asked time, and is the Cred of a transition that changes no credential. NoPrincipal is the
// Principal of a person's own transitions (leaving, the IdP deactivation) and the Actor of a change nobody in the
// plan performs (an administrator's offboarding cleanup).
const (
	NoPerson    PersonID    = math.MaxUint32
	NoCred      CredID      = math.MaxUint32
	NoPrincipal PrincipalID = math.MaxUint32
)

// Provider is the system a principal lives in. Each has its own offboarding cleanup policy.
type Provider uint8

// Providers. AWS is the zero value: AddPrincipal plans AWS IAM users, whose key ids are AKIA ids.
const (
	ProviderAWS  Provider = iota
	NumProviders          // the number of providers, the length of per-provider tables
)

func (p Provider) String() string {
	if p == ProviderAWS {
		return "aws"
	}
	return "unknown"
}

// Cause says why a transition happened.
type Cause uint8

// Transition causes. CauseRotation: a routine key rotation. CauseCleanup: deleting a key an earlier rotation left
// active. CauseOffboarding: a person leaving, the IdP deactivation, and the cleanup of the principals they own
// (also a missed cleanup). CauseScenario: a change an incident owns (View.LeaveIncident names it).
const (
	CauseRotation Cause = iota + 1
	CauseOffboarding
	CauseCleanup
	CauseScenario
)

func (c Cause) String() string {
	switch c {
	case CauseRotation:
		return "rotation"
	case CauseOffboarding:
		return "offboarding"
	case CauseCleanup:
		return "cleanup"
	case CauseScenario:
		return "scenario"
	}
	return "unknown"
}

// Op is the step a transition performs. A rotation is OpCreate, OpSwitch, OpDisable and OpDelete, in that order.
type Op uint8

// Transition steps. The first four are the steps of one rotation, in order (also the tiebreak at equal times).
// The others belong to offboarding: a person's own facts (OpLeave, OpDeactivate, with Principal NoPrincipal) and
// the fan-out to the principals they own (OpDelete of each key, then OpDeletePrincipal, or OpMissedCleanup).
const (
	OpCreate          Op = iota + 1 // a new key exists (Absent to Active)
	OpSwitch                        // callers move to the new key; no provider record
	OpDisable                       // the old key is disabled
	OpDelete                        // the old key is deleted
	OpLeave                         // the person left the company; no provider record
	OpDeactivate                    // the IdP deactivates the person (Okta user.lifecycle.deactivate)
	OpDeletePrincipal               // the principal itself is deleted (AWS DeleteUser), after its keys
	OpMissedCleanup                 // a cleanup was due and did not happen; no provider record
)

func (o Op) String() string {
	switch o {
	case OpCreate:
		return "create"
	case OpSwitch:
		return "switch"
	case OpDisable:
		return "disable"
	case OpDelete:
		return "delete"
	case OpLeave:
		return "leave"
	case OpDeactivate:
		return "deactivate"
	case OpDeletePrincipal:
		return "delete_principal"
	case OpMissedCleanup:
		return "missed_cleanup"
	}
	return "unknown"
}

// Principal is an identity that holds credentials: for AWS an IAM user, keyed by account and name.
type Principal struct {
	Key      string   // stable key the principal's random stream is seeded from
	Scope    string   // AWS account, GCP project, GitHub org or Okta org
	Name     string   // user or service-account name
	Owner    PersonID // NoPerson for service identities
	Provider Provider
}

// Credential is one long-lived key of a principal.
type Credential struct {
	Principal PrincipalID
	Ext       string // the id a log shows, for AWS AKIAEXAMPLE plus 9 base32 characters
	NotAfter  int64  // hard expiry, 0 for none
}

// Transition is one planned change, at an exact time. A person's own transitions (OpLeave, OpDeactivate) have
// Principal NoPrincipal; transitions that change no credential (OpDeletePrincipal, OpMissedCleanup and the
// person's own) have Cred NoCred. Person is the principal's owner, or NoPerson.
type Transition struct {
	At        int64
	Principal PrincipalID
	Person    PersonID
	Cred      CredID
	Op        Op
	To        State
	Cause     Cause
	Actor     PrincipalID // who performs the change: the user itself for a rotation, NoPrincipal for offboarding
	Logged    bool        // false when the provider writes no record (the caller switch, a leave, a missed cleanup)
}

// Range is a closed interval [Min, Max] a value is drawn uniformly from.
type Range struct{ Min, Max float64 }

// Policy mirrors identities.lifecycle.credentials.long_lived_key plus identities.lifecycle.lookback_days. The
// zero value means "off": no rotations, so every principal keeps one active key for the whole plan. The
// integrator copies every number from config; this package bakes in no defaults.
type Policy struct {
	RotatePerMonth      float64 // rotate.per_month: expected rotations per 30-day month
	OverlapHours        Range   // overlap_hours: new key created to callers switched
	DisableToDeleteDays Range   // disable_to_delete_days: old key disabled to deleted
	LeftActiveShare     float64 // left_active_share: rotations that never disable the old key
	StaleCallerShare    float64 // stale_caller_share: callers that switch late, per rotation
	StaleLagHours       Range   // stale_lag_hours: how late a stale caller switches
	LeftoverCleanupDays Range   // leftover_cleanup_days: a due rotation to the deletion of a key left active earlier
	LookbackDays        float64 // lookback_days: the plan starts this long before the window
	Offboarding         Offboarding
}

// Offboarding mirrors identities.lifecycle.offboarding. A person's IdP deactivation follows their left_at by
// DeactivationLagHours (unless configured). The cleanup of each principal they own follows the deactivation by
// the provider's CleanupDelayHours, and a provider's MissedShare of cleanups never happen.
type Offboarding struct {
	DeactivationLagHours Range                 // deactivation_lag_hours
	Cleanup              [NumProviders]Cleanup // per provider, indexed by Provider
}

// Cleanup is one provider's offboarding cleanup policy (identities.lifecycle.offboarding.*.<provider>).
type Cleanup struct {
	DelayHours  Range   // cleanup_delay_hours: the deactivation to the cleanup
	MissedShare float64 // missed_share: cleanups that never happen, in [0, 1]
}

// Stats describes a frozen plan, for telemetry.
type Stats struct {
	Principals     int
	Segments       int // key rows in the table, one per credential
	Transitions    int // transitions inside [start, end]
	TableBytes     int // bytes held by the hot-path tables and interned ids
	BuildNs        int64
	People         int // people planned
	Leaves         int // people who leave inside the window
	Deactivations  int // IdP deactivations inside the window
	Cleanups       int // principals cleaned up (deleted) inside the window
	MissedCleanups int // cleanups due inside the window that never happen
	OwnedLeaves    int // leaves an incident owns
}

const (
	usPerSecond = int64(1e6)
	usPerHour   = 3600 * usPerSecond
	usPerDay    = 24 * usPerHour
	usPerMonth  = 30 * usPerDay
	never       = math.MaxInt64
	extLen      = 20 // AKIA + EXAMPLE + 9 base32 characters
	extPrefix   = "AKIA" + "EXAMPLE"
	b32         = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	// streamTag separates lifecycle draws from other users of the same stable seed ("lifecycl" in ASCII).
	streamTag = 0x6c6966656379636c
	// offTag seeds a principal's offboarding draws, apart from its rotation draws, whose count varies ("offboard").
	offTag = 0x6f6666626f617264
	// personTag seeds a person's own draws ("personal").
	personTag = 0x706572736f6e616c
)

// stable derives a number from the seed and parts with the same scheme as core.Ctx.Stable (SHA-256 over the
// big-endian seed, then each part followed by a zero byte). It is reimplemented here so the engine and core can
// depend on this package without an import cycle; a test pins it to core.Ctx.Stable.
func stable(seed uint64, parts ...string) uint64 {
	var stack [128]byte
	buf := binary.BigEndian.AppendUint64(stack[:0], seed)
	for _, p := range parts {
		buf = append(append(buf, p...), 0)
	}
	sum := sha256.Sum256(buf)
	return binary.BigEndian.Uint64(sum[:8])
}

// mix is the splitmix64 finalizer: a cheap, well-spread hash of one word.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}
