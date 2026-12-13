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
// credential at the asked time.
const (
	NoPerson PersonID = math.MaxUint32
	NoCred   CredID   = math.MaxUint32
)

// Cause says why a transition happened.
type Cause uint8

// Transition causes. M1 plans rotations and the cleanup of keys a rotation left active; the others are reserved
// for offboarding and scenarios.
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

// Transition steps, in the order they happen within one rotation (also the tiebreak at equal times).
const (
	OpCreate  Op = iota + 1 // a new key exists (Absent to Active)
	OpSwitch                // callers move to the new key; no provider record
	OpDisable               // the old key is disabled
	OpDelete                // the old key is deleted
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
	}
	return "unknown"
}

// Principal is an identity that holds credentials: for AWS an IAM user, keyed by account and name.
type Principal struct {
	Key   string   // stable key the principal's random stream is seeded from
	Scope string   // AWS account, GCP project, GitHub org or Okta org
	Name  string   // user or service-account name
	Owner PersonID // NoPerson for service identities
}

// Credential is one long-lived key of a principal.
type Credential struct {
	Principal PrincipalID
	Ext       string // the id a log shows, for AWS AKIAEXAMPLE plus 9 base32 characters
	NotAfter  int64  // hard expiry, 0 for none
}

// Transition is one planned change, at an exact time.
type Transition struct {
	At        int64
	Principal PrincipalID
	Person    PersonID
	Cred      CredID
	Op        Op
	To        State
	Cause     Cause
	Actor     PrincipalID // who performs the change (for a routine rotation, the user itself)
	Logged    bool        // false when the provider writes no record (the caller switch)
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
}

// Stats describes a frozen plan, for telemetry.
type Stats struct {
	Principals  int
	Segments    int // key rows in the table, one per credential
	Transitions int // transitions inside [start, end]
	TableBytes  int // bytes held by the hot-path tables and interned ids
	BuildNs     int64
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
