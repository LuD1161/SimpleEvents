package lifecycle

import "unsafe"

const (
	transSize = int(unsafe.Sizeof(Transition{}))
	rowSize   = int(unsafe.Sizeof(keyRow{}))
)

// View is a frozen plan. It is read-only and safe for concurrent reads. Storage is columnar: per-principal
// offsets into one array of key rows (a principal's rows are contiguous), so a lookup is two slice reads and a
// short scan, with no map and no allocation.
//
// Keys deleted before the window start, whose stale callers had also moved on, are not kept: they only shaped
// the starting state. Lookups are meant for times inside the window.
type View struct {
	start, end  int64
	staleThresh uint64

	principals []Principal
	born       []int64
	credOff    []uint32
	rows       []keyRow
	credPrin   []PrincipalID
	ext        string // extLen bytes per credential

	trans    []Transition
	stats    Stats
	scenario ScenarioStats

	offAt     []int64
	offMissed []bool
	gone      []int64
	people    []PersonFacts
	leaves    []PersonLeave
}

// Window returns the run window [start, end] the plan was built for.
func (v *View) Window() (start, end int64) { return v.start, v.end }

// NumPrincipals returns how many principals the plan holds.
func (v *View) NumPrincipals() int { return len(v.principals) }

// Principal returns principal p.
func (v *View) Principal(p PrincipalID) Principal { return v.principals[p] }

// Creds returns principal p's credentials as the id range [first, first+n), oldest first.
func (v *View) Creds(p PrincipalID) (first CredID, n int) {
	return CredID(v.credOff[p]), int(v.credOff[p+1] - v.credOff[p])
}

// Credential returns credential c.
func (v *View) Credential(c CredID) Credential {
	return Credential{Principal: v.credPrin[c], Ext: v.Ext(c)}
}

// Ext returns the id a log shows for credential c, interned when the plan was built.
func (v *View) Ext(c CredID) string { return v.ext[int(c)*extLen : int(c+1)*extLen] }

// CredState returns credential c's state at time at.
func (v *View) CredState(c CredID, at int64) State { return v.rows[c].state(at) }

func (r *keyRow) state(at int64) State {
	switch {
	case at < r.created:
		return Absent
	case at < r.disabled:
		return Active
	case at < r.deleted:
		return Disabled
	}
	return Deleted
}

// Times returns when credential c was created, disabled and deleted (math.MaxInt64 for never).
func (v *View) Times(c CredID) (created, disabled, deleted int64) {
	r := &v.rows[c]
	return r.created, r.disabled, r.deleted
}

// PrincipalState returns principal p's state at time at: Absent before its first key exists, Active after, and
// Deleted from its offboarding cleanup on.
func (v *View) PrincipalState(p PrincipalID, at int64) State {
	switch {
	case at < v.born[p]:
		return Absent
	case at >= v.gone[p]:
		return Deleted
	}
	return Active
}

// Signing returns the key caller (one of a principal's scripts or hosts) signs with at time at, and that key's
// state. During a rotation's overlap each caller is pinned to the old or the new key by a stable hash, so it
// never alternates. A stale caller keeps the old key until the switch plus the rotation's stale lag, so it may
// present a disabled or deleted key. It returns NoCred and Absent before the principal's first key.
func (v *View) Signing(p PrincipalID, caller uint8, at int64) (CredID, State) {
	lo, hi := int(v.credOff[p]), int(v.credOff[p+1])
	rows := v.rows[lo:hi]
	k := len(rows) - 1
	for k >= 0 && rows[k].created > at {
		k--
	}
	if k < 0 {
		return NoCred, Absent
	}
	if k > 0 {
		r := &rows[k]
		h := mix(r.salt ^ uint64(caller)<<32)
		if at < r.switchAt {
			if h&1 == 0 {
				k-- // pinned to the old key for this overlap
			}
		} else if at < r.staleUntil && mix(h) < v.staleThresh {
			k-- // a stale caller, still on the old key
		}
	}
	return CredID(lo + k), rows[k].state(at)
}

// Transitions returns every planned transition inside the window, sorted by time, then the people's own
// transitions (in person order), then principal, then step. The slice is shared: callers must not modify it.
func (v *View) Transitions() []Transition { return v.trans }

// ScenarioStats returns what incidents did to the plan before it was frozen.
func (v *View) ScenarioStats() ScenarioStats { return v.scenario }

// Stats returns the plan's size and build time.
func (v *View) Stats() Stats { return v.stats }
