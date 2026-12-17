package sanity

// Credential-lifecycle invariants (L1, L2, L3, L5 of the lifecycle design). They read output only: the AWS
// CloudTrail records, the labels and the timeline truth file. They never see the plan that produced the output,
// so a render bug cannot hide behind a correct plan.
//
// Each access key's history is rebuilt from the emitted CreateAccessKey, UpdateAccessKey and DeleteAccessKey
// records, on top of the state the truth file marks pre_window. A key that signs successful calls but has no
// create record and no pre-window row is "pre-existing unknown": baseline keys exist before the window, so it is
// treated as Active and counted, not reported.
//
// Memory grows with keys and lifecycle records, not with events. The checker takes two passes over the events:
// Index keeps only lifecycle records (and the records the truth names), Use checks each successful call against
// the rebuilt history and keeps nothing per call. Neither pass needs the events sorted; time order is rebuilt per
// key. A streaming check command can read the events file twice; CheckLifecycle does both passes over a slice.
//
// CloudTrail times are whole seconds, so records of one second cannot be ordered. Every rule accepts any order
// inside a second: a call is dead only if its key is dead both before and after that second's transitions.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
)

// Lifecycle rule ids.
const (
	RuleL1NoDeadSuccess = "lifecycle.l1_no_dead_success"
	RuleL2LogReplay     = "lifecycle.l2_log_replay"
	RuleL3OneRecord     = "lifecycle.l3_one_record_per_transition"
	RuleL5TwoKeys       = "lifecycle.l5_two_keys_per_user"
	RuleLeaverActs      = "lifecycle.leaver_acts"
	RuleL4Outcome       = "lifecycle.l4_outcome_table"
)

const cloudTrail = "aws.cloudtrail"

// LifecycleTruthRow is one timeline truth row as the lifecycle rules read it: the shared row plus the lifecycle
// fields. Unknown fields are ignored, so rows written before those fields existed still decode.
type LifecycleTruthRow struct {
	core.TimelineRow
	// PreWindow marks state that existed before the window: the row is an input to replay, not a transition the
	// log must show.
	PreWindow bool `json:"pre_window,omitempty"`
	// Cause is why the change happened (rotation, offboarding, cleanup or an incident id). Not checked.
	Cause string `json:"cause,omitempty"`
	// NoEvent is the NoEvent reason of a change the provider did not log; "" for a logged change.
	NoEvent string `json:"no_event,omitempty"`
	// State is the key state after the row (active, disabled or deleted). Optional: when absent it is derived from
	// source_action and action.
	State string `json:"state,omitempty"`
}

// LifecycleReport is the result of the lifecycle rules.
type LifecycleReport struct {
	Violations []Violation
	// Counters, for telemetry and for tests that must prove the rules saw something.
	Keys               int // access keys seen in records or truth
	PreExistingUnknown int // keys used or changed with no create record and no pre-window row
	LifecycleRecords   int // distinct Create, Update and DeleteAccessKey records
	SignedSuccesses    int // successful calls signed by an AKIA key (duplicates counted once per delivery)
	TruthRows          int // lifecycle truth rows checked (pre-window rows excluded)
}

type keyState uint8

const (
	stAbsent keyState = iota
	stActive
	stDisabled
	stDeleted
)

func (s keyState) String() string {
	return [...]string{"absent", "active", "disabled", "deleted"}[s]
}

func (s keyState) live() bool { return s == stActive || s == stDisabled }

type keyTrans struct {
	at   int64
	to   keyState
	rank uint8 // order inside one second for a deterministic "after": create, update, delete
	id   string
}

type keyInfo struct {
	user    string // account/userName, "" when unknown
	trans   []keyTrans
	created bool // a CreateAccessKey record exists
	planned bool // a logged truth row creates the key in the window, so it did not exist before
	hasPre  bool
	pre     keyState
	sorted  bool
}

func (k *keyInfo) sort() {
	if k.sorted {
		return
	}
	sort.SliceStable(k.trans, func(i, j int) bool {
		a, b := k.trans[i], k.trans[j]
		if a.at != b.at {
			return a.at < b.at
		}
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		return a.id < b.id
	})
	k.sorted = true
}

// unknown reports a pre-existing key the output says nothing about before its first record. A key the truth
// creates in the window is never unknown, so a dropped create record shows up as a replay mismatch.
func (k *keyInfo) unknown() bool { return !k.created && !k.hasPre && !k.planned }

func (k *keyInfo) initial() keyState {
	switch {
	case k.hasPre:
		return k.pre
	case k.unknown():
		return stActive
	}
	return stAbsent
}

// around returns the state just before second t, the state after all of t's transitions, and every state t's
// transitions set.
func (k *keyInfo) around(t int64) (before, after keyState, during []keyState) {
	k.sort()
	before = k.initial()
	i := sort.Search(len(k.trans), func(i int) bool { return k.trans[i].at >= t })
	if i > 0 {
		before = k.trans[i-1].to
	}
	after = before
	for ; i < len(k.trans) && k.trans[i].at == t; i++ {
		after = k.trans[i].to
		during = append(during, after)
	}
	return before, after, during
}

type noEventRef struct {
	at       int64
	resource string
}

type truthRef struct {
	row  *LifecycleTruthRow
	key  string
	t    int64
	want keyState // stAbsent when the row is not a key-state row
}

// LifecycleChecker runs the lifecycle rules over one run's output. Feed it in this order: AddTruth for every
// truth row, AddLabel for every label (only NoEvent labels are kept), Index for every event, Use for every event,
// then Finish. Events can come in any order in each pass.
type LifecycleChecker struct {
	keys     map[string]*keyInfo
	seenLife map[string]bool     // lifecycle record ids already applied (dedupe by eventID)
	rows     []truthRef          // non-pre-window lifecycle rows
	want     map[string][]string // event id named by a logged truth row -> eventNames seen with that id
	noEvents []noEventRef
	rep      LifecycleReport
	out      []Violation

	// AllowUnverifiedOutcomes accepts auth_rejected labels for services the capture did not probe (the run's
	// identities.lifecycle.allow_unverified_outcomes).
	AllowUnverifiedOutcomes bool

	leftAt    map[string]int64 // person email -> left_at second, from the truth's fact rows
	offboardI map[string]bool  // incidents planted as an offboarded account still in use (detection offboarded_still_active)
}

// NewLifecycleChecker returns an empty checker.
func NewLifecycleChecker() *LifecycleChecker {
	return &LifecycleChecker{keys: map[string]*keyInfo{}, seenLife: map[string]bool{}, want: map[string][]string{},
		leftAt: map[string]int64{}, offboardI: map[string]bool{}}
}

func (c *LifecycleChecker) key(id string) *keyInfo {
	k := c.keys[id]
	if k == nil {
		k = &keyInfo{}
		c.keys[id] = k
	}
	return k
}

var lifecycleActions = map[string]bool{
	"CreateAccessKey": true, "UpdateAccessKey": true, "DeleteAccessKey": true, "CreateUser": true, "DeleteUser": true,
}

// AddTruth takes one truth row. Rows that are not about IAM users or access keys are ignored.
func (c *LifecycleChecker) AddTruth(r LifecycleTruthRow) {
	if r.Fact == core.FactLeft {
		if t, ok := parseSecond(r.OccurredAt); ok {
			c.leftAt[r.Subject] = t
		}
		return
	}
	if (r.Source != "" && r.Source != cloudTrail) || r.Fact != "" {
		return // a planned fact (a missed cleanup) changes nothing the log could replay
	}
	keyID := truthKey(&r)
	if keyID == "" && !lifecycleActions[r.SourceAction] {
		return
	}
	t, _ := parseSecond(r.OccurredAt)
	want := truthState(&r)
	if keyID != "" {
		k := c.key(keyID)
		if k.user == "" {
			k.user = userFromARN(r.Subject)
		}
		for _, rel := range r.Related {
			if k.user == "" {
				k.user = userFromARN(rel) // an access key row names its user in related (ADR-0002)
			}
		}
		if r.PreWindow {
			if want != stAbsent {
				k.hasPre, k.pre = true, want
			}
			return
		}
		if r.SourceAction == "CreateAccessKey" {
			k.planned = true
		}
	} else if r.PreWindow {
		return
	}
	row := r
	c.rows = append(c.rows, truthRef{row: &row, key: keyID, t: t, want: want})
	if r.NoEvent == "" && r.SourceEventID != "" {
		if _, ok := c.want[r.SourceEventID]; !ok {
			c.want[r.SourceEventID] = nil
		}
	}
}

// probedCodes are the errors the 2026-12-12 capture observed per API family for a rejected credential: a dead
// key, and an expired session (the Outcome table in sources/aws/outcome.go). Every rejection was HTTP 403.
var probedCodes = map[string][]string{
	"sts": {"InvalidClientTokenId", "ExpiredToken"}, "iam": {"InvalidClientTokenId", "ExpiredToken"},
	"s3": {"InvalidAccessKeyId", "ExpiredToken"}, "ec2": {"AuthFailure", "RequestExpired"},
}

// AddLabel takes one label. Only NoEvent labels are kept. L4 runs here: an auth_rejected label names a call of a
// probed API family and the error the capture observed for it, unless unverified outcomes are allowed, when an
// unprobed family must say its outcome is assumed.
func (c *LifecycleChecker) AddLabel(l core.Label) {
	if l.NoEvent == nil || (l.Source != "" && l.Source != cloudTrail) {
		return
	}
	if l.NoEvent.Reason == core.ReasonAuthRejected {
		c.checkOutcome(l)
	}
	t, _ := parseSecond(l.TS)
	c.noEvents = append(c.noEvents, noEventRef{at: t, resource: l.NoEvent.Resource})
}

// checkOutcome is L4 on one auth_rejected label.
func (c *LifecycleChecker) checkOutcome(l core.Label) {
	call, _, _ := strings.Cut(l.NoEvent.Change, " ")
	family, _, _ := strings.Cut(call, ":")
	codes, probed := probedCodes[family]
	ok := false
	switch {
	case probed:
		for _, code := range codes {
			ok = ok || strings.Contains(l.NoEvent.Change, " with "+code+" (HTTP 403)")
		}
	default:
		ok = c.AllowUnverifiedOutcomes && strings.Contains(l.NoEvent.Change, "outcome assumed")
	}
	if !ok {
		c.out = append(c.out, Violation{Rule: RuleL4Outcome, Source: cloudTrail,
			Message: fmt.Sprintf("auth_rejected at %s does not follow the Outcome table: %s", l.TS, l.NoEvent.Change)})
	}
}

func skip(e *core.Ev) bool { return e.NoEvent || e.Label.Poison != "" || e.Source != cloudTrail }

// Index is the first pass: it keeps lifecycle records and notes the records the truth names.
func (c *LifecycleChecker) Index(r *Rec) {
	if skip(r.Ev) {
		return
	}
	name := sanity.Str(r.M, "eventName")
	id := sanity.Str(r.M, "eventID")
	if id == "" {
		id = r.ID
	}
	if names, ok := c.want[id]; ok && !contains(names, name) {
		c.want[id] = append(names, name)
	}
	if sanity.Str(r.M, "errorCode") != "" {
		return
	}
	var to keyState
	var rank uint8
	switch name {
	case "CreateAccessKey":
		to, rank = stActive, 0
	case "UpdateAccessKey":
		switch strings.ToLower(sanity.Str(r.M, "requestParameters.status")) {
		case "active":
			to = stActive
		case "inactive":
			to = stDisabled
		default:
			return
		}
		rank = 1
	case "DeleteAccessKey":
		to, rank = stDeleted, 2
	default:
		return
	}
	keyID := sanity.Str(r.M, "responseElements.accessKey.accessKeyId")
	if keyID == "" {
		keyID = sanity.Str(r.M, "requestParameters.accessKeyId")
	}
	t, ok := parseSecond(sanity.Str(r.M, "eventTime"))
	if keyID == "" || !ok || c.seenLife[id] {
		return
	}
	c.seenLife[id] = true
	c.rep.LifecycleRecords++
	k := c.key(keyID)
	k.trans = append(k.trans, keyTrans{at: t, to: to, rank: rank, id: id})
	k.sorted = false
	if to == stActive && name == "CreateAccessKey" {
		k.created = true
	}
	if k.user == "" {
		user := sanity.Str(r.M, "requestParameters.userName")
		if user == "" {
			user = sanity.Str(r.M, "userIdentity.userName")
		}
		if user != "" {
			k.user = sanity.Str(r.M, "recipientAccountId") + "/" + user
		}
	}
}

// Use is the second pass: L1 on every successful call signed by an AKIA key.
func (c *LifecycleChecker) Use(r *Rec) {
	if skip(r.Ev) || sanity.Str(r.M, "errorCode") != "" {
		return
	}
	keyID := sanity.Str(r.M, "userIdentity.accessKeyId")
	if !strings.HasPrefix(keyID, "AKIA") {
		return
	}
	t, ok := parseSecond(sanity.Str(r.M, "eventTime"))
	if !ok {
		return
	}
	c.rep.SignedSuccesses++
	k := c.key(keyID)
	if k.user == "" && sanity.Str(r.M, "userIdentity.type") == "IAMUser" {
		if u := sanity.Str(r.M, "userIdentity.userName"); u != "" {
			k.user = sanity.Str(r.M, "userIdentity.accountId") + "/" + u
		}
	}
	before, after, _ := k.around(t)
	if before != stActive && after != stActive {
		id := sanity.Str(r.M, "eventID")
		if id == "" {
			id = r.ID
		}
		c.out = append(c.out, Violation{Rule: RuleL1NoDeadSuccess, EventID: id, Source: cloudTrail,
			Message: fmt.Sprintf("successful %s signed by %s at %s, when the key is %s", sanity.Str(r.M, "eventName"), keyID, iso(t), after)})
	}
}

// offboardedStill is the detection of incidents whose point is an offboarded person's account still in use.
const offboardedStill = "offboarded_still_active"

// NoteIncident is a pass before Actor: it notes the incidents that plant an offboarded account still in use, whose
// events may act as a person after they left (that is the attack).
func (c *LifecycleChecker) NoteIncident(e *core.Ev) {
	if e.Label.Incident != nil && (contains(e.Label.Detections, offboardedStill) || contains(e.Label.AnchorFor, offboardedStill)) {
		c.offboardI[*e.Label.Incident] = true
	}
}

// Actor checks that no event of any source acts as a person after their left_at (the truth's fact rows): a leaver
// takes no part in routine traffic or in scenarios. Calls signed with an IAM user's long-lived key name the user's
// owner, but a script holds the key, not the person, so they are left out; so are the incidents that plant an
// offboarded account still in use.
func (c *LifecycleChecker) Actor(r *Rec) {
	e := r.Ev
	if len(c.leftAt) == 0 || e.NoEvent || e.Label.Poison != "" || e.Label.Attribution == nil || e.Label.Attribution.Kind != "person" {
		return
	}
	left, ok := c.leftAt[e.Label.Attribution.Value]
	if !ok || (e.Label.Incident != nil && c.offboardI[*e.Label.Incident]) {
		return
	}
	if e.Source == cloudTrail && sanity.Str(r.M, "userIdentity.type") == "IAMUser" {
		return
	}
	t, ok := recordSecond(r.M)
	if !ok || t < left {
		return
	}
	id := r.ID
	if e.Label.EventID != nil {
		id = *e.Label.EventID
	}
	c.out = append(c.out, Violation{Rule: RuleLeaverActs, EventID: id, Source: e.Source,
		Message: fmt.Sprintf("%s acts at %s, after leaving at %s", e.Label.Attribution.Value, iso(t), iso(left))})
}

// recordSecond reads a record's own time in any source's format, to the second.
func recordSecond(m map[string]any) (int64, bool) {
	for _, k := range []string{"eventTime", "published", "timestamp", "id.time", "created_at"} {
		if s := sanity.Str(m, k); s != "" {
			return parseSecond(s)
		}
	}
	if ms, ok := m["@timestamp"].(float64); ok {
		return int64(ms / 1000), true
	}
	return 0, false
}

// Finish runs L2, L3 and L5 and returns every violation with the counters.
func (c *LifecycleChecker) Finish() LifecycleReport {
	c.checkTruth()
	c.checkTwoKeys()
	c.rep.Keys = len(c.keys)
	for _, k := range c.keys {
		if k.unknown() {
			c.rep.PreExistingUnknown++
		}
	}
	c.rep.Violations = c.out
	return c.rep
}

// checkTruth is L2 (replay equals truth) and L3 (one record or one NoEvent label per transition).
func (c *LifecycleChecker) checkTruth() {
	byRecKey := map[string]int{}
	usedLabel := make([]bool, len(c.noEvents))
	for _, tr := range c.rows {
		row := tr.row
		c.rep.TruthRows++
		v := func(rule, format string, a ...any) {
			c.out = append(c.out, Violation{Rule: rule, EventID: row.SourceEventID, Source: cloudTrail,
				Message: fmt.Sprintf("%s %s at %s: ", row.SourceAction, row.Subject, row.OccurredAt) + fmt.Sprintf(format, a...)})
		}
		if row.NoEvent != "" {
			n := 0
			for i, ne := range c.noEvents {
				if !usedLabel[i] && ne.at == tr.t && (ne.resource == row.Subject || (tr.key != "" && strings.Contains(ne.resource, tr.key))) {
					n++
					if n == 1 {
						usedLabel[i] = true
					}
				}
			}
			if n != 1 {
				v(RuleL3OneRecord, "unlogged change (%s) matches %d NoEvent labels, want 1", row.NoEvent, n)
			}
			continue // the log cannot show it, so replay is not compared
		}
		names, ok := c.want[row.SourceEventID]
		switch {
		case row.SourceEventID == "" || !ok || len(names) == 0:
			v(RuleL3OneRecord, "no record with this eventID")
		case row.SourceAction != "" && !contains(names, row.SourceAction):
			v(RuleL3OneRecord, "the record with this eventID is %v, not %s", names, row.SourceAction)
		}
		if tr.key != "" {
			rk := row.SourceEventID + "|" + tr.key
			if byRecKey[rk]++; byRecKey[rk] == 2 {
				v(RuleL3OneRecord, "two truth rows for key %s name the same record", tr.key)
			}
		}
		if tr.key == "" || tr.want == stAbsent {
			continue
		}
		_, after, during := c.keys[tr.key].around(tr.t)
		if after != tr.want && !containsState(during, tr.want) {
			v(RuleL2LogReplay, "truth says key %s is %s, the log replays to %s", tr.key, tr.want, after)
		}
	}
}

// checkTwoKeys is L5: at most two Active or Disabled keys per IAM user at any second. Inside one second, keys
// leaving are counted before keys arriving.
func (c *LifecycleChecker) checkTwoKeys() {
	type step struct {
		at    int64
		delta int
	}
	byUser := map[string][]step{}
	base := map[string]int{}
	for _, k := range c.keys {
		if k.user == "" {
			continue
		}
		k.sort()
		prev := k.initial()
		if prev.live() {
			base[k.user]++
		}
		for _, tr := range k.trans {
			switch {
			case !prev.live() && tr.to.live():
				byUser[k.user] = append(byUser[k.user], step{tr.at, +1})
			case prev.live() && !tr.to.live():
				byUser[k.user] = append(byUser[k.user], step{tr.at, -1})
			}
			prev = tr.to
		}
		if _, ok := byUser[k.user]; !ok {
			byUser[k.user] = nil
		}
	}
	users := make([]string, 0, len(byUser))
	for u := range byUser {
		users = append(users, u)
	}
	sort.Strings(users)
	for _, u := range users {
		steps := byUser[u]
		sort.Slice(steps, func(i, j int) bool {
			if steps[i].at != steps[j].at {
				return steps[i].at < steps[j].at
			}
			return steps[i].delta < steps[j].delta
		})
		n := base[u]
		if n > 2 {
			c.out = append(c.out, Violation{Rule: RuleL5TwoKeys, Source: cloudTrail,
				Message: fmt.Sprintf("user %s has %d live access keys at the start of the window", u, n)})
			continue
		}
		for _, s := range steps {
			if n += s.delta; n > 2 {
				c.out = append(c.out, Violation{Rule: RuleL5TwoKeys, Source: cloudTrail,
					Message: fmt.Sprintf("user %s has %d live access keys at %s", u, n, iso(s.at))})
				break
			}
		}
	}
}

// CheckLifecycle runs the lifecycle rules over in-memory output: events (with their labels, as Check takes them),
// the labels file's rows (for NoEvent labels) and the truth rows. Unverified outcomes are not allowed.
func CheckLifecycle(evs []core.Ev, labels []core.Label, truth []LifecycleTruthRow) LifecycleReport {
	return NewLifecycleChecker().Check(evs, labels, truth)
}

// Check is CheckLifecycle with the checker's settings (AllowUnverifiedOutcomes). Use a checker once.
func (c *LifecycleChecker) Check(evs []core.Ev, labels []core.Label, truth []LifecycleTruthRow) LifecycleReport {
	for _, r := range truth {
		c.AddTruth(r)
	}
	for _, l := range labels {
		c.AddLabel(l)
	}
	recs := make([]*Rec, 0, len(evs))
	for i := range evs {
		if skip(&evs[i]) {
			continue
		}
		r, err := Decode(&evs[i])
		if err != nil || r.M == nil {
			continue // Check reports undecodable records
		}
		recs = append(recs, r)
		c.Index(r)
	}
	for _, r := range recs {
		c.Use(r)
	}
	if len(c.leftAt) > 0 {
		for i := range evs {
			c.NoteIncident(&evs[i])
		}
		for i := range evs {
			e := &evs[i]
			if e.NoEvent || e.Label.Poison != "" || e.Label.Attribution == nil || e.Label.Attribution.Kind != "person" {
				continue
			}
			if r, err := Decode(e); err == nil && r.M != nil {
				c.Actor(r)
			}
		}
	}
	return c.Finish()
}

// truthKey returns the access key a truth row is about: the accessKeys/<id> path, or an AKIA subject.
func truthKey(r *LifecycleTruthRow) string {
	for _, ch := range r.Changed {
		if rest, ok := strings.CutPrefix(ch.Path, "accessKeys/"); ok {
			id, _, _ := strings.Cut(rest, "/")
			return id
		}
	}
	if strings.HasPrefix(r.Subject, "AKIA") {
		return r.Subject
	}
	return ""
}

// truthState is the key state after a truth row, stAbsent when the row does not set one.
func truthState(r *LifecycleTruthRow) keyState {
	switch strings.ToLower(r.State) {
	case "active":
		return stActive
	case "disabled", "inactive":
		return stDisabled
	case "deleted":
		return stDeleted
	}
	switch r.SourceAction {
	case "CreateAccessKey":
		return stActive
	case "DeleteAccessKey":
		return stDeleted
	}
	switch r.Action {
	case "create", "enable":
		return stActive
	case "disable":
		return stDisabled
	case "delete", "revoke":
		return stDeleted
	}
	for _, ch := range r.Changed {
		if ch.Path == "status" && ch.After != "" && strings.HasPrefix(r.Subject, "AKIA") {
			switch strings.ToLower(ch.After) {
			case "active":
				return stActive
			case "inactive":
				return stDisabled
			}
		}
		if strings.HasPrefix(ch.Path, "accessKeys/") {
			switch ch.Op {
			case "add":
				return stActive
			case "remove":
				return stDeleted
			}
		}
	}
	return stAbsent
}

// userFromARN turns arn:aws:iam::<account>:user/<path>/<name> into <account>/<name>.
func userFromARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[2] != "iam" {
		return ""
	}
	res, ok := strings.CutPrefix(parts[5], "user/")
	if !ok {
		return ""
	}
	return parts[4] + "/" + res[strings.LastIndexByte(res, '/')+1:]
}

func parseSecond(s string) (int64, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

func iso(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) }

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func containsState(xs []keyState, s keyState) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
