package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
)

// TimelineSchemaVersion is the version of the timeline row format (docs/timeline.schema.json), shared by the
// truth file `generate --timeline-truth` writes and the predictions file `score-timeline` reads. The growth rule
// is the label schema's (LabelSchemaVersion).
const TimelineSchemaVersion = 1

// TimelineScoreSchemaVersion is the version of the `score-timeline --json` document ("schema_version"). It is
// separate from the row format: a minor release may add keys, and a change to what an existing key counts raises
// it. Version 2: a predicted path under the truth path matches it (docs/timeline-truth.md, Paths), so
// before_errors, before_accuracy and op_errors can count differently for the same files than under version 1.
const TimelineScoreSchemaVersion = 2

// TruthFormat is the truth_format every truth row carries: which truth rules the file follows. "timeline-truth/2"
// follows ADR-0002 (actor links only on Identity Center evidence, unknown-start incarnations, same-second ties
// with before_candidates). A file whose rows carry no truth_format is format 1 (SimpleEvents v0.2.0 and before).
const TruthFormat = "timeline-truth/2"

// ChangeActions is the closed vocabulary of a timeline row's action (hub ADR-0002, "Noun and verb"): create (the
// entity began), delete (it ended) and update (anything else that changes it, including turning it on or off and
// adding or removing a member; the path says which part). The source's own name stays in source_action.
var ChangeActions = []string{"create", "update", "delete"}

// Planned facts no record shows (TimelineRow.Fact), and the source of the people's own facts, which belong to no
// event source.
const (
	FactLeft          = "left"
	FactDeactivated   = "deactivated"
	FactCleanupMissed = "cleanup_missed"
	FactSource        = "lifecycle.plan"
)

// LifetimePreWindow is the Change.Lifetime of an entity whose lifetime began before the oldest log in the run,
// and the incarnation id such a lifetime gets.
const LifetimePreWindow = "pre-window"

// LifetimeByID starts a Change.Lifetime that names one lifetime by an id unique in the whole run (an access key
// id: AWS never reuses one). Its create row is found whichever incident or plan wrote it, where any other token
// is known only within its own incident.
const LifetimeByID = "id:"

// ChangePath is one changed path of a Change: the field, and whether the record carries its new value.
type ChangePath struct {
	Path  string
	Known bool   // the record carries the new value (for example PutBucketPolicy carries the policy)
	Op    string // one of PathOps; "" means set
	After string // the new value, set only where it is a short value the record states (an access key's status, a trail's isLogging, an added execution or command id, a pushed image's digest)
}

// PathOps is the closed vocabulary of a changed path's op: set replaces the value, add and remove change one
// member of a collection (AttachRolePolicy adds one policy ARN; a group membership add adds one group).
var PathOps = []string{"set", "add", "remove"}

// Row flags (TimelineRow.Flags): facts a perfect tool must state about a row, not only get right.
const (
	// FlagOrderAmbiguous marks rows of one entity and source that share occurred_at, whoever made them: the log
	// cannot tell their order, so either order is correct and the tool must say it is unsure (ADR-0002).
	FlagOrderAmbiguous = "order_ambiguous"
	// FlagRecycledIdentity marks a create of a subject (login or email) that an earlier, different person held,
	// when the source shows no deletion of the earlier holder (it fell outside the source's retention): the create
	// closes the old alias and starts a new person.
	FlagRecycledIdentity = "recycled_identity"
)

// Change is the ground truth of one change-timeline row: what a perfect change-timeline tool would write for one
// entity an event changes. Change stories, the credential plan and every successful GCP write set it
// (Ev.Changes); every other event leaves it nil. Nothing else in the output depends on it. One event may change
// several entities: one Change each.
type Change struct {
	Subject      string // the changed entity's identity as this record names it (an ARN, an Okta user id, an email, a login)
	Entity       string // the entity's canonical key: person:<uuid> for people, aws:<arn> or github:<org>/<repo> for resources
	Action       string // one of ChangeActions
	SourceAction string // the source's own name for the change (eventName, eventType, action)
	Paths        []ChangePath
	ActorRaw     string // the actor exactly as the record states it (an ARN, an Okta user id, an email, a login)
	ActorEntity  string // the person or workload the actor resolves to at high confidence; "" when no automatic link is allowed
	// ActorSession is the event id of the record that proves the link when the changing record does not name the
	// actor itself: an AssumeRoleWithWebIdentity or AssumeRole event that issued the session's access key. "" otherwise.
	ActorSession string
	ActorNot     string // a person the actor must never be linked to (a self-asserted session name), or ""
	// Related are other entities the change touches, as the record names them (ADR-0002 "related"): the user that
	// owns an access key, the group a member joins. nil when there are none.
	Related []string
	// Lifetime names the incarnation the row belongs to. "" means the entity has no incarnations (people);
	// LifetimePreWindow means it existed before the window; any other token names one lifetime of Entity within the
	// same incident, whose create row (Action create, same token) gives the incarnation id.
	Lifetime string
	// Flags are row flags the story asserts (FlagRecycledIdentity). FlagOrderAmbiguous is derived, never set here.
	Flags []string
	// Cause says why a planned credential change happened (rotation; later offboarding, cleanup or an incident
	// id). "" on every change story row.
	Cause string
	// Kind says which routine work made the change (KindDeploy, KindHandChange, KindScaleOut, KindServiceEvent),
	// for the row's kind; "" when the source does not say. The truth builder derives the other kinds from the
	// label (a story, a scenario, a lookalike, the credential plan), and those take precedence.
	Kind string
}

// Row kinds (TimelineRow.Kind): what made the change, so a score can be split by it.
const (
	KindStory          = "story"           // a change story (a scenario named change.*)
	KindScenario       = "scenario"        // another planted scenario, Go or file
	KindLookalike      = "lookalike"       // a benign lookalike sequence of the routine traffic
	KindCredentialPlan = "credential_plan" // the planned credential lifecycle (rotations, cleanups, offboarding facts)
	KindDeploy         = "deploy"          // a CI deploy (terraform apply)
	KindHandChange     = "hand_change"     // a person's change by hand, outside a deploy
	KindScaleOut       = "scale_out"       // an Auto Scaling launch
	KindServiceEvent   = "service_event"   // a cloud provider's service event in the account
	KindWorkload       = "workload"        // a pod's change through an IAM role for its service account
	KindRoutine        = "routine"         // any other routine change
)

// RowKinds is the closed vocabulary of TimelineRow.Kind.
var RowKinds = []string{KindStory, KindScenario, KindLookalike, KindCredentialPlan, KindDeploy, KindHandChange, KindScaleOut, KindServiceEvent, KindWorkload, KindRoutine}

// PersonKey is the canonical key of a person in timeline truth: person:<uuid>, the uuid derived from seed so the
// same person gets the same key in every run.
func PersonKey(seed string) string {
	h := sha256.Sum256([]byte("person:" + seed))
	s := hex.EncodeToString(h[:16])
	return "person:" + s[0:8] + "-" + s[8:12] + "-4" + s[13:16] + "-8" + s[17:20] + "-" + s[20:32]
}

// TimelineChanged is one changed path of a timeline row.
type TimelineChanged struct {
	Path        string `json:"path" desc:"The changed field, named as the record names it (for example bucketPolicy, LifecycleConfiguration, groups/<group id>, status). * when the record says only that something changed."`
	Known       bool   `json:"known" desc:"True when the record carries the new value."`
	After       string `json:"after,omitempty" desc:"The new value, written only where it is a short value the record states: an access key's status (Active or Inactive), a trail's isLogging (true or false), the executionArn a StartExecution adds, the commandId a SendCommand adds and the image digest a PutImage points its tag at. Not scored."`
	Op          string `json:"op,omitempty" enum:"set,add,remove" desc:"set: the path's value is replaced; add, remove: one member of a collection is added or removed (AttachRolePolicy adds one policy ARN, a group membership add adds one group). Absent means set."`
	BeforeKnown *bool  `json:"before_known,omitempty" desc:"Whether the value before the change is known: true when an earlier row of the same entity, incarnation and source set this path with a known value, or that source created the entity, with continuous coverage in between; false otherwise. Absent on create rows (nothing existed before)."`
	BeforeFrom  string `json:"before_from,omitempty" desc:"When before_known is true: source_event_id of the row whose value is the before value. Rows are ordered by (occurred_at, source, source_event_id). Failed calls (an errorCode) make no row, so they are never the before value. Where rows tie and are flagged order_ambiguous, any row of the tie is accepted."`
	// BeforeCandidates is set when same-second writes of one path tie (ADR-0002): the before is one of them.
	BeforeCandidates []string `json:"before_candidates,omitempty" desc:"When before_known is false because rows of one second write this path and the log cannot order them: the sorted source_event_ids the before value may come from, and unknown for a value the log does not carry (format timeline-truth/2)."`
}

// TimelineActor is who made a change.
type TimelineActor struct {
	RawIdentity string `json:"raw_identity" desc:"The actor exactly as the record states it: an ARN, an Okta user id, an email, a GitHub login."`
	EntityKey   string `json:"entity_key,omitempty" desc:"The person (person:<id>) or the Kubernetes service account (<cluster issuer>:system:serviceaccount:<namespace>:<name>) the actor is linked to. Absent when no automatic (high-confidence) link is possible. For AWS a person link needs userIdentity.onBehalfOf.userId and identityStoreArn in the record (an IAM Identity Center user), and a service account link the AssumeRoleWithWebIdentity record that issued the access key; a role or session name alone is never enough."`
	MustNotLink string `json:"must_not_link,omitempty" desc:"Truth only: a person the actor must never be linked to, because the only evidence is self-asserted (an AssumeRole session name set by the caller)."`
}

// TimelineRow is one row of a change timeline: one entity changed by one source event. The truth file written by
// `generate --timeline-truth` and the predictions file `score-timeline` reads share this shape; a truth file is a
// valid (and perfect) predictions file.
type TimelineRow struct {
	Source        string            `json:"source" desc:"Event source id, for example aws.cloudtrail."`
	SourceEventID string            `json:"source_event_id" desc:"The event's id as the source carries it (the event_id of the labels file)."`
	Subject       string            `json:"subject" desc:"The changed entity's identity as this record names it: an ARN for AWS, the Okta user id for an Okta user, the email for a Workspace user, the login for a GitHub user. Together with source and source_event_id it is the row key."`
	EntityKey     string            `json:"entity_key" desc:"The canonical entity the row belongs to: person:<id> for people, aws:<arn>, github:<org>/<repo> and so on for resources. A predictions file may use its own keys: rows are compared by how they group, not by the key text."`
	OccurredAt    string            `json:"occurred_at,omitempty" desc:"Event time from the source, RFC 3339 UTC, at the precision the source records (seconds for CloudTrail, milliseconds otherwise)."`
	Action        string            `json:"action" enum:"create,update,delete" desc:"Normalized verb: create (the entity began; starts a lifetime), delete (it ended; ends the lifetime) or update (anything else, including turning it on or off and adding or removing a member). The source's own name is source_action."`
	SourceAction  string            `json:"source_action,omitempty" desc:"The source's own name for the change: eventName, eventType, the admin event name or the audit action."`
	Incarnation   string            `json:"incarnation,omitempty" desc:"Which lifetime of a reusable name the row belongs to: the occurred_at of its create row, or unknown-start:<occurred_at of its first row> when its create is not in the log (it began before the oldest log or inside a coverage gap; format 1 wrote pre-window for the former). Absent for entities without incarnations (people)."`
	Changed       []TimelineChanged `json:"changed,omitempty" desc:"The changed paths."`
	Actor         TimelineActor     `json:"actor" desc:"Who made the change."`
	Related       []string          `json:"related,omitempty" desc:"Other entities the change touches, named as the record names them (an ARN for AWS, an Okta id for Okta): the IAM user that owns an access key, the group a member joins and the member it gains. Not scored."`
	Flags         []string          `json:"flags,omitempty" desc:"Facts the tool must state about the row. order_ambiguous: rows of one entity and source share occurred_at (whoever made them), so their order is unknown. recycled_identity: a create of a subject (login or email) that an earlier, different person held, with the earlier holder's deletion outside the source's retention; the create starts a new person."`
	Scenario      string            `json:"scenario,omitempty" desc:"Truth only: the change story that planted the row."`
	Incident      string            `json:"incident,omitempty" desc:"Truth only: the incident of the story."`
	Cause         string            `json:"cause,omitempty" desc:"Truth only: why a planned credential change happened, for example rotation. Absent on change story rows."`
	Kind          string            `json:"kind,omitempty" enum:"story,scenario,lookalike,credential_plan,deploy,hand_change,scale_out,service_event,routine" desc:"Truth only: what made the change, so a score can be split by it. story: a change story (scenario named change.*). scenario: another planted scenario. lookalike: a benign lookalike sequence. credential_plan: the planned credential lifecycle. deploy: a CI deploy. hand_change: a person's change outside a deploy. scale_out: an Auto Scaling launch. service_event: the cloud provider's own service event. routine: any other routine change. Absent on rows written by v0.5.0 and before, and in predictions."`
	PreWindow     bool              `json:"pre_window,omitempty" desc:"Truth only: the row states a fact that held before the window (a key created before it). No event in the output carries it: source_event_id is fixed (pre-window:<key>:<action>), and tools are not expected to write such rows."`
	Fact          string            `json:"fact,omitempty" enum:"left,deactivated,cleanup_missed" desc:"Truth only: a planned fact no record shows. left: the person left the company at occurred_at. deactivated: the identity provider deactivated the person at occurred_at, in a run whose output has no record of it. cleanup_missed: the offboarding cleanup of the entity was due at occurred_at and never happened, so its credentials stay active. source_event_id is fixed (fact:<fact>:<subject>), score-timeline ignores these rows, and tools are not expected to write them."`
	TruthFormat   string            `json:"truth_format,omitempty" desc:"Truth only: the truth rules the row follows. timeline-truth/2 on every row SimpleEvents writes now; absent means format 1 (v0.2.0 and before: pre-window incarnations, links from role and session names, a known before on same-second ties)."`
}

// TimelineSchema returns the JSON Schema (draft 2020-12) of one line of a timeline truth or predictions file,
// generated from TimelineRow.
func TimelineSchema() ([]byte, error) {
	s := typeSchema(reflect.TypeOf(TimelineRow{}), "")
	doc := obj{
		{"$schema", "https://json-schema.org/draft/2020-12/schema"},
		{"title", "SimpleEvents timeline row"},
		{"description", fmt.Sprintf("One row of a change timeline: one entity changed by one source event. One JSON object per line, both in the truth file `simple-events generate --timeline-truth` writes and in the predictions file `simple-events score-timeline` reads (docs/timeline-truth.md). Timeline schema version %d. Later minor versions may add optional fields, so objects are open: ignore fields you do not know.", TimelineSchemaVersion)},
		{"x-timeline-schema-version", TimelineSchemaVersion},
	}
	doc = append(doc, s...)
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode timeline schema: %w", err)
	}
	return append(b, '\n'), nil
}
