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

// ChangeActions is the closed vocabulary of a timeline row's action: the normalized verbs of a change timeline.
var ChangeActions = []string{"create", "update", "delete", "grant", "revoke", "add_member", "remove_member", "enable", "disable", "rename"}

// LifetimePreWindow is the Change.Lifetime of an entity whose lifetime began before the oldest log in the run,
// and the incarnation id such a lifetime gets.
const LifetimePreWindow = "pre-window"

// ChangePath is one changed path of a Change: the field, and whether the record carries its new value.
type ChangePath struct {
	Path  string
	Known bool   // the record carries the new value (for example PutBucketPolicy carries the policy)
	Op    string // one of PathOps; "" means set
}

// PathOps is the closed vocabulary of a changed path's op: set replaces the value, add and remove change one
// member of a collection (AttachRolePolicy adds one policy ARN; a group membership add adds one group).
var PathOps = []string{"set", "add", "remove"}

// Row flags (TimelineRow.Flags): facts a perfect tool must state about a row, not only get right.
const (
	// FlagOrderAmbiguous marks rows of one entity and source that share occurred_at but come from different
	// actors: the log cannot tell their order, so either order is correct and the tool must say it is unsure.
	FlagOrderAmbiguous = "order_ambiguous"
	// FlagRecycledIdentity marks a create of a subject (login or email) that an earlier, different person held,
	// when the source shows no deletion of the earlier holder (it fell outside the source's retention): the create
	// closes the old alias and starts a new person.
	FlagRecycledIdentity = "recycled_identity"
)

// Change is the ground truth of one change-timeline row: what a perfect change-timeline tool would write for one
// entity an event changes. Only change stories set it (Ev.Changes); every other event leaves it nil, so nothing
// else in the output depends on it. One event may change several entities: one Change each.
type Change struct {
	Subject      string // the changed entity's identity as this record names it (an ARN, an Okta user id, an email, a login)
	Entity       string // the entity's canonical key: person:<uuid> for people, aws:<arn> or github:<org>/<repo> for resources
	Action       string // one of ChangeActions
	SourceAction string // the source's own name for the change (eventName, eventType, action)
	Paths        []ChangePath
	ActorRaw     string // the actor exactly as the record states it (an ARN, an Okta user id, an email, a login)
	ActorEntity  string // the person the actor resolves to at high confidence; "" when no automatic link is allowed
	ActorNot     string // a person the actor must never be linked to (a self-asserted session name), or ""
	// Lifetime names the incarnation the row belongs to. "" means the entity has no incarnations (people);
	// LifetimePreWindow means it existed before the window; any other token names one lifetime of Entity within the
	// same incident, whose create row (Action create, same token) gives the incarnation id.
	Lifetime string
	// Flags are row flags the story asserts (FlagRecycledIdentity). FlagOrderAmbiguous is derived, never set here.
	Flags []string
}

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
	Op          string `json:"op,omitempty" enum:"set,add,remove" desc:"set: the path's value is replaced; add, remove: one member of a collection is added or removed (AttachRolePolicy adds one policy ARN, a group membership add adds one group). Absent means set."`
	BeforeKnown *bool  `json:"before_known,omitempty" desc:"Whether the value before the change is known: true when an earlier row of the same entity, incarnation and source set this path with a known value, or that source created the entity, with continuous coverage in between; false otherwise. Absent on create rows (nothing existed before)."`
	BeforeFrom  string `json:"before_from,omitempty" desc:"When before_known is true: source_event_id of the row whose value is the before value. Rows are ordered by (occurred_at, source, source_event_id). Failed calls (an errorCode) make no row, so they are never the before value. Where rows tie and are flagged order_ambiguous, any row of the tie is accepted."`
}

// TimelineActor is who made a change.
type TimelineActor struct {
	RawIdentity string `json:"raw_identity" desc:"The actor exactly as the record states it: an ARN, an Okta user id, an email, a GitHub login."`
	EntityKey   string `json:"entity_key,omitempty" desc:"The person (person:<id>) the actor is linked to. Absent when no automatic (high-confidence) link is possible."`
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
	Action        string            `json:"action" enum:"create,update,delete,grant,revoke,add_member,remove_member,enable,disable,rename" desc:"Normalized verb."`
	SourceAction  string            `json:"source_action,omitempty" desc:"The source's own name for the change: eventName, eventType, the admin event name or the audit action."`
	Incarnation   string            `json:"incarnation,omitempty" desc:"Which lifetime of a reusable name the row belongs to: the occurred_at of its create row, pre-window when the lifetime began before the oldest log, or unknown-start:<time> when it began inside a coverage gap. Absent for entities without incarnations (people)."`
	Changed       []TimelineChanged `json:"changed,omitempty" desc:"The changed paths."`
	Actor         TimelineActor     `json:"actor" desc:"Who made the change."`
	Flags         []string          `json:"flags,omitempty" desc:"Facts the tool must state about the row. order_ambiguous: rows of one entity and source share occurred_at but come from different actors, so their order is unknown. recycled_identity: a create of a subject (login or email) that an earlier, different person held, with the earlier holder's deletion outside the source's retention; the create starts a new person."`
	Scenario      string            `json:"scenario,omitempty" desc:"Truth only: the change story that planted the row."`
	Incident      string            `json:"incident,omitempty" desc:"Truth only: the incident of the story."`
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
