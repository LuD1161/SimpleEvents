package core

import (
	"encoding/json"
	"slices"
	"sync"
)

// LabelSchemaVersion is the version of the label row format (docs/label.schema.json). It is written to the run
// manifest next to every labels file, not to each row. Growth rule: a minor release may add optional fields to a
// label row (readers must ignore fields they do not know, which is why the schema is open); renaming or removing
// a field, changing its type or meaning, or adding a value to a closed vocabulary (attribution.kind, class)
// raises this number.
const LabelSchemaVersion = 2

// AttributionKinds is the closed vocabulary of Attribution.Kind: every value a built-in source writes. A new kind
// is a label schema change (LabelSchemaVersion).
var AttributionKinds = []string{"person", "repo", "aws_service", "gcp_service", "service", "okta_system", "platform", "ci_role", "root", "none"}

// Confidences is the closed vocabulary of Attribution.Confidence, most certain first.
var Confidences = []string{"high", "medium", "low", "none"}

// Attribution says who a perfect system would conclude made a change. Kind, Value and Confidence are always
// written, with Value null when there is nobody to name; the other fields appear only where they apply.
type Attribution struct {
	Kind             string   `json:"kind" enum:"person,repo,aws_service,gcp_service,service,okta_system,platform,ci_role,root,none" desc:"What the actor is. person: a human, value is the email. repo: a CI pipeline, value is repo@ref. aws_service, gcp_service: the cloud provider acting on its own behalf. service: an in-cluster controller. okta_system: Okta itself. platform: the remediation tool under test (see actor_is_platform). ci_role: a CI session known only by the role it assumed (its token subject is not in the data), value is the role ARN. root: an AWS account root user, value is the account id. none: nobody can be named."`
	Value            string   `json:"value" nullable:"true" desc:"The actor: an email, repo@ref, role name. null when Kind is none."`
	Confidence       string   `json:"confidence" enum:"high,medium,low,none" desc:"How sure a perfect system could be."`
	Via              []string `json:"via,omitempty" desc:"Role hops walked to reach the person, in order, when the attribution needed a walk through the record chain."`
	SessionName      string   `json:"session_name,omitempty" desc:"The assumed-role session name when it looks like a username but is not evidence of one."`
	AmbiguousBetween []string `json:"ambiguous_between,omitempty" desc:"Candidates that cannot be told apart (for example two untagged IAM users whose display names fit the same person)."`
}

// MarshalJSON writes value as null, not as an empty string, when Value is empty.
func (a Attribution) MarshalJSON() ([]byte, error) {
	var v *string
	if a.Value != "" {
		v = &a.Value
	}
	return json.Marshal(struct {
		Kind             string   `json:"kind"`
		Value            *string  `json:"value"`
		Confidence       string   `json:"confidence"`
		Via              []string `json:"via,omitempty"`
		SessionName      string   `json:"session_name,omitempty"`
		AmbiguousBetween []string `json:"ambiguous_between,omitempty"`
	}{a.Kind, v, a.Confidence, a.Via, a.SessionName, a.AmbiguousBetween})
}

// Technique links a scenario to public attack catalogues.
type Technique struct {
	Stratus string `json:"stratus,omitempty" desc:"Stratus Red Team technique id that detonates the same attack."`
	Attack  string `json:"attack,omitempty" desc:"MITRE ATTACK technique id (for example T1562.001)."`
}

// Label is the ground truth for one emitted event. It is written as one JSON line per event by
// `generate --labels`. The JSON field names are the label schema: change them only deliberately
// (docs/label.schema.json is generated from this struct).
type Label struct {
	EventID         *string      `json:"event_id" desc:"Id of the event as the consumer sees it. null for poison records with no usable id."`
	Source          string       `json:"source" desc:"Event source id, for example aws.cloudtrail."`
	Scenario        string       `json:"scenario" desc:"Scenario name, baseline for background traffic, poison for injected bad records."`
	Class           string       `json:"class,omitempty" enum:"attack,misconfiguration,notable_change,attribution_case,benign_control" desc:"Scenario events only: what the scenario is (see simple-events scenarios). attack: malicious activity. misconfiguration: a risky change made by an insider. notable_change: a legitimate change a security team wants to see. attribution_case: benign, tests who made a change. benign_control: benign, must not raise an alert. Absent on baseline, poison and no_event rows."`
	Incident        *string      `json:"incident" desc:"Incident id: the scenario name, a dash and a counter starting at 1. null for baseline traffic. Unique within one run only: two labels files must not be concatenated and scored as one."`
	Story           *string      `json:"story" desc:"Name of the cross-source story (equal to scenario) when the event belongs to one, else null. The incident field identifies the instance."`
	Write           *bool        `json:"write" desc:"True for state-changing events, false for reads, null when not applicable."`
	Attribution     *Attribution `json:"attribution" desc:"The correct attribution. null for poison records."`
	Technique       *Technique   `json:"technique" desc:"Public technique ids for scenario events, else null."`
	PlannedInCode   *bool        `json:"planned_in_code" desc:"True when a perfect system would say the change was made through infrastructure as code. null for reads."`
	Clickops        bool         `json:"clickops" desc:"True when the change was made by hand in a console, whether or not the resource is managed in code."`
	ActorIsPlatform bool         `json:"actor_is_platform" desc:"True when the actor is the remediation tool under test (your own security automation, for example an auto-remediation role): it must never raise alerts."`
	Detections      []string     `json:"detections" desc:"Detection ids this event should trigger."`
	AnchorFor       []string     `json:"anchor_for,omitempty" desc:"Detection ids of the incident for which an alert on this event is an acceptable stand-in for an alert on the event that carries them in detections (the step holding the discriminating evidence, or the last step a sequence rule fires on). Scoring by event counts such an alert as the hit."`
	Lookalike       string       `json:"lookalike,omitempty" desc:"Baseline events only: name of the benign lookalike sequence this event belongs to (for example helpdesk_mfa_reset), a planted near-miss of an attack. It carries no detections: an alert on it is a false positive."`
	Noise           string       `json:"noise,omitempty" desc:"Baseline events only: name of the hostile background activity this event belongs to (for example credential_stuffing: a script on the internet trying passwords against employees' addresses). Real streams carry such traffic and no scenario plants it; it carries no detections, and an alert on it is neither a true nor a false positive."`
	Person          string       `json:"person,omitempty" desc:"Story events: the email that links the person across sources."`
	DeliveredLate   bool         `json:"delivered_late,omitempty" desc:"Delivered 1-15 minutes after it happened."`
	Duplicate       bool         `json:"duplicate,omitempty" desc:"A second delivery of an event already emitted."`
	Poison          string       `json:"poison,omitempty" desc:"Poison class of an injected bad record."`
	DerivedFrom     string       `json:"derived_from,omitempty" desc:"Poison records: event id of the good event this was derived from."`
	TS              string       `json:"ts,omitempty" desc:"NoEvent labels only: when the change happened, RFC 3339 UTC. Labels of emitted events carry no ts: the event has its own time."`
	NoEvent         *NoEvent     `json:"no_event,omitempty" desc:"Present only on scenario no_event: a real change that left no audit record. There is no event, so event_id is null."`
}

// LabelOpts are the inputs of NewLabel.
type LabelOpts struct {
	Scenario    string // default "baseline"
	Incident    string // "" means none
	Story       string
	Person      string // story events: the email that links the person across sources
	Write       bool
	Attribution Attribution
	Managed     bool // the resource is in Terraform state
	CI          bool // the actor is a CI pipeline
	Console     bool // the change was made in a console
	Platform    bool
	Detections  []string
	Lookalike   string // baseline events of a benign lookalike sequence: its name
	Noise       string // baseline events of hostile background activity: its name (Label.Noise)
}

// NewLabel builds a label the way the attribution definitions say: planned_in_code is write && managed && ci,
// clickops is write && console: any change made by hand in a console, whether or not the resource is managed in
// code.
func NewLabel(eventID, source string, o LabelOpts) Label {
	l := Label{
		EventID: &eventID, Source: source, Scenario: o.Scenario,
		Write: &o.Write, Attribution: &o.Attribution,
		Clickops:        o.Write && o.Console,
		ActorIsPlatform: o.Platform,
		Detections:      append([]string{}, o.Detections...),
	}
	if l.Scenario == "" {
		l.Scenario = "baseline"
	}
	if o.Incident != "" {
		l.Incident = &o.Incident
	}
	if o.Story != "" {
		l.Story = &o.Story
	}
	l.Person = o.Person
	l.Lookalike = o.Lookalike
	l.Noise = o.Noise
	if o.Write {
		p := o.Managed && o.CI
		l.PlannedInCode = &p
	}
	return l
}

// NoEvent reasons: why a real change left nothing a log consumer could see. The docs/scoring.md table "Changes with no
// event" cites the public documentation behind each one.
const (
	ReasonNotLoggedByDefault = "not_logged_by_default"
	ReasonNotCloudAudited    = "not_cloud_audited"
	ReasonInGuest            = "in_guest"
	ReasonDeliveryGap        = "delivery_gap"
	ReasonAuthRejected       = "auth_rejected"
)

// NoEventReasons lists the valid NoEvent.Reason values in documentation order.
var NoEventReasons = []string{ReasonNotLoggedByDefault, ReasonNotCloudAudited, ReasonInGuest, ReasonDeliveryGap, ReasonAuthRejected}

// NoEventScenario is the Label.Scenario of a change that left no audit record.
const NoEventScenario = "no_event"

// NoEvent describes a real change that produced no event a SIEM could see. Such a change can never be detected,
// so a scorer reports it as a visibility gap instead of a miss.
type NoEvent struct {
	Reason            string `json:"reason" desc:"Why nothing was recorded: not_logged_by_default, not_cloud_audited, in_guest, delivery_gap or auth_rejected."`
	Change            string `json:"change" desc:"What changed, in words, for example S3 PutObject."`
	Resource          string `json:"resource" desc:"The resource that changed: an ARN, a full GCP resource name or a Kubernetes object."`
	Actor             string `json:"actor" desc:"Who made the change (the true actor, as in attribution.value)."`
	WouldBeVisibleVia string `json:"would_be_visible_via" desc:"The log or setting that would have recorded the change."`
}

// NewNoEventLabel builds the label of a change that left no audit record. It follows NewLabel's rules for
// write, planned_in_code and clickops, then drops the event id (there is no event), sets scenario no_event and
// stamps ts. source is the source that would have recorded the change had it been logged. o.Attribution is the
// true actor; detections are always empty, since nothing can be detected.
func NewNoEventLabel(source string, ts float64, ne NoEvent, o LabelOpts) Label {
	o.Scenario, o.Incident, o.Story, o.Detections = NoEventScenario, "", "", nil
	l := NewLabel("", source, o)
	l.EventID = nil
	l.TS = ISO(ts, true)
	l.NoEvent = &ne
	return l
}

// Scenario classes (Scenario.Class, Label.Class): what a planted incident is for. Only attack, misconfiguration
// and notable_change scenarios expect detections.
const (
	ClassAttack           = "attack"
	ClassMisconfiguration = "misconfiguration"
	ClassNotableChange    = "notable_change"
	ClassAttributionCase  = "attribution_case"
	ClassBenignControl    = "benign_control"
)

// Classes lists the scenario classes in documentation order.
var Classes = []string{ClassAttack, ClassMisconfiguration, ClassNotableChange, ClassAttributionCase, ClassBenignControl}

var (
	namersMu sync.RWMutex
	namers   = map[string]func(map[string]any) (string, bool){}
)

// RegisterEventNamer records how to read the event name (the source's own discriminator, the row id of
// docs/events.md) from a record of kind. sdk.RegisterEventCatalog calls it; anchors (Scenario.Anchors) are
// matched by this name.
func RegisterEventNamer(kind string, fn func(map[string]any) (string, bool)) {
	namersMu.Lock()
	defer namersMu.Unlock()
	namers[kind] = fn
}

// EventName returns the event name of e, or false when its kind has no namer or its record is not a JSON object.
func EventName(e *Ev) (string, bool) {
	namersMu.RLock()
	fn := namers[e.Source]
	namersMu.RUnlock()
	rec, ok := e.Record.(map[string]any)
	if fn == nil || !ok {
		return "", false
	}
	return fn(rec)
}

// StampScenario copies what the scenario declares onto the label of one of its events: the class, and the
// detection ids for which this event is an acceptable anchor (Scenario.Anchors, matched by event name). A
// detection the event already carries is not repeated in anchor_for.
func StampScenario(e *Ev, sc Scenario) {
	e.Label.Class = sc.Class
	if len(sc.Anchors) == 0 {
		return
	}
	name, ok := EventName(e)
	if !ok {
		return
	}
	for _, d := range sortedAnchorIDs(sc.Anchors) {
		if slices.Contains(sc.Anchors[d], name) && !slices.Contains(e.Label.Detections, d) && !slices.Contains(e.Label.AnchorFor, d) {
			e.Label.AnchorFor = append(e.Label.AnchorFor, d)
		}
	}
}

func sortedAnchorIDs(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
