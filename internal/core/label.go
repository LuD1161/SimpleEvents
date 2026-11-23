package core

import "encoding/json"

// Attribution says who a perfect system would conclude made a change. Kind, Value and Confidence are always
// written, with Value null when there is nobody to name; the other fields appear only where they apply.
type Attribution struct {
	Kind             string   `json:"kind" desc:"What the actor is: person, repo, service, platform, none, ..."`
	Value            string   `json:"value" nullable:"true" desc:"The actor: an email, repo@ref, role name. null when Kind is none."`
	Confidence       string   `json:"confidence" desc:"high, medium, low or none: how sure a perfect system could be."`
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
	Incident        *string      `json:"incident" desc:"Incident id: the scenario name, a dash and a counter. null for baseline traffic."`
	Story           *string      `json:"story" desc:"Story id when the event belongs to a cross-source story, else null."`
	Write           *bool        `json:"write" desc:"True for state-changing events, false for reads, null when not applicable."`
	Attribution     *Attribution `json:"attribution" desc:"The correct attribution. null for poison records."`
	Technique       *Technique   `json:"technique" desc:"Public technique ids for scenario events, else null."`
	PlannedInCode   *bool        `json:"planned_in_code" desc:"True when a perfect system would say the change was made through infrastructure as code. null for reads."`
	Clickops        bool         `json:"clickops" desc:"True when the change was made by hand in a console on a managed resource."`
	ActorIsPlatform bool         `json:"actor_is_platform" desc:"True when the actor is the platform itself (remediation): it must never raise alerts."`
	Detections      []string     `json:"detections" desc:"Detection ids this event should trigger."`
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
}

// NewLabel builds a label the way the attribution definitions say: planned_in_code is write && managed && ci,
// clickops is write && managed && console.
func NewLabel(eventID, source string, o LabelOpts) Label {
	l := Label{
		EventID: &eventID, Source: source, Scenario: o.Scenario,
		Write: &o.Write, Attribution: &o.Attribution,
		Clickops:        o.Write && o.Managed && o.Console,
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
	if o.Write {
		p := o.Managed && o.CI
		l.PlannedInCode = &p
	}
	return l
}

// NoEvent reasons: why a real change left nothing a log consumer could see. The README table "Changes with no
// event" cites the public documentation behind each one.
const (
	ReasonNotLoggedByDefault = "not_logged_by_default"
	ReasonNotCloudAudited    = "not_cloud_audited"
	ReasonInGuest            = "in_guest"
	ReasonDeliveryGap        = "delivery_gap"
)

// NoEventReasons lists the valid NoEvent.Reason values in documentation order.
var NoEventReasons = []string{ReasonNotLoggedByDefault, ReasonNotCloudAudited, ReasonInGuest, ReasonDeliveryGap}

// NoEventScenario is the Label.Scenario of a change that left no audit record.
const NoEventScenario = "no_event"

// NoEvent describes a real change that produced no event a SIEM could see. Such a change can never be detected,
// so a scorer reports it as a visibility gap instead of a miss.
type NoEvent struct {
	Reason            string `json:"reason" desc:"Why nothing was recorded: not_logged_by_default, not_cloud_audited, in_guest or delivery_gap."`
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
