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
	AmbiguousBetween []string `json:"ambiguous_between,omitempty" desc:"Candidates that cannot be told apart (two untagged IAM users share a display name)."`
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
}

// LabelOpts are the inputs of NewLabel.
type LabelOpts struct {
	Scenario    string // default "baseline"
	Incident    string // "" means none
	Story       string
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
	if o.Write {
		p := o.Managed && o.CI
		l.PlannedInCode = &p
	}
	return l
}
