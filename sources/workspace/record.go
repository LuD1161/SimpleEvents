package workspace

import "strconv"

// Typed activity records. activity and its nested types mirror the Admin SDK Reports API Activity model
// (google.golang.org/api/admin/reports/v1: Activity, ActivityId, ActivityActor, ActivityEvents,
// ActivityEventsParameters) for the fields this source emits, with the same JSON names. ADR-0003 records why they
// are this package's own structs and not the vendor's, and which model fields the source leaves out.
//
// The json tags name each field's key on the wire and document the shape; the structs are never passed to
// encoding/json themselves. core.Ev.Record must hold plain JSON values (maps, not structs: see
// coretest.CheckPlainJSON), and other packages read records as map[string]any, so record() lowers an activity to the
// map the source emits. The wire form is the Reports API's: an empty string or zero number is left out, as the
// API's responses and the vendor type's omitempty marshalling leave it out; uniqueQualifier is an int64 sent as a
// decimal string; a nil pointer or nil slice is a key the record does not carry. The shape test (record_test.go)
// checks the tags and Go types against what the source emits, and decodes every emitted record through the
// vendor's Activity.

// activity is one Reports API activity (kind admin#reports#activity).
type activity struct {
	Kind      string          `json:"kind"`
	ID        activityID      `json:"id"`
	Actor     activityActor   `json:"actor"`
	IPAddress string          `json:"ipAddress"`
	Etag      string          `json:"etag"`
	Events    []activityEvent `json:"events"`
}

// activityID identifies the activity. uniqueQualifier is an int64 on the wire as a string.
type activityID struct {
	Time            string `json:"time"`
	UniqueQualifier int64  `json:"uniqueQualifier,string"`
	ApplicationName string `json:"applicationName"`
	CustomerID      string `json:"customerId"`
}

type activityActor struct {
	Email     string `json:"email"`
	ProfileID string `json:"profileId"`
}

// activityEvent is one entry of events.
type activityEvent struct {
	Type       string       `json:"type"`
	Name       string       `json:"name"`
	Parameters []eventParam `json:"parameters"`
}

// eventParam is one parameter of an event, carrying exactly one of value, multiValue or boolValue.
type eventParam struct {
	Name       string   `json:"name"`
	Value      *string  `json:"value"`
	MultiValue []string `json:"multiValue"`
	BoolValue  *bool    `json:"boolValue"` // set even when false: is_suspicious always carries it
}

// param is a parameter with a single string value.
func param(name, value string) eventParam { return eventParam{Name: name, Value: &value} }

// putStr sets m[k] to v unless v is empty: the API leaves empty values out.
func putStr(m map[string]any, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func (p *eventParam) record() map[string]any {
	m := map[string]any{}
	putStr(m, "name", p.Name)
	if p.Value != nil {
		putStr(m, "value", *p.Value)
	}
	if len(p.MultiValue) > 0 {
		vs := make([]any, len(p.MultiValue))
		for i, v := range p.MultiValue {
			vs[i] = v
		}
		m["multiValue"] = vs
	}
	if p.BoolValue != nil {
		m["boolValue"] = *p.BoolValue
	}
	return m
}

func (e *activityEvent) record() map[string]any {
	m := map[string]any{}
	putStr(m, "type", e.Type)
	putStr(m, "name", e.Name)
	if len(e.Parameters) > 0 {
		ps := make([]any, len(e.Parameters))
		for i := range e.Parameters {
			ps[i] = e.Parameters[i].record()
		}
		m["parameters"] = ps
	}
	return m
}

// record is the activity as the source emits it.
func (a *activity) record() map[string]any {
	id := map[string]any{}
	putStr(id, "time", a.ID.Time)
	if a.ID.UniqueQualifier != 0 {
		id["uniqueQualifier"] = strconv.FormatInt(a.ID.UniqueQualifier, 10)
	}
	putStr(id, "applicationName", a.ID.ApplicationName)
	putStr(id, "customerId", a.ID.CustomerID)
	actor := map[string]any{}
	putStr(actor, "email", a.Actor.Email)
	putStr(actor, "profileId", a.Actor.ProfileID)
	m := map[string]any{"id": id, "actor": actor}
	putStr(m, "kind", a.Kind)
	putStr(m, "ipAddress", a.IPAddress)
	putStr(m, "etag", a.Etag)
	if len(a.Events) > 0 {
		evs := make([]any, len(a.Events))
		for i := range a.Events {
			evs[i] = a.Events[i].record()
		}
		m["events"] = evs
	}
	return m
}
