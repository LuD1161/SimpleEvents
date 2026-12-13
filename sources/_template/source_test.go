package acme

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// testStart is 2026-11-01T00:00:00Z.
const testStart = 1793491200

func TestRegistered(t *testing.T) {
	if s, ok := sdk.SourceByName(Name); !ok || s.Kind() != Kind {
		t.Fatal("the source must register itself under its name and kind")
	}
}

// Every record is plain JSON (maps, slices, strings, numbers, booleans, nil).
func TestPlainJSON(t *testing.T) {
	sdktest.AssertSourcePlain(t, source{})
}

// The same seed gives byte-identical records; a different seed gives different ones.
func TestDeterministic(t *testing.T) {
	run := func(seed int64) []byte {
		var s sdk.Source = source{}
		c := sdktest.Ctx(seed)
		var recs []any
		for i := range 200 {
			recs = append(recs, s.Baseline(c, testStart+float64(i)*60).Record)
		}
		for _, sc := range s.Scenarios() {
			for _, e := range sdk.GenerateIncident(c, sc, testStart, sc.Name+"-1") {
				recs = append(recs, e.Record)
			}
		}
		b, err := json.Marshal(recs)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if string(run(1)) != string(run(1)) {
		t.Fatal("same seed, different output")
	}
	if string(run(1)) == string(run(2)) {
		t.Fatal("different seeds, same output")
	}
}

func TestBaselineLabel(t *testing.T) {
	var s sdk.Source = source{}
	e := s.Baseline(sdktest.Ctx(1), testStart)
	l := e.Label
	if e.Source != Kind || l.Scenario != "baseline" || l.Incident != nil || len(l.Detections) != 0 {
		t.Fatalf("baseline label: %+v", l)
	}
	if *l.EventID != e.Record.(map[string]any)["id"] {
		t.Fatal("event_id must be the record's own id")
	}
}

// Retime moves the event and every time field in its record.
func TestRetime(t *testing.T) {
	var s sdk.Source = source{}
	e := s.Baseline(sdktest.Ctx(1), testStart)
	s.Retime(&e, testStart+60, 60)
	if e.TS != testStart+60 || e.Record.(map[string]any)["published"] != "2026-11-01T00:01:00.000Z" {
		t.Fatalf("retime: ts %v, record %v", e.TS, e.Record)
	}
}

// Every scenario labels each of its events with the scenario and incident, puts the earliest event first, and
// carries each declared detection on at least one event.
func TestScenarioLabels(t *testing.T) {
	var s sdk.Source = source{}
	c := sdktest.Ctx(1)
	if len(s.Scenarios()) == 0 {
		t.Fatal("no scenarios")
	}
	for _, sc := range s.Scenarios() {
		if sc.Summary == "" || sc.Source != Kind {
			t.Errorf("%s: needs a summary and Source %s", sc.Name, Kind)
		}
		inc := sc.Name + "-1"
		evs := sdk.GenerateIncident(c, sc, testStart, inc)
		if len(evs) == 0 {
			t.Fatalf("%s produced nothing", sc.Name)
		}
		var labelled []string
		for _, e := range evs {
			l := e.Label
			if e.TS < evs[0].TS {
				t.Errorf("%s: the first event must be the earliest", sc.Name)
			}
			if l.Scenario != sc.Name || l.Incident == nil || *l.Incident != inc {
				t.Errorf("%s: label does not name its scenario and incident: %+v", sc.Name, l)
			}
			if *l.EventID != e.Record.(map[string]any)["id"] {
				t.Errorf("%s: event_id is not the record's id", sc.Name)
			}
			if l.ActorIsPlatform && len(l.Detections) > 0 {
				t.Errorf("%s: a platform action must never carry a detection", sc.Name)
			}
			labelled = append(labelled, l.Detections...)
		}
		for _, d := range sc.Detections {
			if !slices.Contains(labelled, d) {
				t.Errorf("%s: declared detection %s is on no event", sc.Name, d)
			}
		}
	}
}

// Every emitted event id has a catalog row, and every row is emitted by something.
func TestCatalogCoversEmittedEvents(t *testing.T) {
	emittedIDs := map[string]bool{}
	for _, e := range emitted(t) {
		id, ok := eventID(e.Record.(map[string]any))
		if !ok {
			t.Fatalf("no event id in %v", e.Record)
		}
		emittedIDs[id] = true
	}
	for _, r := range eventRows {
		if !emittedIDs[r.ID] {
			t.Errorf("catalog row %s: nothing emits it", r.ID)
		}
		delete(emittedIDs, r.ID)
	}
	for id := range emittedIDs {
		t.Errorf("event %s has no catalog row", id)
	}
}

// Generated records pass every rule, and each rule rejects a crafted bad record: a rule that cannot fail
// proves nothing.
func TestSanityRules(t *testing.T) {
	x := sanity.NewEnv(nil, testStart-3600, testStart+86400, false)
	rules := map[string]sanity.Rule{}
	for _, r := range Rules() {
		rules[r.ID] = r
	}
	var recs []*sanity.Rec
	for _, e := range emitted(t) {
		r, err := sanity.Decode(&e)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
		for _, rule := range rules {
			if msgs := rule.Event(x, r); len(msgs) > 0 {
				t.Errorf("%s on a generated record: %v", rule.ID, msgs)
			}
		}
	}
	if v := rules["acme.id"].Run(x, recs); len(v) > 0 {
		t.Errorf("acme.id on generated records: %v", v)
	}

	bad := func(mutate func(m map[string]any)) *sanity.Rec {
		e := emitted(t)[0]
		r, _ := sanity.Decode(&e)
		mutate(r.M)
		return r
	}
	if len(rules["acme.action_known"].Event(x, bad(func(m map[string]any) { m["action"] = "project.teleport" }))) == 0 {
		t.Error("acme.action_known accepted an undocumented action")
	}
	if len(rules["acme.id"].Event(x, bad(func(m map[string]any) { m["id"] = "NOT-A-UUID" }))) == 0 {
		t.Error("acme.id accepted a malformed id")
	}
	if len(rules["acme.id"].Run(x, []*sanity.Rec{recs[0], recs[0]})) == 0 {
		t.Error("acme.id accepted a repeated id")
	}
}
