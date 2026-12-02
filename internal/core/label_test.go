package core

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestStampScenarioCopiesClassAndAnchors(t *testing.T) {
	RegisterEventNamer("t.log", func(r map[string]any) (string, bool) {
		n, ok := r["name"].(string)
		return n, ok
	})
	sc := Scenario{Name: "s", Class: ClassAttack, Detections: []string{"d1", "d2"},
		Anchors: map[string][]string{"d2": {"enrol", "login"}, "d1": {"enrol"}}}
	ev := func(name string, det ...string) Ev {
		return Ev{Source: "t.log", Record: map[string]any{"name": name}, Label: NewLabel(name, "t.log", LabelOpts{Detections: det})}
	}
	enrol, labelled, other := ev("enrol"), ev("login", "d2"), ev("other")
	for _, e := range []*Ev{&enrol, &labelled, &other} {
		StampScenario(e, sc)
		StampScenario(e, sc) // idempotent
		if e.Label.Class != ClassAttack {
			t.Fatalf("class %q", e.Label.Class)
		}
	}
	if !slices.Equal(enrol.Label.AnchorFor, []string{"d1", "d2"}) || labelled.Label.AnchorFor != nil || other.Label.AnchorFor != nil {
		t.Fatalf("anchors: enrol %v labelled %v other %v", enrol.Label.AnchorFor, labelled.Label.AnchorFor, other.Label.AnchorFor)
	}
	// No namer for the kind, or a record that is not an object: class only.
	odd := Ev{Source: "u.log", Record: map[string]any{"name": "enrol"}}
	raw := Ev{Source: "t.log", Record: json.RawMessage(`{}`)}
	StampScenario(&odd, sc)
	StampScenario(&raw, sc)
	if odd.Label.AnchorFor != nil || raw.Label.AnchorFor != nil || odd.Label.Class != ClassAttack {
		t.Fatalf("odd %+v raw %+v", odd.Label, raw.Label)
	}
	if _, ok := EventName(&raw); ok {
		t.Fatal("a raw record has no name")
	}
	// Without anchors only the class is set.
	plain := ev("enrol")
	StampScenario(&plain, Scenario{Class: ClassBenignControl})
	if plain.Label.Class != ClassBenignControl || plain.Label.AnchorFor != nil {
		t.Fatalf("%+v", plain.Label)
	}
}

func TestLabelNewFieldsMarshal(t *testing.T) {
	l := NewLabel("e", "x", LabelOpts{Lookalike: "helpdesk_mfa_reset"})
	b, _ := json.Marshal(l)
	if !strings.Contains(string(b), `"lookalike":"helpdesk_mfa_reset"`) || strings.Contains(string(b), `"class"`) || strings.Contains(string(b), `"anchor_for"`) {
		t.Fatalf("%s", b)
	}
	l.Class, l.AnchorFor = ClassAttack, []string{"d"}
	b, _ = json.Marshal(l)
	if !strings.Contains(string(b), `"class":"attack"`) || !strings.Contains(string(b), `"anchor_for":["d"]`) {
		t.Fatalf("%s", b)
	}
}

func TestLabelSchemaIsVersionedOpenAndClosesVocabularies(t *testing.T) {
	b, err := LabelSchema()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version    int `json:"x-label-schema-version"`
		Properties map[string]struct {
			Enum       []string `json:"enum"`
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != LabelSchemaVersion || !strings.Contains(string(b), "ignore fields you do not know") {
		t.Fatalf("schema version %d", doc.Version)
	}
	attr := doc.Properties["attribution"].Properties
	if !slices.Equal(attr["kind"].Enum, AttributionKinds) || !slices.Equal(attr["confidence"].Enum, Confidences) {
		t.Fatalf("attribution enums: %v %v", attr["kind"].Enum, attr["confidence"].Enum)
	}
	if !slices.Equal(doc.Properties["class"].Enum, Classes) {
		t.Fatalf("class enum %v, want %v", doc.Properties["class"].Enum, Classes)
	}
}
