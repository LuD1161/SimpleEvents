package core

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestCtxDeterministicAndHelpers(t *testing.T) {
	a, b := NewCtx(7), NewCtx(7)
	for i := 0; i < 50; i++ {
		if a.UUID() != b.UUID() || a.B32(8) != b.B32(8) || a.Hex(6) != b.Hex(6) || a.IP("") != b.IP("") {
			t.Fatal("same seed must give the same sequence")
		}
	}
	if NewCtx(1).UUID() == NewCtx(2).UUID() {
		t.Fatal("different seeds should differ")
	}
	c := NewCtx(1)
	uuid4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	ip := regexp.MustCompile(`^203\.0\.113\.([1-9]\d?|1\d\d|2[0-4]\d|25[0-4])$`)
	for i := 0; i < 200; i++ {
		if u := c.UUID(); !uuid4.MatchString(u) {
			t.Fatalf("bad uuid %s", u)
		}
		if s := c.IP(""); !ip.MatchString(s) {
			t.Fatalf("bad ip %s", s)
		}
		if n := c.Range(3, 5); n < 3 || n > 5 {
			t.Fatalf("Range out of bounds: %d", n)
		}
		if f := c.Uniform(2, 3); f < 2 || f >= 3 {
			t.Fatalf("Uniform out of bounds: %v", f)
		}
		if !regexp.MustCompile(`^[A-Z2-7]{5}$`).MatchString(c.B32(5)) || !regexp.MustCompile(`^[0-9a-f]{4}$`).MatchString(c.Hex(4)) {
			t.Fatal("bad B32 or Hex")
		}
	}
	if c.Intn(1) != 0 || Pick(c, []string{"x"}) != "x" || c.IP("198.51.100")[:11] != "198.51.100." {
		t.Fatal("helpers")
	}
}

func TestTimeHelpers(t *testing.T) {
	ts := 1793491200.5
	if got := ISO(ts, false); got != "2026-11-01T00:00:00Z" {
		t.Fatal(got)
	}
	if got := ISO(ts, true); got != "2026-11-01T00:00:00.500000Z" {
		t.Fatal(got)
	}
	if got := ISOMillis(ts); got != "2026-11-01T00:00:00.500Z" {
		t.Fatal(got)
	}
	back, err := ParseISO("2026-11-01T00:00:00.5Z")
	if err != nil || back != ts {
		t.Fatal(back, err)
	}
	if _, err := ParseISO("nope"); err == nil {
		t.Fatal("want error")
	}
	if FromEpoch(-1.5).Unix() != -2 && FromEpoch(-1.5).Unix() != -1 {
		t.Fatal("negative epoch")
	}
}

func TestNewLabelFollowsAttributionDefinitions(t *testing.T) {
	read := NewLabel("e1", "x", LabelOpts{Attribution: Attribution{Kind: "person"}})
	if read.PlannedInCode != nil || read.Clickops || read.Scenario != "baseline" || read.Incident != nil || read.Detections == nil {
		t.Fatalf("read label wrong: %+v", read)
	}
	ci := NewLabel("e2", "x", LabelOpts{Write: true, Managed: true, CI: true, Scenario: "s", Incident: "s-1", Story: "st"})
	if !*ci.PlannedInCode || ci.Clickops || *ci.Incident != "s-1" || *ci.Story != "st" {
		t.Fatalf("ci label wrong: %+v", ci)
	}
	click := NewLabel("e3", "x", LabelOpts{Write: true, Managed: true, Console: true})
	if *click.PlannedInCode || !click.Clickops {
		t.Fatalf("clickops label wrong: %+v", click)
	}
	// a console write is ClickOps whether or not the resource is managed in code; a console read is not
	unmanaged := NewLabel("e4", "x", LabelOpts{Write: true, Console: true})
	if !unmanaged.Clickops || *unmanaged.PlannedInCode {
		t.Fatalf("console write on an unmanaged resource: %+v", unmanaged)
	}
	if read := NewLabel("e5", "x", LabelOpts{Managed: true, Console: true}); read.Clickops {
		t.Fatal("a console read is not ClickOps")
	}
}

// The label JSON field names are the label contract: this pins them.
func TestLabelFieldNames(t *testing.T) {
	l := NewLabel("e", "s", LabelOpts{Write: true})
	b, _ := json.Marshal(l)
	want := `{"event_id":"e","source":"s","scenario":"baseline","incident":null,"story":null,"write":true,"attribution":{"kind":"","value":null,"confidence":""},"technique":null,"planned_in_code":false,"clickops":false,"actor_is_platform":false,"detections":[]}`
	if string(b) != want {
		t.Fatalf("label JSON changed:\n got %s\nwant %s", b, want)
	}
	l.DeliveredLate, l.Duplicate, l.Poison, l.DerivedFrom, l.Person = true, true, "p", "d", "x@example.com"
	b, _ = json.Marshal(l)
	for _, f := range []string{`"delivered_late":true`, `"duplicate":true`, `"poison":"p"`, `"derived_from":"d"`, `"person":"x@example.com"`} {
		if !strings.Contains(string(b), f) {
			t.Fatalf("missing %s in %s", f, b)
		}
	}
}

func TestLabelSchemaMatchesStruct(t *testing.T) {
	b, err := LabelSchema()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	rt := reflect.TypeOf(Label{})
	var optional int
	for i := 0; i < rt.NumField(); i++ {
		name, opts, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		if _, ok := doc.Properties[name]; !ok {
			t.Errorf("schema lacks %s", name)
		}
		if opts == "omitempty" {
			optional++
		}
	}
	if len(doc.Properties) != rt.NumField() || len(doc.Required) != rt.NumField()-optional {
		t.Errorf("schema has %d properties, %d required; struct has %d fields, %d optional", len(doc.Properties), len(doc.Required), rt.NumField(), optional)
	}
	if strings.Contains(string(b), `"additionalProperties"`) {
		t.Error("schema should be open: later minor versions may add optional fields")
	}
}

type fakeSource struct{ name, kind string }

func (f fakeSource) Name() string                 { return f.name }
func (f fakeSource) Kind() string                 { return f.kind }
func (f fakeSource) Baseline(*Ctx, float64) Ev    { return Ev{} }
func (f fakeSource) Retime(*Ev, float64, float64) {}
func (f fakeSource) Scenarios() []Scenario {
	return []Scenario{{Name: f.name + "_one", Source: f.kind}}
}

func TestRegistry(t *testing.T) {
	r := &Registry{}
	r.Register(fakeSource{"b", "b.log"})
	r.Register(fakeSource{"a", "a.log"})
	r.RegisterStories(Scenario{Name: "story_ab", Source: "a.log+b.log"})
	if got := strings.Join(r.Names(), ","); got != "a,b" {
		t.Fatalf("sources sorted by name: %s", got)
	}
	var names []string
	for _, s := range r.Scenarios() {
		names = append(names, s.Name)
	}
	if strings.Join(names, ",") != "a_one,b_one,story_ab" {
		t.Fatalf("scenario order: %v", names)
	}
	if got := r.Selectable(map[string]bool{"a": true}); len(got) != 1 || got[0] != "a_one" {
		t.Fatalf("selectable with a only: %v", got)
	}
	if got := r.Selectable(map[string]bool{"a": true, "b": true}); len(got) != 3 {
		t.Fatalf("selectable with both: %v", got)
	}
	if _, ok := r.ByKind("a.log"); !ok {
		t.Fatal("ByKind")
	}
	if _, ok := r.ByName("zzz"); ok {
		t.Fatal("ByName")
	}
	if _, ok := r.Scenario("story_ab"); !ok || !r.Scenarios()[2].Story() {
		t.Fatal("Scenario/Story")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate registration must panic")
		}
	}()
	r.Register(fakeSource{"a", "other"})
}

func TestNoEventLabel(t *testing.T) {
	attr := Attribution{Kind: "person", Value: "a@example.com", Confidence: "high"}
	l := NewNoEventLabel("aws.cloudtrail", 1_793_491_200.5, NoEvent{Reason: ReasonInGuest, Change: "c", Resource: "r", Actor: "a@example.com", WouldBeVisibleVia: "v"},
		LabelOpts{Write: true, Managed: true, CI: true, Scenario: "x", Incident: "x-1", Story: "s", Detections: []string{"d"}, Attribution: attr})
	if l.EventID != nil || l.Scenario != NoEventScenario || l.Incident != nil || l.Story != nil || len(l.Detections) != 0 {
		t.Fatalf("%+v", l)
	}
	if l.TS != "2026-11-01T00:00:00.500000Z" || l.NoEvent.Reason != ReasonInGuest || l.Attribution.Value != "a@example.com" || !*l.Write || !*l.PlannedInCode {
		t.Fatalf("%+v", l)
	}
	b, _ := json.Marshal(l)
	for _, want := range []string{`"event_id":null`, `"scenario":"no_event"`, `"ts":"2026-11-01T00:00:00.500000Z"`, `"no_event":{"reason":"in_guest"`, `"would_be_visible_via":"v"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("label lacks %s: %s", want, b)
		}
	}
	// An ordinary label is unchanged: no ts, no no_event.
	n, _ := json.Marshal(NewLabel("e", "s", LabelOpts{}))
	if strings.Contains(string(n), "no_event") || strings.Contains(string(n), `"ts"`) {
		t.Fatalf("ordinary label grew fields: %s", n)
	}
}

func TestSchemaNoEventIsAnOptionalObject(t *testing.T) {
	b, err := LabelSchema()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Required   []string
		Properties map[string]struct {
			Type       any
			Required   []string
			Properties map[string]any
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	ne := doc.Properties["no_event"]
	if ne.Type != "object" || len(ne.Required) != 5 || ne.Properties["would_be_visible_via"] == nil || doc.Properties["ts"].Type != "string" {
		t.Fatalf("%+v", ne)
	}
	for _, r := range doc.Required {
		if r == "no_event" || r == "ts" {
			t.Fatalf("%s must be optional", r)
		}
	}
}

func TestDeriveIsIndependent(t *testing.T) {
	c := NewCtx(9)
	d := c.Derive(1)
	first := NewCtx(9).Float()
	d.Float()
	if c.Float() != first || d.World != c.World || d.Seed != 9 {
		t.Fatal("a derived context must not touch the parent stream")
	}
	if NewCtx(9).Derive(1).Float() != NewCtx(9).Derive(1).Float() || NewCtx(9).Derive(1).Float() == NewCtx(9).Derive(2).Float() {
		t.Fatal("derive is deterministic per stream")
	}
}

// A person key is person:<uuid>, stable per seed and different between seeds.
func TestPersonKey(t *testing.T) {
	a, b := PersonKey("a@example.com"), PersonKey("b@example.com")
	if a != PersonKey("a@example.com") || a == b || !strings.HasPrefix(a, "person:") || len(a) != len("person:")+36 {
		t.Fatalf("%s %s", a, b)
	}
	if err := uuidShape(strings.TrimPrefix(a, "person:")); err != nil {
		t.Fatal(err)
	}
}

func uuidShape(s string) error {
	for i, ch := range s {
		dash := i == 8 || i == 13 || i == 18 || i == 23
		if dash != (ch == '-') || (!dash && !strings.ContainsRune("0123456789abcdef", ch)) {
			return fmt.Errorf("%q is not a lowercase uuid", s)
		}
	}
	return nil
}

// The timeline schema is valid JSON, carries its version and requires the row key.
func TestTimelineSchema(t *testing.T) {
	b, err := TimelineSchema()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version  int      `json:"x-timeline-schema-version"`
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != TimelineSchemaVersion || strings.Join(doc.Required, ",") != "source,source_event_id,subject,entity_key,action,actor" {
		t.Fatalf("%+v", doc)
	}
}
