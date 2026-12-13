package stories

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

// freshWorld builds a private copy of the default world, so a test can change it without touching the shared
// one other tests read concurrently.
func freshWorld(t *testing.T) *sdk.World {
	t.Helper()
	w, err := sdktest.NewWorld(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// A world where nobody owns an IAM user has no subject: both pickers return the zero person and user instead
// of guessing.
func TestSubjectsWithoutOwnedIAMUsers(t *testing.T) {
	t.Parallel()
	w := freshWorld(t)
	w.IamUsers = nil
	c := sdktest.Ctx(1)
	c.World = w
	if evs := sdk.GenerateIncident(c, offboardedStory(), 1793491200, "s-1"); evs != nil {
		t.Fatalf("offboarding story planted without a subject: %d events", len(evs))
	}
	if p, u := adminSubject(w); p.Handle != "" || u != (sdk.IamUser{}) {
		t.Fatalf("admin subject %+v %+v", p, u)
	}
}

// The pickers skip people who own no IAM user and take the first who does, from the right population:
// offboarded people for the offboarding story, active people for the escalation story.
func TestSubjectsSkipPeopleWithoutIAMUser(t *testing.T) {
	t.Parallel()
	w := freshWorld(t)
	if len(w.Offboarded) == 0 || len(w.ActivePeople) < 2 {
		t.Fatal("the default world needs offboarded and active people")
	}
	gone := w.Offboarded[len(w.Offboarded)-1]
	active := w.ActivePeople[len(w.ActivePeople)-1]
	w.IamUsers = []sdk.IamUser{{Name: "svc-gone", Owner: gone.Email()}, {Name: "svc-active", Owner: active.Email()}}
	c := sdktest.Ctx(1)
	c.World = w
	evs := sdk.GenerateIncident(c, offboardedStory(), 1793491200, "s-1")
	last := evs[len(evs)-1].Record.(map[string]any)["userIdentity"].(map[string]any)
	if evs[0].Label.Person != gone.Email() || last["userName"] != "svc-gone" {
		t.Fatalf("offboarded subject %s %v", evs[0].Label.Person, last["userName"])
	}
	if p, u := adminSubject(w); p.Email() != active.Email() || u.Name != "svc-active" || p.Offboarded {
		t.Fatalf("admin subject %s %s", p.Email(), u.Name)
	}
}

// genSeed runs a story with a given seed.
func genSeed(t *testing.T, name string, seed int64) []sdk.Ev {
	t.Helper()
	sc, ok := sdk.ScenarioByName(name)
	if !ok {
		t.Fatalf("%s is not registered", name)
	}
	return sdk.GenerateIncident(sdktest.Ctx(seed), sc, 1793491200, name+"-1")
}

// Same seed, same bytes; another seed, other event ids.
func TestStoriesDeterministic(t *testing.T) {
	t.Parallel()
	for _, name := range []string{offboardedStoryName, escalationStoryName} {
		a, _ := json.Marshal(genSeed(t, name, 21))
		b, _ := json.Marshal(genSeed(t, name, 21))
		if !bytes.Equal(a, b) {
			t.Fatalf("%s: same seed, different output", name)
		}
		c, _ := json.Marshal(genSeed(t, name, 22))
		if bytes.Equal(a, c) {
			t.Fatalf("%s: different seeds, same output", name)
		}
	}
}

// The AWS half follows the Okta half by one to fifteen minutes: after the last Okta event for the offboarding
// story (the key is used after the account is gone), after the grant for the escalation story.
func TestStoryHalvesGap(t *testing.T) {
	t.Parallel()
	for seed := int64(1); seed <= 20; seed++ {
		off := genSeed(t, offboardedStoryName, seed)
		if gap := off[2].TS - off[1].TS; gap < 60 || gap > 900 {
			t.Fatalf("seed %d: offboarding AWS half starts %.0f s after Okta", seed, gap)
		}
		esc := genSeed(t, escalationStoryName, seed)
		if gap := esc[1].TS - esc[0].TS; gap < 60 || gap > 900 {
			t.Fatalf("seed %d: escalation AWS half starts %.0f s after the grant", seed, gap)
		}
	}
}

// The AWS half acts as the subject's own IAM user: the offboarded person's key in one story, the active admin's
// in the other, and the label's person is that user's owner.
func TestStoryActorsAreTheSubjectsKeys(t *testing.T) {
	t.Parallel()
	w := sdktest.Ctx(8).World
	for _, name := range []string{offboardedStoryName, escalationStoryName} {
		evs := genSeed(t, name, 8)
		person := evs[0].Label.Person
		u, ok := w.IamUserOwnedBy(person)
		if !ok {
			t.Fatalf("%s: subject %q owns no IAM user", name, person)
		}
		if name == escalationStoryName {
			if p, au := adminSubject(w); p.Email() != person || au.Name != u.Name {
				t.Fatalf("%s: subject %s, want %s", name, person, p.Email())
			}
		}
		for _, e := range evs {
			if e.Label.Person != person {
				t.Fatalf("%s: person %q, want %q", name, e.Label.Person, person)
			}
			if e.Source != "aws.cloudtrail" {
				continue
			}
			id := e.Record.(map[string]any)["userIdentity"].(map[string]any)
			if id["type"] != "IAMUser" || (id["userName"] != u.Name && !strings.HasPrefix(id["userName"].(string), "temp-")) {
				t.Fatalf("%s: AWS actor %v, want IAM user %s", name, id, u.Name)
			}
		}
	}
}

// Every story event passes the sanity rules registered for its source, and has a row in its source's event
// catalog.
func TestStoryEventsPassSanityAndCatalog(t *testing.T) {
	t.Parallel()
	cats := map[string]sdk.EventCatalog{}
	for _, c := range sdk.EventCatalogs() {
		cats[c.Kind] = c
	}
	rules := sanity.Registered()
	for _, name := range []string{offboardedStoryName, escalationStoryName} {
		evs := genSeed(t, name, 13)
		x := sanity.NewEnv(sdktest.World(), evs[0].TS-3600, evs[len(evs)-1].TS+3600, false)
		bySource := map[string][]*sanity.Rec{}
		for i := range evs {
			r, err := sanity.Decode(&evs[i])
			if err != nil {
				t.Fatal(err)
			}
			bySource[evs[i].Source] = append(bySource[evs[i].Source], r)
			cat, ok := cats[evs[i].Source]
			if !ok {
				t.Fatalf("%s: no catalog for %s", name, evs[i].Source)
			}
			id, _ := cat.Namer()(evs[i].Record.(map[string]any))
			found := false
			for _, row := range cat.Rows {
				found = found || row.ID == id
			}
			if !found {
				t.Errorf("%s: %s event %s has no catalog row", name, evs[i].Source, id)
			}
		}
		if len(bySource) != 2 {
			t.Fatalf("%s spans %d sources", name, len(bySource))
		}
		checked := 0
		for _, rule := range rules {
			for src, rs := range bySource {
				if rule.Source != src && rule.Source != "*" {
					continue
				}
				checked++
				if rule.Event != nil {
					for _, r := range rs {
						if msgs := rule.Event(x, r); len(msgs) > 0 {
							t.Errorf("%s: %s: %s", name, rule.ID, strings.Join(msgs, "; "))
						}
					}
				}
				if rule.Run != nil {
					for _, v := range rule.Run(x, rs) {
						t.Errorf("%s: %s", name, v)
					}
				}
			}
		}
		if checked == 0 {
			t.Fatalf("%s: no sanity rules applied", name)
		}
	}
}

// Three offboarding story instances in one run take three different people, and inside each instance the Okta
// deactivation and the AWS key use are the same person's: the deactivated user is the label's person, and the
// AWS actor is the IAM user that person owns.
func TestOffboardedStoryInstancesTakeDistinctPeople(t *testing.T) {
	t.Parallel()
	sc, _ := sdk.ScenarioByName(offboardedStoryName)
	c := sdktest.Ctx(5)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		evs := sdk.GenerateIncident(c, sc, 1793491200+float64(i)*7200, "inc")
		person := evs[0].Label.Person
		if seen[person] {
			t.Fatalf("instance %d deactivates %s again", i, person)
		}
		seen[person] = true
		u, ok := c.World.IamUserOwnedBy(person)
		if !ok {
			t.Fatalf("%s owns no IAM user", person)
		}
		target := evs[0].Record.(map[string]any)["target"].([]any)[0].(map[string]any)["alternateId"]
		if target != person {
			t.Fatalf("Okta deactivates %v, label says %s", target, person)
		}
		for _, e := range evs[2:] {
			if id := e.Record.(map[string]any)["userIdentity"].(map[string]any); id["userName"] != u.Name || e.Label.Person != person {
				t.Fatalf("AWS half acts as %v for %s, want %s", id["userName"], e.Label.Person, u.Name)
			}
		}
	}
}
