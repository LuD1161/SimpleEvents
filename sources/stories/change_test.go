package stories

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	"github.com/LuD1161/SimpleEvents/sdk/sdktest"
)

var changeStoryNames = []string{recycledEmailName, connectedLaterName}

// The change stories are registered, opt-in (never picked by --scenarios all), and span the sources they say.
func TestChangeStoriesRegisteredOptIn(t *testing.T) {
	t.Parallel()
	all := sdktest.Selectable(map[string]bool{"aws": true, "gcp": true, "okta": true, "github": true, "workspace": true})
	for _, name := range changeStoryNames {
		sc, ok := sdk.ScenarioByName(name)
		if !ok || !sc.OptIn || !sc.Story() || sc.Class != sdk.ClassAttributionCase || len(sc.Detections) != 0 {
			t.Fatalf("%s: %+v", name, sc)
		}
		if contains(all, name) {
			t.Fatalf("%s is selected by --scenarios all", name)
		}
	}
}

// Every event is in time order, names its story and person, carries timeline truth on the person, and passes the
// sanity rules of its source and has a catalog row.
func TestChangeStoryEvents(t *testing.T) {
	t.Parallel()
	cats := map[string]sdk.EventCatalog{}
	for _, c := range sdk.EventCatalogs() {
		cats[c.Kind] = c
	}
	for _, name := range changeStoryNames {
		evs := genSeed(t, name, 9)
		x := sanity.NewEnv(sdktest.World(), evs[0].TS-3600, evs[len(evs)-1].TS+3600, false)
		for i, e := range evs {
			if i > 0 && e.TS < evs[i-1].TS {
				t.Fatalf("%s: event %d before event %d", name, i, i-1)
			}
			if e.Label.Story == nil || *e.Label.Story != name || e.Label.Scenario != name || e.Label.Person == "" {
				t.Fatalf("%s: label %+v", name, e.Label)
			}
			// one row on the person; a group membership also writes one on the group (hub ADR-0002, rule 5)
			n := 1
			if e.Changes[0].SourceAction == "group.user_membership.add" {
				n = 2
			}
			if len(e.Changes) != n || e.Changes[0].Subject == "" || e.Changes[0].ActorRaw == "" {
				t.Fatalf("%s: changes %+v", name, e.Changes)
			}
			r, err := sanity.Decode(&evs[i])
			if err != nil {
				t.Fatal(err)
			}
			for _, rule := range sanity.Registered() {
				if rule.Event != nil && (rule.Source == e.Source || rule.Source == "*") {
					if msgs := rule.Event(x, r); len(msgs) > 0 {
						t.Errorf("%s: %s: %s", name, rule.ID, strings.Join(msgs, "; "))
					}
				}
			}
			cat := cats[e.Source]
			id, _ := cat.Namer()(e.Record.(map[string]any))
			found := false
			for _, row := range cat.Rows {
				found = found || row.ID == id
			}
			if !found {
				t.Errorf("%s: %s event %s has no catalog row", name, e.Source, id)
			}
		}
	}
}

// The recycled address: the leaver and the new hire share the address (the Workspace subject) but not the Okta id
// or the person, the hire comes days later, and a second instance on the same address hands it on again: the
// first hire is the second leaver.
func TestRecycledEmailIsTwoPeople(t *testing.T) {
	t.Parallel()
	sc, _ := sdk.ScenarioByName(recycledEmailName)
	c := sdktest.Ctx(3)
	persons := func(evs []sdk.Ev, action string) (keys, okta map[string]bool, email string, at float64) {
		keys, okta = map[string]bool{}, map[string]bool{}
		for _, e := range evs {
			ch := e.Changes[0]
			if (action == "leave") == (ch.SourceAction == "SUSPEND_USER" || ch.SourceAction == "user.lifecycle.deactivate" || ch.Action == "delete") {
				keys[ch.Entity] = true
				if e.Source == "okta.system_log" {
					okta[ch.Subject] = true
				} else {
					email = ch.Subject
				}
				if action == "join" && (at == 0 || e.TS < at) {
					at = e.TS
				}
				if action == "leave" && e.TS > at {
					at = e.TS
				}
			}
		}
		return keys, okta, email, at
	}
	var rounds [][]sdk.Ev
	for i := 0; i <= len(c.World.Offboarded); i++ {
		rounds = append(rounds, sdk.GenerateIncident(c, sc, 1793491200+float64(i)*864000, "inc"))
	}
	for _, evs := range rounds[:1] {
		lk, lo, le, lt := persons(evs, "leave")
		jk, jo, je, jt := persons(evs, "join")
		if len(lk) != 1 || len(jk) != 1 || len(lo) != 1 || len(jo) != 1 {
			t.Fatalf("leaver %v %v, joiner %v %v", lk, lo, jk, jo)
		}
		for k := range lk {
			if jk[k] {
				t.Fatal("leaver and new hire are one person")
			}
		}
		for id := range lo {
			if jo[id] {
				t.Fatal("leaver and new hire share an Okta id")
			}
		}
		if le != je || le == "" {
			t.Fatalf("addresses %q and %q", le, je)
		}
		if least := c.World.ChangeStories.RecycledEmail.RehireAfterDays.Min * 86400; jt-lt < least {
			t.Fatalf("hired %.0fs after leaving, want at least %.0fs", jt-lt, least)
		}
	}
	// The address of the first round comes back in the last; its leaver is the earlier hire.
	first, last := rounds[0], rounds[len(rounds)-1]
	jk, _, je, _ := persons(first, "join")
	lk, _, le, _ := persons(last, "leave")
	if je != le {
		t.Fatalf("round %d recycles %s, want %s again", len(rounds), le, je)
	}
	for k := range jk {
		if !lk[k] {
			t.Fatalf("the second leaver of %s is not the first new hire", le)
		}
	}
}

// One person across four sources: every row's entity is the person's key, and the AWS row, the last one, comes days
// later through an IAM Identity Center session linked to the same person.
func TestConnectedLaterIsOnePerson(t *testing.T) {
	t.Parallel()
	evs := genSeed(t, connectedLaterName, 4)
	p := evs[0].Label.Person
	key := sdk.PersonKey(p)
	sources := map[string]bool{}
	for _, e := range evs[:len(evs)-1] {
		sources[e.Source] = true
		if e.Changes[0].Entity != key {
			t.Fatalf("%s row on %s, want %s", e.Source, e.Changes[0].Entity, key)
		}
	}
	last := evs[len(evs)-1]
	ch := last.Changes[0]
	if last.Source != "aws.cloudtrail" || ch.ActorEntity != key || !strings.Contains(ch.ActorRaw, "assumed-role/AWSReservedSSO_") ||
		!strings.HasSuffix(ch.ActorRaw, "/"+p) || ch.Lifetime != sdk.LifetimePreWindow {
		t.Fatalf("AWS row %+v", ch)
	}
	if least := sdktest.World().ChangeStories.ConnectedLater.AWSAfterDays.Min * 86400; last.TS-evs[len(evs)-2].TS < least {
		t.Fatalf("AWS row %.0fs after the others, want at least %.0fs", last.TS-evs[len(evs)-2].TS, least)
	}
	if len(sources) != 3 {
		t.Fatalf("sources before AWS: %v", sources)
	}
	// A second instance takes another person while one is left.
	sc, _ := sdk.ScenarioByName(connectedLaterName)
	c := sdktest.Ctx(4)
	a, b := sdk.GenerateIncident(c, sc, 1793491200, "i-1"), sdk.GenerateIncident(c, sc, 1793491200, "i-2")
	if a[0].Label.Person == b[0].Label.Person {
		t.Fatal("two instances took the same person")
	}
	for range c.World.ActivePeople {
		sdk.GenerateIncident(c, sc, 1793491200, "i-n") // runs out of fresh people and starts over without failing
	}
}
