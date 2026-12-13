package noevent

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

const end = 1_793_491_200.0 // 2026-11-01T00:00:00Z

func gen(seed int64, n int) []core.Ev {
	return Events(core.NewCtx(seed).Derive(Stream), n, end-86400, end)
}

func TestSourceKindsMatchTheSources(t *testing.T) {
	for _, k := range []string{awsKind, gcpKind} {
		if _, ok := core.Default.ByKind(k); !ok {
			t.Fatalf("kind %s drifted: no registered source has it", k)
		}
	}
}

func TestEventsAreLabelOnlyOrderedAndWellFormed(t *testing.T) {
	evs := gen(1, 400)
	if len(evs) != 400 {
		t.Fatalf("%d", len(evs))
	}
	seen := map[string]bool{}
	last := 0.0
	for _, e := range evs {
		l := e.Label
		if !e.NoEvent || e.Record != nil || e.TS < last || e.TS < end-86400 || e.TS >= end {
			t.Fatalf("bad event %+v", e)
		}
		last = e.TS
		if l.EventID != nil || l.Scenario != core.NoEventScenario || l.NoEvent == nil || l.TS != core.ISO(e.TS, true) {
			t.Fatalf("bad label %+v", l)
		}
		if l.Incident != nil || l.Story != nil || l.Technique != nil || len(l.Detections) != 0 || l.Clickops || l.ActorIsPlatform {
			t.Fatalf("a change nobody can see has no incident, story, technique or detection: %+v", l)
		}
		if l.DeliveredLate || l.Duplicate {
			t.Fatalf("a NoEvent label is never late or duplicated (it would double count a delivery gap): %+v", l)
		}
		ne := l.NoEvent
		seen[ne.Reason] = true
		if !slices.Contains(core.NoEventReasons, ne.Reason) || ne.Change == "" || ne.Resource == "" || ne.Actor == "" || ne.WouldBeVisibleVia == "" {
			t.Fatalf("incomplete %+v", ne)
		}
		// The label attributes the true actor, who is also named in no_event.actor.
		if l.Attribution == nil || l.Attribution.Value != ne.Actor || l.Attribution.Confidence != "high" || l.Write == nil {
			t.Fatalf("attribution %+v for actor %s", l.Attribution, ne.Actor)
		}
		if *l.Write && l.PlannedInCode == nil || !*l.Write && l.PlannedInCode != nil {
			t.Fatalf("planned_in_code follows write: %+v", l)
		}
		if strings.HasSuffix(ne.Actor, "@example.com") == (l.Attribution.Kind != "person") {
			t.Fatalf("actor kind %s for %s", l.Attribution.Kind, ne.Actor)
		}
		b, _ := json.Marshal(l)
		for _, bad := range []string{"AKIA", "ASIA"} {
			if strings.Contains(string(b), bad) {
				t.Fatalf("%s: synthetic data only", b)
			}
		}
	}
	for _, r := range drawnReasons {
		if !seen[r] {
			t.Errorf("reason %s never generated in 400 changes", r)
		}
	}
	if seen[core.ReasonAuthRejected] {
		t.Error("auth_rejected comes from the credential plan only, never from --no-events")
	}
}

func TestDeterministicAndIndependentOfTheMainStream(t *testing.T) {
	a, b := gen(5, 50), gen(5, 50)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("same seed must give the same changes")
	}
	if reflect.DeepEqual(a, gen(6, 50)) {
		t.Fatal("different seeds must differ")
	}
	c := core.NewCtx(5)
	before := c.Float()
	c = core.NewCtx(5)
	Events(c.Derive(Stream), 10, end-3600, end)
	if c.Float() != before {
		t.Fatal("generating NoEvents moved the main RNG stream")
	}
}

func TestCount(t *testing.T) {
	for _, c := range []struct {
		rate   float64
		n, out int
	}{{0, 1000, 0}, {-1, 1000, 0}, {0.01, 1000, 10}, {0.0004, 1000, 0}, {0.0005, 1000, 1}, {0.5, 0, 0}, {2, 10, 20}} {
		if got := Count(c.rate, c.n); got != c.out {
			t.Errorf("Count(%v,%d) = %d, want %d", c.rate, c.n, got, c.out)
		}
	}
}

func TestDocsCoverEveryReasonAndCiteTheirSources(t *testing.T) {
	var names []string
	for _, d := range Docs {
		names = append(names, d.Reason)
		if d.Meaning == "" || d.Modelled == "" || len(d.Sources) == 0 {
			t.Errorf("%s: documentation row is incomplete", d.Reason)
		}
		for _, u := range d.Sources {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: %q is not a URL", d.Reason, u)
			}
		}
	}
	if !slices.Equal(names, core.NoEventReasons) {
		t.Fatalf("Docs %v vs reasons %v", names, core.NoEventReasons)
	}
	used := map[string]bool{}
	for _, tpl := range templates {
		used[tpl.reason] = true
	}
	for _, r := range core.NoEventReasons {
		if !used[r] {
			t.Errorf("reason %s has no template", r)
		}
	}
}
