package example

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/core"
	"github.com/LuD1161/SimpleEvents/internal/core/coretest"
)

func TestSourceContract(t *testing.T) {
	var s core.Source = source{}
	coretest.AssertSourcePlain(t, s)
	c := core.NewCtx(1)
	b := s.Baseline(c, 1793491200)
	if b.Source != Kind || b.Label.Scenario != "baseline" || *b.Label.Write || b.Label.Clickops {
		t.Fatalf("baseline: %+v", b.Label)
	}
	s.Retime(&b, 1793491200+60, 60)
	if got := b.Record.(map[string]any)["eventTime"]; got != "2026-11-01T00:01:00Z" {
		t.Fatal(got)
	}
	names := map[string]bool{}
	for _, sc := range s.Scenarios() {
		names[sc.Name] = true
		evs := sc.Gen(c, 1793491200, sc.Name+"-1")
		if len(evs) == 0 {
			t.Fatalf("%s produced nothing", sc.Name)
		}
		for i, e := range evs {
			if i > 0 && e.TS < evs[0].TS {
				t.Fatalf("%s: first event must be the earliest", sc.Name)
			}
			l := e.Label
			if l.Scenario != sc.Name || *l.Incident != sc.Name+"-1" || *l.EventID != e.Record.(map[string]any)["eventId"] {
				t.Fatalf("%s: label does not describe its event: %+v", sc.Name, l)
			}
			if l.Clickops && !*l.Write || l.ActorIsPlatform && len(l.Detections) > 0 {
				t.Fatalf("%s: inconsistent label %+v", sc.Name, l)
			}
		}
		last := evs[len(evs)-1].Label
		for _, d := range sc.Detections {
			found := false
			for _, got := range last.Detections {
				found = found || got == d
			}
			if !found {
				t.Fatalf("%s: declared detection %s missing from labels", sc.Name, d)
			}
		}
	}
	if len(names) != 5 || s.Name() != "example" || s.DefaultWeight() != 0 {
		t.Fatal("scenarios", names)
	}
	if _, ok := core.Default.ByName("example"); !ok {
		t.Fatal("source must register itself")
	}
}
