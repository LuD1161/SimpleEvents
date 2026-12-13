package schemas

import (
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	_ "github.com/LuD1161/SimpleEvents/sources/all"
)

func TestEverySchemaLoads(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws:1", "gcp:1", "github:1", "okta:1", "workspace:1"}
	got := r.Providers()
	if len(got) != len(want) {
		t.Fatalf("providers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("providers = %v, want %v", got, want)
		}
	}
}

// TestActionsNameCatalogRows: every action that names a catalog row names one the source registers (the part of
// the design's consistency test that S0 can check; renderers come with S1).
func TestActionsNameCatalogRows(t *testing.T) {
	r, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]map[string]bool{}
	for _, c := range sdk.EventCatalogs() {
		rows[c.Kind] = map[string]bool{}
		for _, row := range c.Rows {
			rows[c.Kind][row.ID] = true
		}
	}
	checked := 0
	for _, p := range []string{"aws", "okta", "gcp", "workspace"} {
		s := r.Schema(p, 1)
		if rows[s.EventKind] == nil {
			t.Fatalf("schema %s names event kind %q, which no source registers", p, s.EventKind)
		}
		for name, a := range s.Actions {
			if a.Catalog == "" {
				if a.Group != "B" && !a.Fact {
					t.Errorf("%s: a group A action needs its catalog row", name)
				}
				continue
			}
			checked++
			if !rows[s.EventKind][a.Catalog] {
				t.Errorf("%s names catalog row %q, which %s does not register", name, a.Catalog, s.EventKind)
			}
		}
	}
	if checked < 127 {
		t.Errorf("checked %d catalog rows, want at least 127", checked)
	}
}
