package github

import (
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/LuD1161/SimpleEvents/sources/github/schema"
)

// TestSchemaMatchesCatalog: every catalog row has a schema action named github.<row>, with the row as its
// catalog value, and every schema action names a catalog row.
func TestSchemaMatchesCatalog(t *testing.T) {
	raw, err := schema.FS.ReadFile("v1/schema.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Actions map[string]struct {
			Catalog string `yaml:"catalog"`
		} `yaml:"actions"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("schema.yaml: %v", err)
	}
	rows := map[string]bool{}
	for _, r := range githubEventRows {
		rows[r.ID] = true
		a, ok := doc.Actions["github."+r.ID]
		if !ok {
			t.Errorf("catalog row %s has no schema action github.%s", r.ID, r.ID)
		} else if a.Catalog != r.ID {
			t.Errorf("schema action github.%s names catalog %q", r.ID, a.Catalog)
		}
	}
	for id, a := range doc.Actions {
		if id != "github."+a.Catalog {
			t.Errorf("schema action %s: id is not github.<catalog> (%q)", id, a.Catalog)
		}
		if !rows[a.Catalog] {
			t.Errorf("schema action %s names no catalog row", id)
		}
	}
}
