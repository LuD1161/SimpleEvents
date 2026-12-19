package all

// Layout rules for sources/. Each service is a self-contained folder, sources/<service>, written against the
// public sdk packages only. These tests keep it that way:
//
//   - TestSourcesImportOnlySDK: no Go file under sources/ (tests included) imports the module's internal/
//     packages, and a service folder does not import another service folder (stories, which joins AWS and Okta
//     halves, is the one exception). The only internal imports allowed are in the whole-generator tests of this
//     package (sources/all/*_test.go), which drive the engine, the configuration loader and the scorer over every
//     linked source.
//   - TestMovedSourcesAreComplete: every moved, registered source registers its event catalog and its sanity
//     rules, documents every scenario, and has a conformance test in its folder.

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/sdk"
	"github.com/LuD1161/SimpleEvents/sdk/conformance"
	"github.com/LuD1161/SimpleEvents/sdk/sanity"
	_ "github.com/LuD1161/SimpleEvents/sources/all/conformance"
)

const module = "github.com/LuD1161/SimpleEvents/"

// siblingImports are the service folders allowed to import another service folder.
var siblingImports = map[string][]string{
	"stories": {"aws", "gcp", "github", "okta", "workspace"},
}

// allowedInternal reports whether file (slash path relative to sources/) may import internal packages.
func allowedInternal(file string) bool {
	if dir, name := filepath.Split(file); dir == "all/" && strings.HasSuffix(name, "_test.go") {
		return true
	}
	return false
}

func TestSourcesImportOnlySDK(t *testing.T) {
	root := ".."
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		svc, _, _ := strings.Cut(rel, "/")
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			local, ok := strings.CutPrefix(p, module)
			if !ok {
				continue
			}
			if strings.HasPrefix(local, "internal/") && !allowedInternal(rel) {
				t.Errorf("%s imports %s: sources may import only sdk/... (move the code it needs behind sdk)", rel, p)
			}
			if other, ok := strings.CutPrefix(local, "sources/"); ok && svc != "all" {
				other, _, _ = strings.Cut(other, "/")
				if other != svc && !slices.Contains(siblingImports[svc], other) {
					t.Errorf("%s imports %s: a service folder must not import another service", rel, p)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Every source lives under sources/: the old internal/sources tree must not come back.
	if _, err := os.Stat(filepath.Join("..", "..", "internal", "sources")); err == nil {
		t.Error("internal/sources exists again: sources belong in sources/<service>")
	}
}

func TestMovedSourcesAreComplete(t *testing.T) {
	catalogs := map[string]bool{}
	for _, c := range sdk.EventCatalogs() {
		catalogs[c.Kind] = len(c.Rows) > 0 && c.Namer() != nil && c.Title != ""
	}
	rules := sanity.RegisteredKinds()
	for _, s := range sdk.Sources() {
		dir := filepath.Join("..", s.Name())
		t.Run(s.Name(), func(t *testing.T) {
			if _, err := os.Stat(dir); err != nil {
				t.Fatalf("registered source %s has no folder sources/%s", s.Name(), s.Name())
			}
			if !catalogs[s.Kind()] {
				t.Errorf("%s registers no event catalog (sdk.RegisterEventCatalog with rows, title and EventID)", s.Kind())
			}
			if !slices.Contains(rules, s.Kind()) {
				t.Errorf("%s registers no sanity rules (sanity.Register)", s.Kind())
			}
			for _, sc := range s.Scenarios() {
				if sc.Summary == "" { // the docs/scenarios.md table and docs are generated from it
					t.Errorf("scenario %s has no summary", sc.Name)
				}
			}
			_, vendorCheck := conformance.Lookup(s.Kind())
			corpusTest := fileExists(filepath.Join(dir, "conformance_test.go"))
			if !vendorCheck && !corpusTest {
				t.Errorf("%s has no conformance check: register one from sources/%s/conformance, or add conformance_test.go",
					s.Kind(), s.Name())
			}
		})
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
